import json, os, re, select, sqlite3, subprocess, threading, time, uuid
from pathlib import Path
from commercial_lab.entitlements import Binding
from commercial_lab.stripe_reader import SandboxAdapter, API_VERSION, ROUTE
from commercial_lab.webhook_http import PATH, create_server
from commercial_lab.reconciliation import begin,finish,authorize
def dedicated_test_profile():
    required=("QRYPTPATH_TEST_ACCOUNT","QRYPTPATH_TEST_STRIPE_CLI","QRYPTPATH_TEST_STRIPE_CONFIG","QRYPTPATH_TEST_STRIPE_PROJECT")
    account,cli,path,project=tuple(os.environ.get(k,"") for k in required)
    if (not re.fullmatch(r"acct_[A-Za-z0-9]{8,80}",account)
        or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{1,60}",project)
        or not Path(cli).is_absolute() or not Path(cli).is_file()
        or not Path(path).is_absolute() or not Path(path).is_file()
        or Path(path).stat().st_mode & 0o077):
        raise SystemExit("a dedicated authorised Test profile is required")
    return account,[cli,"--config",path,"--project-name",project,"--color","off"]

A,CLI=None,None
ENV={k:v for k,v in os.environ.items() if k!='STRIPE_API_KEY'}
TAG='qryptpath-r21-'+uuid.uuid4().hex
DB=Path('signed-inbox.sqlite').resolve()
CREATE=Path('private-fixtures.jsonl')
KINDS='invoice.paid,customer.subscription.deleted,charge.refunded'
def check(ok, label):
    if not ok: raise RuntimeError(label)
def mark(label,value='PASS'):
    print(f'{label}={value}',flush=True)
def json_cmd(args,timeout=15):
    p=subprocess.run(CLI+args,env=ENV,capture_output=True,timeout=timeout)
    check(p.returncode==0,'stripe_cli_'+args[0]+'_failed')
    obj=json.loads(p.stdout)
    check(obj.get('livemode') is not True,'live_response_refused')
    return obj
def get(path,*forms):
    return json_cmd(['get',path,'--stripe-version',API_VERSION]+[a for v in forms for a in ('-d',v)])
def change(method,path,key,*forms):
    assert method in ('post','delete')
    return json_cmd([method,path,'--confirm','--stripe-version',API_VERSION]+(['--idempotency',TAG+'-'+key] if method=='post' else [])+[a for v in forms for a in ('-d',v)])
def record(tier,kind,state):
    with CREATE.open('a') as f:
        f.write(json.dumps([tier,kind,state,TAG])+'\n')
        f.flush()
        os.fsync(f.fileno())
def fixture(obj,prefix):
    check(obj['livemode'] is False and obj['id'].startswith(prefix),'fixture_scope')
    return obj['id']
def price_list():
    check(get('/v1/account')['id']==A,'wrong_sandbox')
    result={}
    for p in get('/v1/prices','active=true','currency=cad','type=recurring','limit=50','expand[]=data.product')['data']:
        for tier,label,cents in [('professional','Professional',2900),('msp','MSP',9900)]:
            if p['product']['name']==f'QryptPath {label} (TEST)' and p['unit_amount']==cents:
                check(tier not in result and p['livemode'] is False and p['currency']=='cad' and p['recurring']['interval']=='month' and p['recurring']['interval_count']==1,'price_scope')
                result[tier]=p['id']
    check(len(result)==2,'prices_missing')
    return result
class CLIReader:
    def get(self,path,*,timeout):
        check(ROUTE.fullmatch(path),'read_route')
        if '?' in path:
            base,query=path.split('?',1)
            args=['get',base,'--stripe-version',API_VERSION]+[a for v in query.split('&') for a in ('-d',v)]
        else:
            args=['get',path,'--stripe-version',API_VERSION]
        return json_cmd(args,timeout=timeout)
def event(kind,obj):
    end=time.monotonic()+25
    while time.monotonic()<end:
        with sqlite3.connect(DB) as c:
            try:
                rows=c.execute('SELECT digest FROM inbox WHERE account=? AND object_id=? AND kind=?',(A,obj,kind)).fetchall()
            except sqlite3.OperationalError: rows=[]
        if rows:
            check(len(rows)==1 and re.fullmatch(r'[a-f0-9]{64}',rows[0][0]),'unexpected_webhook_count')
            return rows[0][0]
        time.sleep(.18)
    raise RuntimeError('signed_notification_missing')
def access(b,prices,service):
    return authorize(DB,b,account=A,prices=prices,tenant=b.tenant,service=service,now=int(time.time()))
def reconcile(adapter,b,prices):
    g=begin(DB,b,now=int(time.time()))
    for service in ('managed-reports','fleet-supervision'):
        check(not access(b,prices,service)['allowed'],'pending_generation_granted')
    e=adapter.fetch(b)
    finish(DB,b,g,e,now=int(time.time()))
    return e
def diagnose(exc):
    import traceback
    print('error_frames='+','.join(Path(x.filename).name+':'+str(x.lineno) for x in traceback.extract_tb(exc.__traceback__)),flush=True)
    allowed={'stale or superseded reconciliation','unsupported or inconsistent Stripe evidence','incomplete Stripe evidence','incomplete sandbox response','sandbox binding refused'}
    if str(exc) in allowed: mark('error_reason',str(exc))

def verify_portal_and_refund(b,prices,adapter,amount):
    import hashlib
    import tempfile
    from concurrent.futures import ThreadPoolExecutor
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from commercial_lab import msp_cbom_r3 as data_plane
    from commercial_lab.local_access import LocalAccess
    from commercial_lab.msp_native_aggregate_r2 import state
    msp=(b.tenant=="lab-a")
    peer="reader" if msp else "other"
    with tempfile.TemporaryDirectory(prefix="r21-lab-",dir=Path.cwd()) as tmp:
        folder=Path(tmp)
        def openssl(*args):
            subprocess.run(["openssl",*args],cwd=folder,capture_output=True,check=True,timeout=6)
        openssl("req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
                "-nodes","-days","1","-subj","/CN=QryptPath R21 lab CA","-keyout","ca.key","-out","ca.pem",
                "-addext","basicConstraints=critical,CA:true")
        for name in ("server","windows","debian","reader","other"):
            openssl("req","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-nodes",
                    "-subj","/CN="+name,"-out",name+".csr","-keyout",name+".key")
            ext=("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n" if name=="server" else "extendedKeyUsage=clientAuth\n")
            (folder/"extensions").write_text(ext)
            openssl("x509","-req","-in",name+".csr","-CA","ca.pem","-CAkey","ca.key","-CAcreateserial",
                    "-days","1","-extfile","extensions","-out",name+".pem")
        registry=folder/"registry.sqlite"; key=os.urandom(32)
        private=rsa.generate_private_key(public_exponent=65537,key_size=3072) if msp else None
        data_plane.provision(registry,folder,key)
        gate=LocalAccess(DB,account=A,bindings=[b],prices=prices,stop=threading.Event(),clock=lambda:int(time.time()))
        marker=folder/"ready"
        with ThreadPoolExecutor(max_workers=1) as pool:
            job=pool.submit(data_plane.endpoint,registry,key,private,folder,marker,8 if msp else 3,access=gate)
            limit=time.monotonic()+5
            while not (marker.exists() and marker.stat().st_size):
                check(time.monotonic()<limit,'msp_listener_not_ready'); time.sleep(.02)
            port=int(marker.read_text())
            def req(which,payload,expected):
                r=data_plane.client(folder,which,port,payload)
                check(r.get("tls")=="TLSv1.3" and r.get("outcome")==expected,'msp_direct_request_outcome')
                return r
            read=dict(schema=data_plane.SCHEMA,op="read")
            req(peer,read,"refused")
            mark(('msp' if msp else 'professional')+'_process_starts_closed')
            gate.open()
            if not msp:
                check(gate.check(authenticated_tenant=b.tenant,service="managed-reports")['allowed'],'pro_reports_policy_missing')
                req("other",read,"refused")
                req("reader",read,"refused")
                mark("professional_paid_direct_mTLS_CBOM_refused")
            else:
                stamp,generation,observed=data_plane.project_debian()
                check(len(observed)>0,'debian_inventory_empty')
                pub=private.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
                hdr=dict(schema=data_plane.SCHEMA,op="upload",scope="debian-ca",sequence=1,
                         observed_at=stamp,status="complete",level="pseudonymized",local_generation=generation)
                upload=data_plane.wrap(pub,hdr,observed)
                status=dict(schema=data_plane.SCHEMA,op="status",sequence=1,
                            receipt=hashlib.sha256(data_plane.canonical(upload)).hexdigest())
                req("debian",upload,"committed")
                req("debian",status,"committed")
                report=req("reader",read,"report")
                check(report["certificate_count"]==len(observed) and report["certificate_observations"]==len(observed)
                      and report["cbom"]["specVersion"]=="1.6",'actual_inventory_count_mismatch')
                mark("actual_debian_certificates_in_CBOM",len(observed))
                def encrypted():
                    with sqlite3.connect(registry) as c:
                        return c.execute("SELECT body FROM sealed WHERE id=1").fetchone()[0]
                original=encrypted()
                sub=get('/v1/subscriptions/'+b.subscription)
                invoice=get('/v1/invoices/'+sub['latest_invoice'])
                check(fixture(sub,'sub_')==b.subscription and sub['status']=='active' and invoice['customer']==b.customer and invoice['amount_paid']==amount,'refund_binding')
                pp=get('/v1/invoice_payments','invoice='+invoice['id'],'limit=2')['data']
                check(len(pp)==1 and pp[0]['invoice']==invoice['id'] and pp[0]['status']=='paid' and pp[0]['payment']['type']=='payment_intent','refund_payment_link')
                pi=get('/v1/payment_intents/'+pp[0]['payment']['payment_intent'])
                ch=get('/v1/charges/'+pi['latest_charge']); charge=fixture(ch,'ch_')
                check(ch['customer']==b.customer and ch['amount']==amount and not ch['refunded'] and ch['amount_refunded']==0,'refund_charge_scope')
                ref=change('post','/v1/refunds','early-refund','charge='+charge,'amount='+str(amount))
                check(ref.get('livemode') is not True and ref['status']=='succeeded' and ref['charge']==charge,'refund_request_failed')
                mark('msp_refund_signed_sha256',event('charge.refunded',charge))
                req("reader",read,"refused")
                after=reconcile(adapter,b,prices)
                check(after.refunded and after.status=='active','active_refund_not_proven')
                req("reader",read,"refused")
                req("debian",upload,"refused")
                req("debian",status,"refused")
                check(encrypted()==original,'inventory_changed_after_billing_revocation')
                with sqlite3.connect(registry) as c:
                    persisted=state(c,key)
                    history=persisted['history']['debian']
                    check(len(history)==1 and history[0]['count']==len(observed),'inventory_not_preserved')
                mark("msp_real_refund_revokes_CBOM_and_agent_operations_inventory_retained")
            job.result(timeout=7)
        gate.close()

def main():
    t0=time.monotonic()
    prices=price_list(); mark('exact_taskora_test_and_monthly_rates')
    adapter=SandboxAdapter(reader=CLIReader(),account=A,prices=prices)
    server=create_server(DB,secret=b'unarmed-loopback-only',account=A)
    relay=subprocess.Popen(CLI+['listen','--events',KINDS,'--forward-to',f'http://127.0.0.1:{server.server_address[1]}{PATH}'],env=ENV,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    server_thread=None
    trials=[]
    try:
        raw=b''; started=time.monotonic()
        while time.monotonic()-started<15 and len(raw)<8192:
            check(relay.poll() is None,'relay_not_running')
            if select.select([relay.stdout],[],[],.25)[0]:
                raw+=os.read(relay.stdout.fileno(),4096)
                m=re.search(rb'whsec_[a-zA-Z0-9]{16,200}',raw)
                if m:
                    server.secret=m.group(0); del raw,m; break
        else: raise RuntimeError('relay_not_armed')
        server_thread=threading.Thread(target=server.serve_forever,kwargs={'poll_interval':.05},daemon=True)
        server_thread.start()
        for tier,amt in [('professional',2900),('msp',9900)]:
            state={'cid':None,'sid':None,'creating':True,'tier':tier}; trials.append(state)
            record(tier,'creating',None)
            c=change('post','/v1/customers',tier+'-customer','name=QryptPath R21 isolated Test '+tier,'metadata[qryptpath_scope]='+TAG)
            cid=state['cid']=fixture(c,'cus_'); record(tier,'customer',cid)
            check(c['metadata']['qryptpath_scope']==TAG and not c.get('email'),'wrong_customer_scope')
            p=change('post','/v1/payment_methods/pm_card_visa/attach',tier+'-attach','customer='+cid)
            pid=fixture(p,'pm_'); check(p['customer']==cid and p['type']=='card','wrong_payment_method_scope')
            s=change('post','/v1/subscriptions',tier+'-sub','customer='+cid,'items[0][price]='+prices[tier],'default_payment_method='+pid,'payment_behavior=default_incomplete','collection_method=charge_automatically','metadata[qryptpath_scope]='+TAG,'expand[]=latest_invoice')
            sid=state['sid']=fixture(s,'sub_'); record(tier,'subscription',sid)
            b=Binding(A,'lab-a' if tier=='msp' else 'lab-b',cid,sid,prices[tier])
            state['binding']=b
            inv=s['latest_invoice']; iid=fixture(inv,'in_'); record(tier,'invoice',iid)
            check(s['customer']==cid and s['metadata']['qryptpath_scope']==TAG and inv['customer']==cid and inv['currency']=='cad' and inv['amount_due']==amt,'invoice_scope_mismatch')
            if inv['status']=='open' and inv['amount_paid']==0:
                inv=change('post','/v1/invoices/'+iid+'/pay',tier+'-pay','payment_method='+pid)
            check(inv['status']=='paid' and inv['amount_paid']==amt,'successful_test_payment_not_observed')
            mark(tier+'_invoice_paid_signed_sha256',event('invoice.paid',iid))
            check(not access(b,prices,'managed-reports')['allowed'],'webhook_granted_without_reconciliation')
            mark(tier+'_webhook_alone_denied')
            rt=time.monotonic()
            try: e=reconcile(adapter,b,prices)
            except ValueError as exc:
                diagnose(exc)
                time.sleep(1)
                e=reconcile(adapter,b,prices)
            check(e.status=='active' and e.paid and not e.refunded and not e.disputed,'non_current_payment')
            check(access(b,prices,'managed-reports')['allowed'],'managed_reports_denied')
            check(access(b,prices,'fleet-supervision')['allowed']==(tier=='msp'),'fleet_scope_mismatch')
            check(not authorize(DB,b,account=A,prices=prices,tenant='foreign-lab',service='managed-reports',now=int(time.time()))['allowed'],'tenant_mismatch')
            mark(tier+'_policy_and_other_tenant_refusal')
            mark(tier+'_two_provider_reads_and_commit_ms',round((time.monotonic()-rt)*1000,2))
            if False:
                out=change('post','/v1/subscriptions/'+sid,tier+'-cancel-scheduled','cancel_at_period_end=true')
                check(out['livemode'] is False and out['id']==sid and out['cancel_at_period_end'] is True,'schedule_cancel_not_observed')
                mark(tier+'_scheduled_signed_sha256',event('customer.subscription.updated',sid))
                check(not access(b,prices,'managed-reports')['allowed'],'cached_access_survived_notice')
                e=reconcile(adapter,b,prices)
                check(e.cancel_at_period_end and access(b,prices,'managed-reports')['allowed'],'paid_period_access_not_preserved')
                mark('scheduled_cancel_preserves_verified_paid_period')
            verify_portal_and_refund(b,prices,adapter,amt)
            out=change('delete','/v1/subscriptions/'+sid,tier+'-cancel')
            check(out['id']==sid and out['livemode'] is False and out['status']=='canceled','cancel_not_observed')
            mark(tier+'_deleted_signed_sha256',event('customer.subscription.deleted',sid))
            check(not access(b,prices,'managed-reports')['allowed'],'notice_did_not_invalidate')
            e=reconcile(adapter,b,prices)
            check(e.status=='canceled' and not access(b,prices,'managed-reports')['allowed'] and not access(b,prices,'fleet-supervision')['allowed'],'cancel_grant_survived')
            mark(tier+'_reconciled_revocation')
        flow=True
    except Exception as exc:
        diagnose(exc)
        label=str(exc); mark('qualification_error',label if re.fullmatch(r'[A-Za-z_-]{1,100}',label) else type(exc).__name__)
        flow=False
    finally:
        clean=True
        for t in trials:
            cid=t['cid']; tier=t['tier']
            if not cid:
                mark(tier+'_customer_creation_uncertain'); clean=False; continue
            try:
                current=get('/v1/customers/'+cid)
                check(fixture(current,'cus_')==cid and current['metadata']['qryptpath_scope']==TAG,'cleanup_customer_scope')
                ss=get('/v1/subscriptions','customer='+cid,'status=all','limit=10')
                check(not ss['has_more'] and len(ss['data'])<=1,'cleanup_sub_count')
                for s in ss['data']:
                    sid=fixture(s,'sub_')
                    check(s['customer']==cid and s['metadata']['qryptpath_scope']==TAG,'cleanup_sub_scope')
                    if s['status'] not in ('canceled','incomplete_expired'):
                        s=change('delete','/v1/subscriptions/'+sid,tier+'-cleanup-cancel')
                    check(s['status'] in ('canceled','incomplete_expired'),'cleanup_sub_terminal')
                    mark(tier+'_fixture_subscription_terminal',s['status'])
                resp=get('/v1/invoices','customer='+cid,'limit=10')
                check(not resp['has_more'] and len(resp['data'])<=1,'cleanup_invoice_count')
                for i in resp['data']:
                    iid=fixture(i,'in_'); check(i['customer']==cid and i['currency']=='cad','cleanup_invoice_scope')
                    if i['status']=='open' and i['amount_paid']==0:
                        i=change('post','/v1/invoices/'+iid+'/void',tier+'-void')
                    if i['status']=='paid':
                        payment=get('/v1/invoice_payments','invoice='+iid,'limit=2')['data']
                        check(len(payment)==1 and payment[0]['invoice']==iid and payment[0]['status']=='paid' and payment[0]['payment']['type']=='payment_intent','cleanup_invoice_payment')
                        intent_id=payment[0]['payment']['payment_intent']
                        check(re.fullmatch('pi_[A-Za-z0-9]+',intent_id),'cleanup_intent_id')
                        pi=get('/v1/payment_intents/'+intent_id)
                        check(fixture(pi,'pi_')==intent_id and pi['customer']==cid and pi['amount_received']==i['amount_paid'],'cleanup_intent_scope')
                        charge=get('/v1/charges/'+pi['latest_charge'])
                        ch=fixture(charge,'ch_')
                        check(charge['customer']==cid and charge['payment_intent']==intent_id and charge['currency']=='cad' and charge['amount']==i['amount_paid'],'cleanup_charge_scope')
                        if not charge['refunded']:
                            check(charge['amount_refunded']==0,'unexpected_preexisting_refund')
                            ref=change('post','/v1/refunds',tier+'-refund','charge='+ch,'amount='+str(i['amount_paid']))
                            check(ref['status']=='succeeded' and ref['charge']==ch and ref.get('livemode') is not True,'test_refund_not_succeeded')
                        charge=get('/v1/charges/'+ch)
                        check(charge['refunded'] and charge['amount_refunded']==i['amount_paid'],'refund_readback')
                        mark(tier+'_test_refund_amount_minor',charge['amount_refunded'])
                        if not (tier=='msp' and flow):
                            try: mark(tier+'_refund_signed_sha256',event('charge.refunded',ch))
                            except RuntimeError: mark(tier+'_refund_signed_not_observed')
                    else: check(i['status']=='void','invoice_not_void')
                res=change('delete','/v1/customers/'+cid,tier+'-cleanup-delete')
                check(res['id']==cid and res['deleted'] is True,'fixture_delete_unverified')
                mark(tier+'_fixture_customer_deleted')
            except Exception as exc:
                label=str(exc); mark(tier+'_cleanup_error',label if re.fullmatch(r'[A-Za-z_-]{1,100}',label) else type(exc).__name__)
                clean=False
        if server_thread:
            server.shutdown(); server_thread.join(2)
        server.server_close()
        if relay.poll() is None:
            relay.terminate()
            try: relay.wait(3)
            except subprocess.TimeoutExpired: relay.kill(); relay.wait(3)
        relay.stdout.close()
        mark('elapsed_seconds',round(time.monotonic()-t0,2))
    return 0 if flow and clean else 1
if __name__=='__main__':
    A,CLI=dedicated_test_profile()
    raise SystemExit(main())
