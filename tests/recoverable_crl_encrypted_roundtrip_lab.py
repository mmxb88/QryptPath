"""R9.4e: separate-UID SQLCipher and recoverable CRL PQ authority."""
import json
import os
from pathlib import Path
import secrets
import select
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import sqlcipher_anchored_portfolio_lab as mutation_lab
from qryptpath.msp_anchored_portfolio import AnchoredPortfolio
from qryptpath.msp_backup_keys import initialize,reference,key_id
from qryptpath.msp_cipher_restore import RestoreExternal,RestoreRegistry
from qryptpath.msp_backup_operator_ipc import BackupOperatorServer
from qryptpath.msp_witness_authority_ipc import WitnessClient
from qryptpath.msp_witnessed_profile import prepare_fresh_entries,open_witnessed_pair
from test_msp_portfolio import document

AUTH=65533
SERVICE=65534
OPERATOR=65532
USER=65531
EXTERNAL=65530
IDENTITY='9'*64
AUTHORITY="""import hashlib,json,os,secrets,ssl,sys
from pathlib import Path
from qryptpath.msp_witness_authority_ipc import WitnessStore
from qryptpath.msp_authority_state_anchor import fresh_commitment,AnchoredWitnessStore,AnchoredWitnessServer
from pqc_recoverable_crl_anchor import RecoverableCRLAuthorityAnchor
from recoverable_crl_roundtrip_fixture import registry as crl_registry
p=Path(sys.argv[1]); entries=json.loads(sys.stdin.readline())
assert os.geteuid()==65533
identity='9'*64
store=WitnessStore.provision(p/'authority'/'witness.db',secrets.token_bytes(32),entries)
initial=fresh_commitment(store,identity)
print(json.dumps({'initial':initial}),flush=True)
port=int(sys.stdin.readline())
pin=hashlib.sha256(ssl.PEM_cert_to_DER_cert((p/'certs'/'server.pem').read_text())).hexdigest()
for path in (p/'external'/'state.db',p/'external'/'crl-registry'/'index.auth',p/'external'/'crl-registry'/'nv-journal.key',p/'external'/'crl-registry'/'witness-journal.key'):
    try: path.read_bytes()
    except PermissionError: pass
    else: raise AssertionError('external private state accessible to witness')
anchor=RecoverableCRLAuthorityAnchor(identity,'127.0.0.1',port,'qryptpath.local',
    ca_file=p/'certs'/'ca.pem',cert_file=p/'certs'/'client.pem',
    key_file=p/'authority'/'client.key',server_pin=pin,
    registry=crl_registry(p,'authority'))
wrapped=AnchoredWitnessStore(store,identity,anchor=anchor)
server=AnchoredWitnessServer(wrapped,p/'authority-socket'/'witness.sock',{s:65534 for s in entries})
with server.listen() as sock:
    while True: server.serve_once(sock)
"""
EXTERNAL_SERVER="""import hashlib,json,os,secrets,socket,ssl,sys
from pathlib import Path
from qryptpath.msp_witness_authority_ipc import WitnessStore
from pqc_recoverable_crl_anchor import RecoverableCRLAnchorServer
from recoverable_crl_roundtrip_fixture import registry as crl_registry
p=Path(sys.argv[1]); initial=json.loads(sys.stdin.readline())
assert os.geteuid()==65530 and initial[0]==0
identity='9'*64
store=WitnessStore.provision(p/'external'/'state.db',secrets.token_bytes(32),{identity:initial[1]})
pin=hashlib.sha256(ssl.PEM_cert_to_DER_cert((p/'certs'/'client.pem').read_text())).hexdigest()
for path in (p/'authority'/'witness.db',p/'authority'/'crl-registry'/'index.auth',p/'authority'/'crl-registry'/'nv-journal.key',p/'authority'/'crl-registry'/'witness-journal.key'):
    try: path.read_bytes()
    except PermissionError: pass
    else: raise AssertionError('witness private state accessible to external authority')
server=RecoverableCRLAnchorServer(store,identity,ca_file=p/'certs'/'ca.pem',
    cert_file=p/'certs'/'server.pem',key_file=p/'external'/'server.key',client_pin=pin,
    registry=crl_registry(p,'external'))
with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
    listener.bind(('127.0.0.1',0)); listener.listen(4)
    print(json.dumps({'port':listener.getsockname()[1]}),flush=True)
    last=0
    while True:
        if server.serve_once(listener):
            seq,_=store.read(identity)
            if seq!=last:
                assert seq==last+1
                print(json.dumps({'external_sequence':seq}),flush=True)
                last=seq
"""
OP="""import json,os,sys
from qryptpath.msp_backup_operator_ipc import BackupOperatorClient
from pathlib import Path
p=Path(sys.argv[1])
assert os.geteuid()==65532
for path in (p/'authority'/'witness.db',p/'service'/'policy'/'policy.db'):
    try: path.read_bytes()
    except PermissionError: pass
    else: raise AssertionError('private file accessible')
print(json.dumps(BackupOperatorClient(p/'service-socket'/'backup.sock',65534).call(sys.argv[2])))
"""


def emit(value):
    print(json.dumps(value),flush=True)


def worker(base,mode):
    assert os.geteuid()==SERVICE
    f=mutation_lab.MutationLab('test_write_read_and_reopen')
    try:
        f.setUp()
        private=base/'service'
        policy_dir,external_dir,data,receipts,out=[private/n for n in ('policy','external','data','receipts','out')]
        for p in (policy_dir,external_dir,data,receipts,out):
            p.mkdir(mode=0o700)
        backup,receipt,storage,service_key=[secrets.token_bytes(32) for _ in range(4)]
        legacy=RestoreExternal.initialize(external_dir/'root.db',f.identity,f.client,
                                         service_key,reference(initialize(backup)))
        registry=RestoreRegistry.initialize(policy_dir/'policy.db',legacy,backup,storage)
        entries=prepare_fresh_entries(f.anchor,legacy)
        emit({'entries':entries})
        assert sys.stdin.readline().strip()=='open'
        witness=WitnessClient(base/'authority-socket'/'witness.sock',AUTH)
        try: (base/'authority'/'witness.db').read_bytes()
        except PermissionError: pass
        else: raise AssertionError('authority database accessible to managed service')
        def reopen():
            return open_witnessed_pair(f.root,legacy.path,f.identity,f.client,
                                       f.key,service_key,witness=witness)
        a,b=reopen()
        p=AnchoredPortfolio(f.f.path,f.f.a,f.f.s,f.f.clock,anchor=a,context=f.context)
        r=RestoreRegistry(registry.path,b,storage)
        server=BackupOperatorServer(p,r,base/'service-socket'/'backup.sock',OPERATOR,USER,
            data_dir=data,receipt_dir=receipts,destination_dir=out,name='snapshot.qpbk',
            destination_name='restored.db',backup_key=backup,receipt_key=receipt)
        ps,bs=a.witness_scope,b.witness_scope
        assert witness.read(ps)[0]==witness.read(bs)[0]==0
        old=f.f.checkpoint()
        emit({'opened':True})
        assert sys.stdin.readline().strip()=='go'
        def mutate():
            assert p.put(f.f.token,'a',document('a'),1)==2
        def deny(op):
            try: op()
            except (OSError,ValueError,EOFError): return
            raise AssertionError('operation unexpectedly admitted')
        if mode in ('roundtrip','nv_recovered_roundtrip'):
            mutate()
            assert witness.read(ps)[0]==2
            deny(lambda: prepare_fresh_entries(f.anchor,legacy))
            with server.listen() as listener:
                listener.settimeout(12)
                emit({'operator_ready':True})
                for _ in range(3):
                    assert server.serve_once(listener)
            assert (out/'restored.db').read_bytes()==f.f.path.read_bytes()
            assert witness.read(bs)[0]==6
            assert witness.read(ps)[0]==2
            reopen()
            emit({'ok':True,'portfolio_counter':2,'policy_counter':6,'restored':True})
        elif mode=='replay':
            saved=[(q,q.read_bytes()) for q in (f.root,f.f.path)]
            mutate()
            for q,raw in saved: q.write_bytes(raw)
            deny(reopen)
            assert witness.read(ps)[0]==2
            emit({'ok':True,'portfolio_counter':2})
        elif mode=='revocation':
            server._dispatch({'op':'stage'})
            server._dispatch({'op':'finish'})
            saved=[(q,q.read_bytes()) for q in (legacy.path,registry.path)]
            r.change(b.read(),revoke=key_id(backup))
            counter=witness.read(bs)[0]
            assert counter>4
            for q,raw in saved: q.write_bytes(raw)
            deny(reopen)
            assert not any(out.iterdir())
            emit({'ok':True,'policy_counter':counter})
        elif mode in ('unavailable','tpm_unavailable','tls_revoked','tls_replay','nv_interrupted','nv_recovered_revoked'):
            deny(mutate)
            assert f.f.checkpoint()==old
            assert not any(data.iterdir())
            emit({'ok':True,'unchanged':True})
        elif mode=='ack_loss':
            advance=witness.advance
            def lose(*args):
                advance(*args)
                raise OSError('simulated loss after acknowledged CAS')
            with patch.object(witness,'advance',side_effect=lose):
                deny(mutate)
            assert f.f.checkpoint()==old
            assert witness.read(ps)[0]==1
            deny(reopen)
            emit({'ok':True,'portfolio_counter':1})
        elif mode=='pending_replay':
            raw=f.root.read_bytes()
            with patch.object(a,'_finish_mutation',side_effect=OSError('lost finish')):
                deny(mutate)
            assert a.read()[2] is True
            assert witness.read(ps)[0]==1
            f.root.write_bytes(raw)
            deny(reopen)
            emit({'ok':True,'portfolio_counter':1})
        else: raise ValueError('unknown test mode')
    finally:
        f.doCleanups()


class IntegrationLab(unittest.TestCase):
    def run_case(self,mode):
        self.assertEqual(os.geteuid(),0)
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp); base.chmod(0o755)
            for name,uid,permissions in (('authority',AUTH,0o700),('authority-socket',AUTH,0o755),
                   ('service',SERVICE,0o700),('service-socket',SERVICE,0o755),('external',EXTERNAL,0o700)):
                q=base/name; q.mkdir(); os.chown(q,uid,uid); q.chmod(permissions)
            certs=base/'certs'; certs.mkdir(mode=0o755)
            # Synthetic PKI only; private leaf keys installed in distinct UID roots.
            with tempfile.TemporaryDirectory() as tempkeys:
                keys=Path(tempkeys)
                def openssl(*args):
                    result=subprocess.run(['openssl',*args],cwd=keys,capture_output=True,
                        timeout=30,env=dict(os.environ,OPENSSL_CONF=os.devnull))
                    if result.returncode:
                        raise RuntimeError('synthetic PKI setup failed: '+result.stderr.decode(errors='replace')[-4000:])
                openssl('req','-x509','-newkey','ML-DSA-65','-nodes','-days','1',
                    '-subj','/CN=QryptPath fictional CA','-keyout','ca.key','-out','ca.pem',
                    '-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign')
                for name,role,uid,serial,directory in (
                    ('client','clientAuth',AUTH,'2','authority'),('server','serverAuth',EXTERNAL,'3','external')):
                    openssl('req','-new','-newkey','ML-DSA-65','-nodes','-subj','/CN='+name,
                        '-keyout',name+'.key','-out',name+'.csr')
                    (keys/(name+'.ext')).write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage='+role+'\n'+('subjectAltName=DNS:qryptpath.local\n' if name=='server' else ''))
                    openssl('x509','-req','-in',name+'.csr','-CA','ca.pem','-CAkey','ca.key',
                        '-set_serial',serial,'-days','1','-extfile',name+'.ext','-out',name+'.pem')
                    dst=base/directory/(name+'.key')
                    dst.write_bytes((keys/(name+'.key')).read_bytes()); dst.chmod(0o600); os.chown(dst,uid,uid)
                (keys/'index.txt').write_text('')
                (keys/'crlnumber').write_text('1000\n')
                (keys/'serial').write_text('1000\n')
                (keys/'issued').mkdir()
                (keys/'ca.cnf').write_text(
                    '[ca]\ndefault_ca=issuer\n[issuer]\n'
                    'database=index.txt\nnew_certs_dir=issued\nserial=serial\n'
                    'crlnumber=crlnumber\ncertificate=ca.pem\nprivate_key=ca.key\n'
                    'default_md=default\ndefault_crl_days=1\ndefault_days=1\n'
                    'policy=names\n[names]\ncommonName=supplied\n')
                openssl('ca','-config','ca.cnf','-gencrl','-batch','-out','good.crl')
                openssl('ca','-config','ca.cnf','-revoke','client.pem','-batch')
                openssl('ca','-config','ca.cnf','-gencrl','-batch','-out','revoked.crl')
                for name in ('good.crl','revoked.crl'):
                    dst=certs/name
                    dst.write_bytes((keys/name).read_bytes()); dst.chmod(0o444)
                for name in ('ca','client','server'):
                    dst=certs/(name+'.pem')
                    dst.write_bytes((keys/(name+'.pem')).read_bytes()); dst.chmod(0o444)
            procs=[]
            def spawn(args,uid):
                p=subprocess.Popen(args,user=uid,group=uid,extra_groups=[],stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1)
                procs.append(p); return p
            def line(p):
                self.assertTrue(select.select([p.stdout],[],[],20)[0],'worker timeout')
                raw=p.stdout.readline()
                if not raw:
                    self.fail('worker ended: '+p.stderr.read())
                return json.loads(raw)
            def send(p,s):
                p.stdin.write(s+'\n'); p.stdin.flush()
            def stop(p):
                if p.poll() is None:
                    p.terminate()
                    try: p.wait(timeout=3)
                    except subprocess.TimeoutExpired: p.kill(); p.wait()
            try:
                simulators={}
                def registry_command(role,uid,operation):
                    result=subprocess.run([sys.executable,str(Path(__file__).with_name('recoverable_crl_roundtrip_fixture.py')),
                        str(base),role,operation],user=uid,group=uid,extra_groups=[],
                        capture_output=True,text=True,timeout=20)
                    self.assertEqual(result.returncode,0,result.stdout+result.stderr)
                for role,uid in (('authority',AUTH),('external',EXTERNAL)):
                    root=base/role/'crl-registry'
                    root.mkdir(mode=0o700); os.chown(root,uid,uid)
                    state=root/'tpm'; state.mkdir(mode=0o700); os.chown(state,uid,uid)
                    active=root/'active.crl'
                    active.write_bytes((certs/'good.crl').read_bytes()); active.chmod(0o600); os.chown(active,uid,uid)
                    sock=root/'tpm.sock'
                    proc=spawn(['swtpm','socket','--tpm2','--tpmstate','dir='+str(state),
                        '--server','type=unixio,path='+str(sock),
                        '--ctrl','type=unixio,path='+str(sock)+'.ctrl',
                        '--flags','not-need-init,startup-clear'],uid)
                    simulators[role]=proc
                    for _ in range(200):
                        if sock.is_socket() and Path(str(sock)+'.ctrl').is_socket(): break
                        if proc.poll() is not None: self.fail(proc.stderr.read())
                        time.sleep(.01)
                    else: self.fail('simulator socket timeout')
                    registry_command(role,uid,'init')
                service=spawn([sys.executable,__file__,'worker',str(base),mode],SERVICE)
                entries=line(service)['entries']
                self.assertEqual(len(entries),2)
                authority=spawn([sys.executable,'-c',AUTHORITY,str(base)],AUTH)
                send(authority,json.dumps(entries))
                initial=line(authority)['initial']
                self.assertEqual(initial[0],0)
                external=spawn([sys.executable,'-c',EXTERNAL_SERVER,str(base)],EXTERNAL)
                send(external,json.dumps(initial))
                send(authority,str(line(external)['port']))
                for _ in range(200):
                    if (base/'authority-socket'/'witness.sock').is_socket(): break
                    if authority.poll() is not None: self.fail(authority.stderr.read())
                    time.sleep(.02)
                else: self.fail('authority timeout')
                send(service,'open')
                self.assertEqual(line(service),{'opened':True})
                if mode=='unavailable': stop(external)
                if mode=='tpm_unavailable': stop(simulators['external'])
                if mode=='nv_interrupted': registry_command('external',EXTERNAL,'interrupt')
                # No application request is in flight: worker waits for go.
                # Explicit fixture-only recovery before resuming RPCs.
                if mode=='nv_recovered_roundtrip':
                    registry_command('external',EXTERNAL,'interrupt_before')
                    registry_command('external',EXTERNAL,'recover_before')
                if mode=='nv_recovered_revoked':
                    registry_command('external',EXTERNAL,'interrupt')
                    registry_command('external',EXTERNAL,'recover_after')
                if mode in ('tls_revoked','tls_replay'):
                    root=base/'external'/'crl-registry'
                    saved=[(root/name,(root/name).read_bytes()) for name in ('registry.db','history.json')]
                    registry_command('external',EXTERNAL,'revoke')
                    if mode=='tls_replay':
                        for path,raw in saved: path.write_bytes(raw)
                send(service,'go')
                if mode in ('roundtrip','nv_recovered_roundtrip'):
                    self.assertEqual(line(service),{'operator_ready':True})
                    for op in ('stage','finish','restore'):
                        result=subprocess.run([sys.executable,'-c',OP,str(base),op],user=OPERATOR,
                            group=OPERATOR,extra_groups=[],capture_output=True,text=True,timeout=15)
                        self.assertEqual(result.returncode,0,result.stderr)
                        self.assertEqual(json.loads(result.stdout),
                            {'operation':op,'restore_executed':op=='restore','runtime_authorized':False})
                result=line(service)
                self.assertTrue(result['ok'])
                self.assertEqual(service.wait(timeout=10),0,service.stderr.read())
                stop(external)
                observed=[json.loads(raw)['external_sequence'] for raw in external.stdout if raw.strip()]
                target={'roundtrip':8,'nv_recovered_roundtrip':8,'nv_recovered_revoked':0,'replay':2,'revocation':result.get('policy_counter',0),
                        'unavailable':0,'tpm_unavailable':0,'tls_revoked':0,'tls_replay':0,'nv_interrupted':0,'ack_loss':1,'pending_replay':1}[mode]
                self.assertEqual(observed,list(range(1,target+1)))
                print('RECOVERABLE_PQ_ENCRYPTED_CASE',json.dumps(dict(mode=mode,external_sequence=target,**result)),flush=True)
                return result
            finally:
                for p in procs:
                    stop(p)
                    for stream in (p.stdin,p.stdout,p.stderr): stream.close()

    def test_roundtrip_four_active_uids(self):
        self.assertEqual(self.run_case('roundtrip')['policy_counter'],6)

    def test_replayed_portfolio_denied(self):
        self.assertEqual(self.run_case('replay')['portfolio_counter'],2)

    def test_revoked_policy_replay_denied(self):
        self.assertGreater(self.run_case('revocation')['policy_counter'],4)

    def test_authority_unavailable(self):
        self.assertTrue(self.run_case('unavailable')['unchanged'])

    def test_tpm_unavailable(self):
        self.assertTrue(self.run_case('tpm_unavailable')['unchanged'])

    def test_tls_revoked(self):
        self.assertTrue(self.run_case('tls_revoked')['unchanged'])

    def test_tls_registry_history_and_crl_replay(self):
        self.assertTrue(self.run_case('tls_replay')['unchanged'])

    def test_nv_interrupted_rotation_blocks_mutation(self):
        self.assertTrue(self.run_case('nv_interrupted')['unchanged'])

    def test_pre_extend_recovery_encrypted_roundtrip(self):
        self.assertTrue(self.run_case('nv_recovered_roundtrip')['restored'])

    def test_post_extend_recovery_revocation_blocks_mutation(self):
        self.assertTrue(self.run_case('nv_recovered_revoked')['unchanged'])

    def test_post_cas_loss_blocks_reopen(self):
        self.assertEqual(self.run_case('ack_loss')['portfolio_counter'],1)

    def test_ready_replay_after_pending(self):
        self.assertEqual(self.run_case('pending_replay')['portfolio_counter'],1)


if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='worker':
        worker(Path(sys.argv[2]),sys.argv[3])
    else:
        suite=unittest.defaultTestLoader.loadTestsFromTestCase(IntegrationLab)
        assert suite.countTestCases()==12
        r=unittest.TextTestRunner(verbosity=2).run(suite)
        if not r.wasSuccessful() or r.testsRun!=12 or r.skipped or r.expectedFailures:
            raise SystemExit(1)
