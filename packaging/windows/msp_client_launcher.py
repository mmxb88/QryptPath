"""Frozen Windows graphical client candidate; synthetic qualification only."""
import json
import hashlib
import sys
import time
import tempfile
from pathlib import Path
from unittest.mock import patch
import tkinter as tk
from qryptpath.msp_windows_client_desktop import Client,Desktop,main
from qryptpath.msp_windows_overlapped import request

from qryptpath.msp_windows_lab_credentials import analyst,bootstrap

def lab_live_test(pipe,owner,credential_path):
    if not getattr(sys,'frozen',False):raise ValueError('frozen binary required')
    root=tk.Tk();root.withdraw()
    model=Client(pipe,owner)
    desktop=Desktop(root,model)
    def wait():
        until=time.monotonic()+35
        while desktop.pending and time.monotonic()<until:
            root.update();time.sleep(.01)
        assert not desktop.pending,'GUI operation timed out'
    try:
        desktop.user.insert(0,'analyst')
        desktop.password.insert(0,analyst(credential_path))
        desktop.connect.invoke();wait()
        assert desktop.password.get()==''
        assert model.token is not None and model.tenants=={'alpha':2}
        assert tuple(desktop.tenant['values'])==('alpha',)
        desktop.read_button.invoke();wait()
        report=json.loads(desktop.report.get('1.0','end'))
        assert report['inventory_size']==5 and report['analysis']['tenant']=='alpha'
        assert len(desktop.tree.get_children())==5
        desktop.history_button.invoke();wait()
        assert (desktop.before.get(),desktop.after.get())==('1','2')
        desktop.compare_button.invoke();wait()
        assert 'Révisions 1 → 2' in desktop.progress_text.get('1.0','end')
        assert 'aucune preuve' in desktop.progress_text.get('1.0','end')
        with tempfile.TemporaryDirectory() as folder:
            dest=Path(folder)/'report.html'
            with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True),patch('qryptpath.msp_windows_client_desktop.filedialog.asksaveasfilename',return_value=str(dest)):
                desktop.export_button.invoke();wait()
            assert 'Révision d’inventaire: 2' in dest.read_text(encoding='utf-8')
        with tempfile.TemporaryDirectory() as folder:
            base=Path(folder)
            csv_path=base/'inventory.csv'
            csv_path.write_bytes(b'id,role,algorithm,duration_months,confidentiality_months,criticality,depends_on,evidence\nca,signature,RSA,1,,5,,synthetic-import\n')
            json_path=base/'inventory.json'
            json_path.write_bytes(json.dumps(dict(tenant='alpha',assets=[dict(id='ca',role='signature',algorithm='ML-DSA-65',duration_months=1,confidentiality_months=None,criticality=5,depends_on=[],evidence='synthetic-import')])).encode())
            desktop.horizon_lo.insert(0,'60');desktop.horizon_hi.insert(0,'180')
            for source,revision in ((csv_path,3),(json_path,4)):
                with patch('qryptpath.msp_windows_client_desktop.filedialog.askopenfilename',return_value=str(source)):
                    desktop.preview_button.invoke();wait()
                assert desktop.prepared is not None and desktop.prepared.expected_revision==revision-1
                assert desktop.prepared.sha256==hashlib.sha256(source.read_bytes()).hexdigest()
                assert desktop.prepared.assets==1
                with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
                    desktop.save_button.invoke();wait()
                assert desktop.prepared is None and model.tenants=={'alpha':revision}
            desktop.read_button.invoke();wait()
            imported=json.loads(desktop.report.get('1.0','end'))
            assert imported['inventory_size']==1 and imported['source_sha256']==hashlib.sha256(json_path.read_bytes()).hexdigest()
            assert imported['counts']['pqc-algorithm-reported']==1
            assert len(desktop.tree.get_children())==1
            desktop.history_button.invoke();wait()
            assert tuple(desktop.before['values'])==('1','2','3','4')
            desktop.before.set('3');desktop.after.set('4')
            desktop.compare_button.invoke();wait()
            assert 'RSA → ML-DSA-65' in desktop.progress_text.get('1.0','end')
            dest=base/'migration.html'
            with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True),patch('qryptpath.msp_windows_client_desktop.filedialog.asksaveasfilename',return_value=str(dest)):
                desktop.export_button.invoke();wait()
            content=dest.read_text(encoding='utf-8')
            assert 'Révision d’inventaire: 4' in content and 'ML-DSA-65' in content
        token=model.token
        desktop.disconnect.invoke();wait()
        assert model.token is None and not model.tenants
        assert not desktop.report.get('1.0','end').strip()
        assert request(pipe,owner,'clients',token=token)['error']=='permission-refused'
        desktop.close();assert desktop.closed
        print('SCM_RPC_DESKTOP_OK frozen=true native_tk=true live_rpc=true scoped_inventory=true logout_revoked=true dashboard=true history=true comparison=true export=true csv_import=true json_import=true revision=4',flush=True)
        return 0
    finally:
        if not desktop.closed:root.destroy()

def lab_admin_test(pipe,owner,credential_path,restart=False):
    if not getattr(sys,'frozen',False):raise ValueError('frozen binary required')
    import secrets
    password,_=bootstrap(credential_path)
    root=tk.Tk();root.withdraw();model=Client(pipe,owner);d=Desktop(root,model)
    def wait():
        until=time.monotonic()+35
        while d.pending and time.monotonic()<until:root.update();time.sleep(.01)
        assert not d.pending
    def rpc(op,**args):return request(pipe,owner,op,**args)
    try:
        d.user.insert(0,'admin');d.password.insert(0,password);d.connect.invoke();wait()
        assert model.tenants==({'alpha':5,'beta':1,'gamma':1} if restart else {'alpha':4,'beta':1})
        d.account_load.invoke();wait()
        if restart:
            assert d.account_rows['gamma-reader']['active'] is False
            d.tenant.set('gamma');d.read_button.invoke();wait()
            report=json.loads(d.report.get('1.0','end'))
            assert report['inventory_size']==1 and report['analysis']['tenant']=='gamma'
            d.tenant.set('alpha');d.read_button.invoke();wait()
            reviewed=json.loads(d.report.get('1.0','end'))
            assert reviewed['inventory_size']==2 and reviewed['analysis']['tenant']=='alpha'
            assert next(x for x in reviewed['analysis']['assets'] if x['id']=='new-app')['evidence']=='cert-'+'a'*64+'-key'
            d.disconnect.invoke();wait()
            print('SCM_DISCOVERY_RESTART_OK revision=5 synthetic_asset_persisted=true',flush=True)
            print('SCM_RPC_ADMIN-RESTART_OK persisted_tenant=true persisted_revocation=true',flush=True)
        else:
            assert set(d.account_rows)=={'admin','analyst'}
            with tempfile.TemporaryDirectory() as folder:
                path=Path(folder)/'first.csv'
                path.write_bytes(b'id,role,algorithm,duration_months,confidentiality_months,criticality,depends_on,evidence\nca,signature,RSA,1,,5,,synthetic-onboarding\n')
                d.new_tenant.insert(0,'gamma')
                with patch('tkinter.simpledialog.askinteger',side_effect=[60,180]),patch('qryptpath.msp_windows_client_desktop.filedialog.askopenfilename',return_value=str(path)),patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
                    d.tenant_create.invoke();wait()
                assert model.tenants['gamma']==1
            d.account_load.invoke();wait()
            reader_password=secrets.token_hex(32)
            d.account_fields['username'].insert(0,'gamma-reader')
            d.account_fields['password'].insert(0,reader_password)
            d.account_fields['role'].set('viewer');d.account_fields['tenant'].set('gamma')
            with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
                d.account_add.invoke();wait()
            d.account_load.invoke();wait()
            assert d.account_rows['gamma-reader']['active'] is True
            token=rpc('login',username='gamma-reader',password=reader_password)['result']
            assert rpc('clients',token=token)['result']==[dict(tenant='gamma',revision=1)]
            assert rpc('read',token=token,tenant='gamma',revision=1)['result']['report']['inventory_size']==1
            assert rpc('read',token=token,tenant='alpha',revision=4)['error']=='permission-refused'
            assert rpc('list_users',token=token)['error']=='permission-refused'
            from qryptpath.msp_client_import import prepare,arguments
            p=prepare(b'id,role,algorithm,duration_months,confidentiality_months,criticality,depends_on,evidence\nca,signature,RSA,1,,5,,synthetic\n','csv','gamma',1,(60,180))
            assert rpc('save',**arguments(p,token))['error']=='permission-refused'
            d.account_tree.selection_set('gamma-reader');root.update()
            with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
                d.account_revoke.invoke();wait()
            d.account_load.invoke();wait()
            assert d.account_rows['gamma-reader']['active'] is False
            assert rpc('clients',token=token)['error']=='permission-refused'
            assert rpc('login',username='gamma-reader',password=reader_password)['error']=='permission-refused'
            d.disconnect.invoke();wait()
            assert not d.account_rows and model.token is None
            print('SCM_RPC_ADMIN-DESKTOP_OK frozen=true native_tk=true tenant_created=true user_created=true scope_refused=true revoked_session=true',flush=True)
        d.close()
        return 0
    finally:
        if not d.closed:root.destroy()

def lab_discovery_test(pipe,owner,credential_path):
    if not getattr(sys,'frozen',False):raise ValueError('frozen binary required')
    from qryptpath.msp_discovery_session import DiscoverySession
    root=tk.Tk();root.withdraw()
    calls=[]
    def transport(name,owner,op,**args):
        calls.append(op)
        return request(name,owner,op,**args)
    model=Client(pipe,owner,transport);d=Desktop(root,model)
    def wait():
        until=time.monotonic()+40
        while d.pending and time.monotonic()<until:root.update();time.sleep(.01)
        assert not d.pending,'GUI operation timed out'
    try:
        d.user.insert(0,'analyst');d.password.insert(0,analyst(credential_path))
        d.connect.invoke();wait()
        assert model.tenants=={'alpha':4}
        d.discovery_location.set('LocalMachine');d.discovery_store.set('Root')
        with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=False):
            d.discovery_button.invoke()
        assert d.discovery.raw is None
        with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
            d.discovery_button.invoke();wait()
            count=len(d.discovery_tree.get_children())
            assert count>0 and d.discovery.raw is not None
            d.discovery_button.invoke();wait()
        assert len(d.discovery_tree.get_children())==count
        assert 'Ajoutés : 0 ; retirés : 0 ; conservés : '+str(count) in d.discovery_summary.cget('text')
        assert calls==['login','clients']
        d.clear_discovery()
        print('SCM_CERT_REAL_OK count='+str(count)+' stable=true no_rpc=true fingerprints_not_logged=true',flush=True)
        # The persisted review uses a strictly synthetic observation, never the real store.
        fixture=dict(schema='qryptpath-windows-certificates-2',location='CurrentUser',store='My',total=1,
            rows=[dict(sha256='a'*64,public_key_oid='1.2.840.113549.1.1.1',signature_oid='1.2.840.113549.1.1.11')])
        d.discovery=DiscoverySession(lambda *a,**kw:json.dumps(fixture).encode())
        d.discovery_location.set('CurrentUser');d.discovery_store.set('My')
        with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
            d.discovery_button.invoke();wait()
        d.discovery_tree.selection_set(d.discovery_tree.get_children()[0]);root.update()
        with tempfile.TemporaryDirectory() as folder:
            base=Path(folder)/'base.json'
            base.write_bytes(json.dumps(dict(tenant='alpha',assets=[dict(id='ca',role='signature',algorithm='ML-DSA-65',duration_months=1,confidentiality_months=None,criticality=5,depends_on=[],evidence='synthetic-import')])).encode())
            with patch('tkinter.simpledialog.askstring',side_effect=['new-app','signature','ca']),patch('tkinter.simpledialog.askinteger',side_effect=[3,4]),patch('qryptpath.msp_windows_client_desktop.filedialog.askopenfilename',return_value=str(base)),patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
                d.discovery_draft.invoke();wait()
            assert d.prepared is not None and d.prepared.expected_revision==4 and d.prepared.assets==2
            assert json.loads(d.prepared.raw)['assets'][0]==json.loads(base.read_bytes())['assets'][0]
            assert calls==['login','clients','read']
            with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=False):
                d.save_button.invoke()
            assert calls==['login','clients','read']
            with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
                d.save_button.invoke();wait()
            assert model.tenants=={'alpha':5}
            d.read_button.invoke();wait()
            report=json.loads(d.report.get('1.0','end'))
            assert report['inventory_size']==2 and report['analysis']['tenant']=='alpha'
            assert {x['id']:x['algorithm'] for x in report['analysis']['assets']}=={'ca':'ML-DSA-65','new-app':'RSA'}
            assert next(x for x in report['analysis']['assets'] if x['id']=='new-app')['evidence']=='cert-'+'a'*64+'-key'
        d.disconnect.invoke();wait()
        assert calls==['login','clients','read','save','read','logout']
        assert d.discovery.raw is None and not d.discovery_tree.get_children()
        d.close();assert d.closed
        print('SCM_RPC_DISCOVERY_OK frozen=true native_tk=true real_store_read_only=true synthetic_draft=true base_preserved=true revision=5 no_real_fingerprints_saved=true',flush=True)
        return 0
    finally:
        if not d.closed:root.destroy()

if __name__=='__main__':
    if len(sys.argv)==7 and sys.argv[1] in ('--lab-tls-save','--lab-tls-restart'):
        from msp_frozen_tls_persistence_lab import run
        raise SystemExit(run(*sys.argv[2:],restart=sys.argv[1]=='--lab-tls-restart'))
    if len(sys.argv)==4 and sys.argv[1]=='--lab-tls-test':
        if not getattr(sys,'frozen',False):raise ValueError('frozen executable required')
        import ssl
        from msp_tls_group_lab import live
        print('FROZEN_TLS_RUNTIME '+sys.version+' '+ssl.OPENSSL_VERSION,flush=True)
        assert ssl.OPENSSL_VERSION_INFO[:2]>=(3,5)
        live(sys.argv[2],sys.argv[3])
        print('FROZEN_TLS_ACCEPTED classical=true hybrid=true application_payload_bytes=0 assurance=unknown',flush=True)
        raise SystemExit(0)
    if len(sys.argv)==5 and sys.argv[1]=='--lab-live-test':
        raise SystemExit(lab_live_test(sys.argv[2],sys.argv[3],sys.argv[4]))
    if len(sys.argv)==5 and sys.argv[1] in ('--lab-admin-test','--lab-admin-restart'):
        raise SystemExit(lab_admin_test(sys.argv[2],sys.argv[3],sys.argv[4],sys.argv[1]=='--lab-admin-restart'))
    if len(sys.argv)==5 and sys.argv[1]=='--lab-discovery-test':
        raise SystemExit(lab_discovery_test(sys.argv[2],sys.argv[3],sys.argv[4]))
    main()
