"""Alpha5.13 frozen-only desktop integration laboratory; never distribute."""
import hashlib,json,sys,time,tempfile
import tkinter as tk
from unittest.mock import patch
from pathlib import Path
from qryptpath.msp_windows_pipe import Native
from qryptpath.msp_windows_overlapped import request
from qryptpath.msp_windows_lab_credentials import analyst
from qryptpath.msp_windows_client_desktop import Client,Desktop,Refused
from qryptpath.msp_dashboard import dashboard

def deny_file(path):
    try:
        with Path(path).open('rb') as f:f.read(1)
    except PermissionError:return
    raise AssertionError('private test file accessible')

def run(role,name,pipe,owner,client,outsider,private):
    import qryptpath.msp_windows_client_desktop as module
    if not getattr(sys,'frozen',False):
        raise ValueError('frozen laboratory executable required')
    bundle=Path(sys._MEIPASS).resolve()
    if not Path(module.__file__).resolve().is_relative_to(bundle):
        raise ValueError('desktop module must be bundled')
    p=Path(private)
    assert len({owner,client,outsider})==3 and Native().current_sid()==client
    for n in ('workspace','registry','audit'):
        deny_file(p/(n+'.db'));deny_file(p/(n+'.key'))
    for n in ('archive','successor'):
        deny_file(p/(n+'.db'))
    for n in ('archive','catalog','next'):
        deny_file(p/(n+'.key'))
    for n in ('active-archive','third'):
        deny_file(p/(n+'.db'));deny_file(p/(n+'.key'))
    deny_file(p.parent/'anchors'/'rotation.json')
    # Keep the same six RPC operations per cycle as the qualified API harness.
    # Only dialog decisions are controlled; the transport and widgets are real.
    if role not in ('first','restart'):raise ValueError('role refused')
    desktop=Client(pipe,owner)
    root=tk.Tk()
    root.withdraw()
    ui=Desktop(root,desktop)
    def await_result():
        end=time.monotonic()+20
        while ui.pending and time.monotonic()<end:
            root.update();time.sleep(.01)
        assert not ui.pending,'desktop operation timed out'
        root.update()
    def invoke(button):
        assert str(button.cget('state'))=='normal','unexpected disabled control'
        button.invoke();await_result()
    try:
        ui.user.insert(0,'analyst')
        ui.password.insert(0,analyst(p.parent/'client-private'/'analyst.json'))
        invoke(ui.connect)
        assert ui.password.get()=='' and ui.tenant.get()=='alpha'
        revision=1 if role=='first' else 2
        assert desktop.tenants=={'alpha':revision}
        fixture=json.loads((bundle/'synthetic.json').read_bytes())
        fixture['tenant']='alpha'
        fixture['assets'][0]['duration_months']=9
        raw=json.dumps(fixture).encode()
        expected=hashlib.sha256(raw).hexdigest()
        if role=='first':
            with tempfile.TemporaryDirectory(prefix='qp-gui-fixture-') as folder:
                source=Path(folder).resolve()/'inventory.json';source.write_bytes(raw)
                ui.horizon_lo.insert(0,'60');ui.horizon_hi.insert(0,'180')
                with patch('qryptpath.msp_windows_client_desktop.filedialog.askopenfilename',return_value=str(source)):
                    invoke(ui.preview_button)
                assert ui.prepared is not None and ui.prepared.sha256==expected
                assert ui.prepared.expected_revision==1 and desktop.tenants=={'alpha':1}
                with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=False):
                    invoke(ui.save_button)
                assert desktop.tenants=={'alpha':1} and ui.prepared is not None
                with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
                    invoke(ui.save_button)
                assert desktop.tenants=={'alpha':2} and ui.prepared is None
                assert '2 enregistrée' in ui.status.cget('text')
        invoke(ui.read_button)
        report=json.loads(ui.report.get('1.0','end'))
        assert report['source_sha256']==expected
        model=dashboard(report,'alpha')
        assert model['size']==len(fixture['assets']) and model['horizon']==[60,180]
        assert len(ui.tree.get_children())==model['size']
        assert model['critical_path']>=9 and 'alpha' in ui.metrics.cget('text')
        ui.tree.selection_set(ui.tree.get_children()[0]);root.update();ui.select_asset()
        assert 'Dépendances' in ui.detail.cget('text')
        if role=='restart':
            invoke(ui.history_button)
            assert set(ui.history_rows)=={1,2}
            assert '2 révision(s)' in ui.progress_text.get('1.0','end')
        try:desktop.read('beta')
        except Refused:pass
        else:raise AssertionError('local tenant restriction failed')
        denied=request(pipe,owner,'read',token=desktop.token,tenant='beta',revision=1)
        assert denied['error']=='permission-refused' and denied['ok'] is False
        invoke(ui.disconnect)
        assert desktop.token is None and desktop.tenants=={}
        assert not ui.tree.get_children() and not ui.history_rows
        assert not ui.report.get('1.0','end').strip()
        assert not ui.progress_text.get('1.0','end').strip()
        assert ui.tenant.get()=='' and ui.password.get()==''
        ui.close()
        assert ui.closed
    finally:
        if not ui.closed:
            # Failed campaigns must not claim successful session cleanup.
            try:root.destroy()
            except tk.TclError:pass
    print('SCM_RPC_'+role.upper()+'_OK desktop_widgets=true frozen_client=true revision=2 tenant_isolated=true report_digest_verified=true',flush=True)

if __name__=='__main__':
    if len(sys.argv)!=8:raise SystemExit(2)
    run(*sys.argv[1:])
