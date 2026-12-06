"""Frozen, loopback-only TLS observation -> manual draft -> SCM SQLCipher proof."""
import hashlib
import json
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import threading
import time
import tkinter as tk
from unittest.mock import patch

from qryptpath.msp_discovery_draft import append_draft
from qryptpath.msp_tls_discovery import observe
from qryptpath.msp_windows_client_desktop import Client, Desktop
from qryptpath.msp_windows_lab_credentials import analyst
from qryptpath.msp_windows_overlapped import request


def base_revision_five():
    base=json.dumps(dict(tenant='alpha',assets=[dict(id='ca',role='signature',algorithm='ML-DSA-65',duration_months=1,confidentiality_months=None,criticality=5,depends_on=[],evidence='synthetic-import')])).encode()
    fixture=dict(schema='qryptpath-windows-certificates-2',location='CurrentUser',store='My',total=1,rows=[dict(sha256='a'*64,public_key_oid='1.2.840.113549.1.1.1',signature_oid='1.2.840.113549.1.1.11')])
    return append_draft(json.dumps(fixture).encode(),'a'*64,base,'json','alpha',4,(60,180),hashlib.sha256(base).hexdigest(),asset_id='new-app',role='signature',duration=3,criticality=4,confidentiality=None,dependencies=['ca'],confirmed=True).raw


def run(pipe,owner,credential,cert,key,restart=False):
    if not getattr(sys,'frozen',False):raise ValueError('frozen client required')
    calls=[]
    def rpc(name,sid,op,**args):
        calls.append(op)
        return request(name,sid,op,**args)
    root=tk.Tk();root.withdraw();model=Client(pipe,owner,transport=rpc);d=Desktop(root,model)
    def wait():
        until=time.monotonic()+35
        while d.pending and time.monotonic()<until:
            root.update();time.sleep(.01)
        assert not d.pending,'GUI timeout'
    def check_report():
        d.read_button.invoke();wait()
        report=json.loads(d.report.get('1.0','end'))
        assert report['inventory_size']==3 and report['analysis']['tenant']=='alpha'
        rows={r['id']:r for r in report['analysis']['assets']}
        assert set(rows)=={'ca','new-app','tls-loopback'}
        assert rows['ca']['algorithm']=='ML-DSA-65' and rows['new-app']['evidence']=='cert-'+'a'*64+'-key'
        row=rows['tls-loopback']
        assert row['algorithm']=='X25519MLKEM768' and row['classification']=='unknown-review-required'
        assert report['migration_authorized'] is False
        return row['evidence'],report['source_sha256']
    try:
        d.user.insert(0,'analyst');d.password.insert(0,analyst(credential));d.connect.invoke();wait()
        assert model.tenants=={'alpha':6 if restart else 5}
        if restart:
            evidence,sha=check_report()
            d.disconnect.invoke();wait()
            assert calls==['login','clients','read','logout']
            print('SCM_RPC_TLS-RESTART_OK revision=6 evidence='+evidence+' source_sha256='+sha,flush=True)
        else:
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(cert,key);ctx.set_groups('X25519MLKEM768');ctx.num_tickets=0
            results=[]
            with socket.socket() as listener:
                listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(6)
                port=listener.getsockname()[1]
                def serve():
                    try:
                        conn,_=listener.accept()
                        with conn:
                            conn.settimeout(5)
                            with ctx.wrap_socket(conn,server_side=True) as tls:results.append((tls.group(),tls.recv(1)))
                    except Exception as exc:results.append(type(exc).__name__)
                d.tls_host.insert(0,'127.0.0.1');d.tls_port.delete(0,'end');d.tls_port.insert(0,str(port))
                def actual(host,requested_port,*,authorized):
                    assert (host,requested_port)==('127.0.0.1',port) and authorized is True
                    return observe(host,requested_port,authorized=True,cafile=cert)
                with patch('qryptpath.msp_windows_client_desktop.observe_tls',side_effect=actual) as observer:
                    with patch('tkinter.messagebox.askyesno',return_value=False):d.tls_button.invoke();wait()
                    observer.assert_not_called()
                    worker=threading.Thread(target=serve,daemon=True);worker.start()
                    try:
                        with patch('tkinter.messagebox.askyesno',return_value=True):d.tls_button.invoke();wait()
                    finally:worker.join(8)
                    observer.assert_called_once()
                assert not worker.is_alive() and len(results)==1 and isinstance(results[0],tuple)
                assert results[0][0].lower()=='x25519mlkem768' and results[0][1]==b''
            obs=d.tls_result
            assert obs['negotiated_key_exchange']=='X25519MLKEM768' and obs['certificate_hostname_verified'] is True
            assert obs['pqc_status']=='unknown' and obs['migration_authorized'] is False
            assert calls==['login','clients']
            expected='tls-'+hashlib.sha256(json.dumps(obs,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()+'-kex'
            with tempfile.TemporaryDirectory() as folder:
                path=Path(folder)/'base.json';path.write_bytes(base_revision_five())
                with patch('tkinter.messagebox.askyesno',return_value=False):d.tls_draft.invoke();wait()
                assert d.prepared is None and calls==['login','clients']
                with patch('tkinter.simpledialog.askstring',side_effect=['tls-loopback','120','ca']),patch('tkinter.simpledialog.askinteger',side_effect=[3,4]),patch('tkinter.filedialog.askopenfilename',return_value=str(path)),patch('tkinter.messagebox.askyesno',return_value=True):
                    d.tls_draft.invoke();wait()
                p=d.prepared
                assert p is not None and p.expected_revision==5 and p.assets==3
                assert json.loads(p.raw)['assets'][:-1]==json.loads(path.read_bytes())['assets']
                assert json.loads(p.raw)['assets'][-1]['evidence']==expected
                assert b'127.0.0.1' not in p.raw and obs['certificate_sha256'].encode() not in p.raw
                assert calls==['login','clients','read']
                with patch('tkinter.messagebox.askyesno',return_value=False):d.save_button.invoke();wait()
                assert calls==['login','clients','read'] and model.tenants=={'alpha':5}
                with patch('tkinter.messagebox.askyesno',return_value=True):d.save_button.invoke();wait()
                assert model.tenants=={'alpha':6} and d.prepared is None
                evidence,sha=check_report()
                assert (evidence,sha)==(expected,p.sha256)
            d.disconnect.invoke();wait()
            assert calls==['login','clients','read','save','read','logout']
            print('SCM_RPC_TLS-SAVE_OK revision=6 evidence='+evidence+' source_sha256='+sha+' hybrid=true application_payload_bytes=0 manual_review=true',flush=True)
        assert model.token is None
        d.close();return 0
    finally:
        if not d.closed:root.destroy()
