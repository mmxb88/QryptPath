"""TLS desktop consent and scope contracts; network handshake tested separately on loopback."""
import time,unittest,tkinter as tk
from unittest.mock import patch
import msp_windows_client_desktop_lab as base
from qryptpath.msp_windows_client_desktop import Client,Desktop

class TLSGuiTests(unittest.TestCase):
    def setUp(self):
        self.calls=[]
        def transport(name,owner,op,**args):
            self.calls.append(op)
            if op=='login':return dict(ok=True,result=base.TOKEN)
            if op=='clients':return dict(ok=True,result=[dict(tenant='alpha',revision=1)])
            if op=='logout':return dict(ok=True,result=None)
            raise AssertionError(op)
        self.root=tk.Tk();self.root.withdraw()
        self.d=Desktop(self.root,Client(base.NAME,base.OWNER,transport))
        self.addCleanup(self.close)
        self.d.user.insert(0,'analyst');self.d.password.insert(0,'synthetic-password')
        self.d.connect.invoke();self.wait()
    def wait(self):
        deadline=time.monotonic()+10
        while self.d.pending and time.monotonic()<deadline:self.root.update();time.sleep(.01)
        self.assertFalse(self.d.pending)
    def close(self):
        if not self.d.closed:self.d.close();self.wait()
        if not self.d.closed:self.d.close()
    def endpoint(self,host):
        self.d.tls_host.delete(0,'end');self.d.tls_host.insert(0,host)
    def test_invalid_and_cancel_no_connection(self):
        with patch('qryptpath.msp_windows_client_desktop.observe_tls') as observe,patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=False) as confirm:
            self.endpoint('https://invalid.example');self.d.tls_button.invoke()
            confirm.assert_not_called()
            self.endpoint('example.test');self.d.tls_button.invoke()
            confirm.assert_called_once();observe.assert_not_called()
        self.assertEqual(self.calls,['login','clients'])
    def test_success_and_clear(self):
        self.endpoint('Example.TEST')
        r=dict(host='example.test',port=443,protocol='TLSv1.3',cipher_suite='TLS_AES_256_GCM_SHA384',certificate_sha256='a'*64,observed_at='2026-12-06T00:00:00+00:00')
        with patch('qryptpath.msp_windows_client_desktop.observe_tls',return_value=r) as observe,patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
            self.d.tls_button.invoke();self.wait()
        observe.assert_called_once_with('example.test',443,authorized=True)
        self.assertIn('Statut postquantique : inconnu',self.d.tls_text.get('1.0','end'))
        self.assertIn('a'*64,self.d.tls_text.get('1.0','end'))
        self.assertIn('Compléter les preuves',self.d.tls_text.get('1.0','end'))
        self.assertEqual(self.calls,['login','clients'])
        self.d.disconnect.invoke();self.wait()
        self.assertIsNone(self.d.tls_result)
        self.assertFalse(self.d.tls_text.get('1.0','end').strip())
        self.assertEqual(self.d.tls_host.get(),'')
    def test_hybrid_guidance_local_only(self):
        self.endpoint('example.test')
        r=dict(schema='qryptpath-msp-tls-observation-1',host='example.test',port=443,protocol='TLSv1.3',cipher_suite='TLS_AES_256_GCM_SHA384',certificate_sha256='a'*64,observed_at='2026-12-06T00:00:00+00:00',handshake_completed=True,certificate_hostname_verified=True,negotiated_key_exchange='X25519MLKEM768',key_exchange_classification='hybrid-pqc-group-observed',pqc_status='unknown',migration_authorized=False)
        with patch('qryptpath.msp_windows_client_desktop.observe_tls',return_value=r),patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
            self.d.tls_button.invoke();self.wait()
        displayed=self.d.tls_text.get('1.0','end')
        self.assertIn('Échange hybride observé',displayed)
        self.assertIn('Statut postquantique : inconnu',displayed)
        self.assertEqual(self.calls,['login','clients'])
        self.d.disconnect.invoke();self.wait()
        self.assertFalse(self.d.tls_text.get('1.0','end').strip())
    def test_failed_observation_clears_prior(self):
        self.endpoint('example.test')
        self.d.tls_result={'old':True}
        with patch('qryptpath.msp_windows_client_desktop.observe_tls',side_effect=OSError('refused')) as observe,patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
            self.d.tls_button.invoke();self.wait()
        observe.assert_called_once()
        self.assertIsNone(self.d.tls_result)
        self.assertFalse(self.d.tls_text.get('1.0','end').strip())
        self.assertEqual(self.calls,['login','clients'])
if __name__=='__main__':unittest.main()
