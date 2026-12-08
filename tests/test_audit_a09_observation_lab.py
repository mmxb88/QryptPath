"""Desktop observation scope and consent regression tests."""
import unittest
import tkinter as tk
import time
from unittest.mock import patch
import msp_windows_client_desktop_lab as base
from qryptpath.msp_windows_client_desktop import Client,Desktop

class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.root=tk.Tk();self.root.withdraw()
        self.addCleanup(self.root.destroy)
        self.f=base.Fixture();self.c=Client(base.NAME,base.OWNER,self.f)
        self.c.login('analyst','fictional-password')
        self.d=Desktop(self.root,self.c);self.d.tenant.set('alpha');self.d.sync()
        self.d.tls_host.insert(0,'example.test')
    def wait(self):
        deadline=time.monotonic()+8
        while self.d.pending and time.monotonic()<deadline:
            self.root.update();time.sleep(.01)
        self.assertFalse(self.d.pending)
    def test_tls_consent_revision_change(self):
        def confirm(*a,**kw):
            self.c.tenants['alpha']=3
            return True
        with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',side_effect=confirm),patch('qryptpath.msp_windows_client_desktop.observe_tls') as observe:
            self.d.collect_tls()
            observe.assert_not_called()
        self.assertFalse(self.d.pending)
    def test_tls_wrong_endpoint(self):
        with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True),patch('qryptpath.msp_windows_client_desktop.observe_tls',return_value=dict(host='other.test',port=443)):
            self.d.collect_tls();self.wait()
        self.assertIsNone(self.d.tls_result)
    def test_tls_missing_trust_not_claimed(self):
        r=dict(host='example.test',port=443,protocol='TLSv1.3',cipher_suite='TLS_AES_256_GCM_SHA384',certificate_sha256='a'*64,observed_at='2026-12-08T00:00:00+00:00')
        with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True),patch('qryptpath.msp_windows_client_desktop.observe_tls',return_value=r):
            self.d.collect_tls();self.wait()
        self.assertIn('vérification non établie',self.d.tls_text.get('1.0','end'))
        self.c.tenants['alpha']=3;self.d.sync()
        self.assertEqual(str(self.d.tls_draft['state']),'disabled')
    def test_discovery_scope_change_during_consent(self):
        def confirm(*a,**kw):
            self.d.discovery_store.set('Root')
            return True
        with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',side_effect=confirm),patch.object(self.d.discovery,'collect') as collect:
            self.d.collect_discovery()
            collect.assert_not_called()
        self.assertFalse(self.d.pending)
