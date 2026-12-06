"""TLS draft desktop integration against an encrypted synthetic fixture."""
import json
from unittest.mock import patch
import msp_account_gui_lab as gui
from msp_access_lab import raw_for

class TLSDraftGuiTests(gui.AccountGuiTests):
    def observe(self):
        d=self.d
        d.tls_host.insert(0,'example.test')
        r=dict(schema='qryptpath-msp-tls-observation-1',host='example.test',port=443,protocol='TLSv1.3',cipher_suite='TLS_AES_256_GCM_SHA384',certificate_sha256='a'*64,observed_at='2026-12-06T00:00:00+00:00',handshake_completed=True,certificate_hostname_verified=True,negotiated_key_exchange='X25519',key_exchange_classification='classical-group-observed',pqc_status='unknown',migration_authorized=False)
        with patch('qryptpath.msp_windows_client_desktop.observe_tls',return_value=r),patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
            d.tls_button.invoke();self.wait()
        self.assertEqual(str(d.tls_draft['state']),'normal')
    def prepare(self,source):
        with patch('tkinter.simpledialog.askstring',side_effect=['web-kex','120','']),patch('tkinter.simpledialog.askinteger',side_effect=[3,4]),patch('qryptpath.msp_windows_client_desktop.filedialog.askopenfilename',return_value=str(source)),patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
            self.d.tls_draft.invoke();self.wait()
    def test_tls_preview_then_save(self):
        self.login();d=self.d
        source=self.fixture.r.path.parent/'base.json';source.write_bytes(raw_for('alpha'))
        self.observe()
        with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=False):
            d.tls_draft.invoke()
        self.assertIsNone(d.prepared);self.assertNotIn('save',self.calls)
        self.prepare(source)
        self.assertIsNotNone(d.prepared);self.assertEqual(d.prepared.expected_revision,1)
        self.assertEqual(json.loads(d.prepared.raw)['assets'][-1]['algorithm'],'X25519')
        self.assertNotIn('save',self.calls);self.assertNotIn(b'example.test',d.prepared.raw)
        with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=False):
            d.save_button.invoke()
        self.assertNotIn('save',self.calls)
        with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
            d.save_button.invoke();self.wait()
        self.assertEqual(self.calls.count('save'),1)
        self.assertEqual(self.fixture.w.read('alpha',2)['report']['inventory_size'],6)
        self.assertEqual(self.fixture.w.read('alpha',1)['report']['inventory_size'],5)
    def test_tenant_change_clears_tls_and_draft(self):
        self.fixture.w.save('beta',raw_for('beta'),'json',[60,180],0)
        self.login();d=self.d
        d.tenant.set('alpha');d.tenant_changed()
        source=self.fixture.r.path.parent/'base.json';source.write_bytes(raw_for('alpha'))
        self.observe();self.prepare(source);self.assertIsNotNone(d.prepared)
        d.tenant.set('beta');d.tenant_changed()
        self.assertIsNone(d.prepared);self.assertIsNone(d.tls_result);self.assertIsNone(d.tls_tenant)
        self.assertEqual(str(d.tls_draft['state']),'disabled')
        self.assertEqual(str(d.save_button['state']),'disabled')
        self.assertFalse(d.tls_text.get('1.0','end').strip())
        self.assertNotIn('save',self.calls)
    def test_wrong_base_refused(self):
        self.login();d=self.d
        source=self.fixture.r.path.parent/'wrong.json';source.write_bytes(raw_for('beta'))
        self.observe();self.prepare(source)
        self.assertIsNone(d.prepared);self.assertNotIn('save',self.calls)
        self.assertEqual(str(d.save_button['state']),'disabled')
