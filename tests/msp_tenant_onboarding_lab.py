"""New-tenant onboarding: real SQLCipher, audited RPC, native Tk controls."""
import json,unittest
from pathlib import Path
from unittest.mock import patch
import msp_account_gui_lab as gui
import msp_account_directory_lab as directory
from msp_access_lab import raw_for
from qryptpath.msp_windows_client_desktop import Refused
from qryptpath.msp_client_import import prepare,arguments

class TenantOnboardingTests(gui.AccountGuiTests):
    # Explicitly select only new tests in the qualification workflow.
    def source(self,tenant='gamma'):
        path=self.fixture.r.path.parent/'first.json'
        path.write_bytes(raw_for(tenant))
        return path
    def test_new_tenant_and_permissions(self):
        self.login();self.load()
        p=self.source()
        self.d.new_tenant.insert(0,'gamma')
        with patch('tkinter.simpledialog.askinteger',side_effect=[60,180]),patch('qryptpath.msp_windows_client_desktop.filedialog.askopenfilename',return_value=str(p)),patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
            self.d.tenant_create.invoke();self.wait()
        self.assertEqual(self.model.tenants['gamma'],1)
        self.assertEqual(self.fixture.w.read('gamma',1)['report']['source_sha256'],prepare(p.read_bytes(),'json','gamma',0,(60,180)).sha256)
        self.assertEqual(self.calls.count('save'),1)
        self.load()
        self.assertIn('gamma',self.d.account_fields['tenant']['values'])
        self.model.add_user('gamma-reader','synthetic-only-password-gamma','viewer','gamma')
        t=self.fixture.b.login('gamma-reader','synthetic-only-password-gamma')
        self.assertEqual(self.fixture.b.clients(t),[dict(tenant='gamma',revision=1)])
        with self.assertRaises(PermissionError):self.fixture.b.read(t,'alpha',1)
    def test_cancel_has_no_mutation(self):
        self.login();self.load();p=self.source()
        self.d.new_tenant.insert(0,'gamma')
        with patch('tkinter.simpledialog.askinteger',side_effect=[60,180]),patch('qryptpath.msp_windows_client_desktop.filedialog.askopenfilename',return_value=str(p)),patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=False):
            self.d.tenant_create.invoke();self.wait()
        self.assertNotIn('save',self.calls);self.assertEqual(self.fixture.w.history('gamma'),[])
    def test_nonadmin_preassigned_scope_cannot_create(self):
        self.fixture.add('writer','analyst','gamma')
        token=self.fixture.login('writer')
        p=prepare(raw_for('gamma'),'json','gamma',0,(60,180))
        result=self.fixture.call('save',**arguments(p,token))
        self.assertEqual(result['error'],'permission-refused')
        self.assertEqual(self.fixture.w.history('gamma'),[])
    def test_duplicate_and_wrong_scope_refused(self):
        self.login()
        with self.assertRaises(Refused):self.model.prepare_tenant('alpha',self.source('alpha'),(60,180))
        with self.assertRaises(ValueError):self.model.prepare_tenant('gamma',self.source('beta'),(60,180))
        p=self.model.prepare_tenant('gamma',self.source(),(60,180))
        self.fixture.w.save('gamma',raw_for('gamma'),'json',[60,180],0)
        with self.assertRaises(Refused):self.model.commit_import(p)
        self.assertIsNone(self.model.token)
        self.assertEqual(len(self.fixture.w.history('gamma')),1)
    def test_lost_creation_reply_no_retry(self):
        self.login()
        p=self.model.prepare_tenant('gamma',self.source(),(60,180))
        original=self.model.transport
        def lost(name,owner,op,**args):
            result=original(name,owner,op,**args)
            if op=='save':raise OSError('response lost')
            return result
        self.model.transport=lost
        with self.assertRaises(OSError):self.model.commit_import(p)
        self.assertIsNone(self.model.token)
        self.assertEqual(self.calls.count('save'),1)
        self.assertEqual(len(self.fixture.w.history('gamma')),1)
