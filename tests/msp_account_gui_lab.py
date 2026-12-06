"""Graphical account management, actual encrypted registry and audited simulated transport."""
import time,unittest,tkinter as tk
from unittest.mock import patch
import msp_account_directory_lab as fixture
PW=fixture.PW
from qryptpath.msp_windows_client_desktop import Client,Desktop,Refused
from qryptpath.msp_client_accounts import account_directory

class AccountGuiTests(unittest.TestCase):
    def setUp(self):
        self.fixture=fixture.AccountDirectoryTests('test_exact_metadata')
        self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        self.calls=[]
        def transport(name,owner,op,**args):
            self.calls.append(op)
            return self.fixture.call(op,**args)
        self.model=Client('QryptPath-MSP-'+'a'*32,'S-1-5-21-1-2-3-1001',transport)
        self.root=tk.Tk();self.root.withdraw()
        self.d=Desktop(self.root,self.model)
        self.addCleanup(self.close)
        # An existing tenant is required by the UI.
        from msp_access_lab import raw_for
        self.fixture.w.save('alpha',raw_for('alpha'),'json',[60,180],0)
    def wait(self):
        end=time.monotonic()+8
        while self.d.pending and time.monotonic()<end:self.root.update();time.sleep(.01)
        self.assertFalse(self.d.pending)
    def close(self):
        if not self.d.closed:
            self.d.close();self.wait()
            if not self.d.closed:self.d.close()
    def login(self,user='admin',password=PW):
        self.d.user.insert(0,user);self.d.password.insert(0,password)
        self.d.connect.invoke();self.wait()
    def load(self):
        self.d.account_load.invoke();self.wait()
    def fill(self):
        fields=self.d.account_fields
        fields['username'].insert(0,'reader')
        fields['password'].insert(0,'synthetic-only-reader-password-123')
        fields['role'].set('viewer');fields['tenant'].set('alpha')
    def test_admin_gui_lifecycle(self):
        self.login();self.load()
        self.assertEqual(set(self.d.account_rows),{'admin'})
        self.d.account_tree.selection_set('admin');self.root.update()
        self.assertEqual(str(self.d.account_revoke['state']),'disabled')
        self.fill()
        with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=False):
            self.d.account_add.invoke()
        self.assertNotIn('add_user',self.calls)
        self.assertEqual(self.d.account_fields['password'].get(),'')
        self.d.account_fields['password'].insert(0,'synthetic-only-reader-password-123')
        with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
            self.d.account_add.invoke();self.wait()
        self.assertFalse(self.d.account_rows);self.load()
        self.assertTrue(self.d.account_rows['reader']['active'])
        self.d.account_tree.selection_set('reader');self.root.update()
        with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
            self.d.account_revoke.invoke();self.wait()
        self.load();self.assertFalse(self.d.account_rows['reader']['active'])
        self.d.disconnect.invoke();self.wait()
        self.assertFalse(self.d.account_rows);self.assertFalse(self.d.account_tree.get_children())
    def test_analyst_denied(self):
        self.fixture.add('writer','analyst','alpha')
        self.login('writer');self.load()
        self.assertFalse(self.d.account_rows)
        self.assertEqual(str(self.d.account_add['state']),'disabled')
    def test_malformed_directory(self):
        valid=dict(username='admin',role='admin',tenant=None,active=True)
        for rows in ([],[valid,valid],[dict(valid,active=1)],[dict(valid,tenant='alpha')],[dict(valid,digest='secret')]):
            with self.assertRaises(ValueError):account_directory(rows)
    def test_mutation_lost_reply(self):
        self.login();self.load()
        original=self.model.transport
        def lost(name,owner,op,**args):
            result=original(name,owner,op,**args)
            if op=='add_user':raise OSError('lost reply')
            return result
        self.model.transport=lost
        self.fill()
        with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
            self.d.account_add.invoke();self.wait()
        self.assertIsNone(self.model.token);self.assertFalse(self.d.account_rows)
        self.assertEqual(self.calls.count('add_user'),1)
        self.assertTrue(self.fixture.r.users()[-1]['active'])

if __name__=='__main__':unittest.main()
