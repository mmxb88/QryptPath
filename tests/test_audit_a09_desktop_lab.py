"""Desktop scope and confirmation regressions using synthetic service responses."""
import copy
import json
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch
import msp_windows_client_desktop_lab as base
from qryptpath.msp_windows_client_desktop import Client,Refused
from qryptpath.msp_client_import import prepare


class ScopeTests(unittest.TestCase):
    def test_invalid_tenant_index(self):
        f=base.Fixture()
        def transport(name,owner,op,**args):
            if op=='clients':
                return dict(ok=True,result=[dict(tenant='invalid tenant',revision=2)])
            return f(name,owner,op,**args)
        c=Client(base.NAME,base.OWNER,transport)
        with self.assertRaises(Refused):
            c.login('analyst','fictional-password')
        self.assertIsNone(c.token)
        self.assertEqual(c.tenants,{})

    def test_refuse_nested_report_scope(self):
        f=base.Fixture()
        def transport(name,owner,op,**args):
            result=f(name,owner,op,**args)
            if op=='read':
                result=copy.deepcopy(result)
                result['result']['report']['analysis']['tenant']='other'
            return result
        c=Client(base.NAME,base.OWNER,transport)
        c.login('analyst','fictional-password')
        with self.assertRaises(Refused):
            c.read('alpha')

    def test_refuse_inconsistent_report(self):
        f=base.Fixture()
        def transport(name,owner,op,**args):
            result=f(name,owner,op,**args)
            if op=='read':
                result=copy.deepcopy(result)
                result['result']['report']['migration_authorized']=True
            return result
        c=Client(base.NAME,base.OWNER,transport)
        c.login('analyst','fictional-password')
        with self.assertRaises(Refused):
            c.read('alpha')


class ConfirmationTests(unittest.TestCase):
    def setUp(self):
        import tkinter as tk
        from qryptpath.msp_windows_client_desktop import Desktop
        self.root=tk.Tk();self.root.withdraw()
        self.f=base.Fixture();self.c=Client(base.NAME,base.OWNER,self.f)
        self.c.login('analyst','fictional-password')
        self.d=Desktop(self.root,self.c)
        self.d.tenant.set('alpha');self.d.sync()
        self.addCleanup(self.root.destroy)

    def test_no_selected_tenant(self):
        self.d.tenant.set('');self.d.sync()
        self.assertEqual(str(self.d.read_button.cget('state')),'disabled')
        self.assertEqual(str(self.d.history_button.cget('state')),'disabled')
        self.d.read()
        self.assertEqual(self.f.calls,['login','clients'])

    def test_changed_revision_during_export_dialog(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst=Path(tmp)/'report.html'
            def picker(**kwargs):
                self.c.tenants['alpha']=3
                return str(dst)
            with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True),patch('qryptpath.msp_windows_client_desktop.filedialog.asksaveasfilename',side_effect=picker):
                self.d.export()
            self.assertFalse(dst.exists())
            self.assertFalse(self.d.pending)
            self.assertEqual(self.f.calls,['login','clients'])

    def test_changed_preview_during_confirmation(self):
        raw=json.dumps(base.fixture).encode()
        self.d.prepared=prepare(raw,'json','alpha',2,(60,180))
        self.d.sync()
        def confirm(*args,**kwargs):
            self.c.tenants['alpha']=3
            return True
        with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',side_effect=confirm):
            self.d.save_import()
        self.assertIsNone(self.d.prepared)
        self.assertFalse(self.d.pending)
        self.assertNotIn('save',self.f.calls)
