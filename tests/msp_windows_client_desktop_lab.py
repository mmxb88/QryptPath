import time
import json
from pathlib import Path
from qryptpath.msp_pilot import assess
import tkinter as tk
import unittest
from unittest.mock import patch
from qryptpath.msp_windows_client_desktop import Client,Desktop,Refused

NAME='QryptPath-MSP-'+'a'*32
OWNER='S-1-5-21-1-2-3-1001'
TOKEN='x'*43
fixture=json.loads((Path(__file__).resolve().parents[1]/'examples/synthetic.json').read_bytes());fixture['tenant']='alpha'
REPORT=assess(json.dumps(fixture).encode(),'json',[60,180])

class Fixture:
    def __init__(self):
        self.calls=[];self.refuse=None
    def __call__(self,name,owner,op,**args):
        self.calls.append(op)
        assert name==NAME and owner==OWNER
        if op==self.refuse:return {'ok':False,'error':'permission-refused'}
        result={'login':TOKEN,'clients':[{'tenant':'alpha','revision':2}],
                'read':{'tenant':'alpha','revision':2,'report':REPORT},
                'logout':None}[op]
        if op!='login':assert args['token']==TOKEN
        return {'ok':True,'result':result}

class ClientTests(unittest.TestCase):
    def setUp(self):
        self.f=Fixture();self.c=Client(NAME,OWNER,self.f)
    def test_scope(self):
        self.assertEqual(self.c.login('analyst','fictional-password'),['alpha'])
        self.assertEqual(self.c.read('alpha'),REPORT)
        with self.assertRaises(Refused):self.c.read('beta')
        self.assertEqual(self.f.calls,['login','clients','read'])
    def test_login_refused(self):
        self.f.refuse='login'
        with self.assertRaises(Refused):self.c.login('analyst','fictional-password')
        self.assertIsNone(self.c.token)
    def test_refresh_refused(self):
        self.f.refuse='clients'
        with self.assertRaises(Refused):self.c.login('analyst','fictional-password')
        self.assertIsNone(self.c.token)
        self.assertEqual(self.f.calls,['login','clients','logout'])
    def test_logout_refused_still_clears(self):
        self.c.login('analyst','fictional-password');self.f.refuse='logout'
        with self.assertRaises(Refused):self.c.logout()
        self.assertIsNone(self.c.token);self.assertEqual(self.c.tenants,{})

class DesktopTests(unittest.TestCase):
    def setUp(self):
        self.root=tk.Tk();self.root.withdraw()
        self.f=Fixture();self.c=Client(NAME,OWNER,self.f)
        self.d=Desktop(self.root,self.c)
        self.addCleanup(self.cleanup)
    def cleanup(self):
        if not self.d.closed:self.root.destroy()
    def wait(self):
        end=time.monotonic()+4
        while self.d.pending and time.monotonic()<end:
            self.root.update();time.sleep(.01)
        self.assertFalse(self.d.pending)
    def login(self):
        self.d.user.insert(0,'analyst');self.d.password.insert(0,'fictional-password')
        self.d.login();self.assertEqual(self.d.password.get(),'');self.wait()
    def test_read_logout(self):
        self.login()
        self.assertEqual(self.d.tenant.get(),'alpha')
        self.d.read();self.wait()
        self.assertIn('inventory_size',self.d.report.get('1.0','end'))
        self.assertEqual(len(self.d.tree.get_children()),5)
        self.assertIn('5 actifs',self.d.metrics.cget('text'))
        self.d.tree.selection_set(self.d.tree.get_children()[0]);self.d.select_asset()
        self.assertIn('Dépendances',self.d.detail.cget('text'))
        self.d.logout();self.wait()
        self.assertFalse(self.d.report.get('1.0','end').strip())
        self.assertFalse(self.d.tree.get_children());self.assertEqual(self.d.metrics.cget('text'),'')
        self.assertIsNone(self.c.token)
    def test_close_logout(self):
        self.login();self.d.close()
        end=time.monotonic()+4
        while not self.d.closed and time.monotonic()<end:
            self.root.update();time.sleep(.01)
        self.assertTrue(self.d.closed);self.assertIsNone(self.c.token)
    def test_thread_failure_restores_interface(self):
        self.login()
        with patch('qryptpath.msp_windows_client_desktop.threading.Thread.start',side_effect=RuntimeError('refusal')):
            self.d.read()
        self.assertFalse(self.d.pending)
        self.assertEqual(str(self.d.read_button.cget('state')),'normal')
        self.assertIn('non démarrée',self.d.status.cget('text'))
        self.assertEqual(self.f.calls,['login','clients'])

    def test_lost_session_clears_all_views(self):
        self.login()
        self.d.read();self.wait()
        self.d.horizon_lo.insert(0,'60')
        self.d.horizon_hi.insert(0,'180')
        self.d.import_preview.configure(text='fictional preview')
        self.d.progress_display('fictional history')
        self.d.history_rows={1:(60,180)}
        self.d.history_tenant='alpha'
        def lost():
            self.c.token=None;self.c.tenants={}
            raise Refused('lost session')
        self.d.start('save',lost);self.wait()
        self.assertFalse(self.d.report.get('1.0','end').strip())
        self.assertFalse(self.d.progress_text.get('1.0','end').strip())
        self.assertFalse(self.d.history_rows)
        self.assertEqual(self.d.tenant.get(),'')
        self.assertEqual(self.d.horizon_lo.get(),'')
        self.assertEqual(self.d.horizon_hi.get(),'')
        self.assertEqual(self.d.import_preview.cget('text'),'')
        self.assertFalse(self.d.tree.get_children())
        self.assertFalse(self.d.account_rows)

    def test_close_thread_failure_local_session_cleared(self):
        self.login()
        with patch('qryptpath.msp_windows_client_desktop.threading.Thread.start',side_effect=RuntimeError('refusal')):
            self.d.close()
        self.assertTrue(self.d.closed)
        self.assertIsNone(self.c.token)
        self.assertEqual(self.c.tenants,{})
        self.assertNotIn('logout',self.f.calls)

if __name__=='__main__':unittest.main()
