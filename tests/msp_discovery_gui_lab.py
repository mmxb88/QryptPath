"""Native Tk discovery UI and local-only session contracts."""
import time,unittest,tkinter as tk
from unittest.mock import patch
import msp_windows_client_desktop_lab as base
from msp_certificate_review_lab import row,raw
from qryptpath.msp_discovery_session import DiscoverySession
from qryptpath.msp_windows_client_desktop import Client,Desktop

class DiscoveryTests(unittest.TestCase):
    def test_consent_scope_and_clear(self):
        calls=[]
        def collect(location,store,**kw):
            calls.append((location,store,kw))
            return raw([row()],location=location,store=store)
        s=DiscoverySession(collect)
        with self.assertRaises(ValueError):s.collect('CurrentUser','My')
        self.assertFalse(calls)
        self.assertIsNone(s.collect('CurrentUser','My',authorized=True)[1])
        self.assertEqual(s.collect('CurrentUser','My',authorized=True)[1]['retained'],1)
        self.assertIsNone(s.collect('LocalMachine','Root',authorized=True)[1])
        s.clear();self.assertIsNone(s.raw)
    def test_wrong_scope(self):
        s=DiscoverySession(lambda *a,**kw:raw([row()],store='Root'))
        with self.assertRaises(ValueError):s.collect('CurrentUser','My',authorized=True)
        self.assertIsNone(s.raw)
    def test_gui_local_only(self):
        calls=[]
        def transport(name,owner,op,**args):
            calls.append(op)
            if op=='login':return dict(ok=True,result=base.TOKEN)
            if op=='clients':return dict(ok=True,result=[dict(tenant='alpha',revision=1)])
            if op=='logout':return dict(ok=True,result=None)
            raise AssertionError(op)
        root=tk.Tk();root.withdraw();d=Desktop(root,Client(base.NAME,base.OWNER,transport))
        observed=[]
        def collect(location,store,**kw):
            observed.append((location,store))
            return raw([row()] if len(observed)==1 else [row(),row('b')],location=location,store=store)
        d.discovery=DiscoverySession(collect)
        def wait():
            deadline=time.monotonic()+8
            while d.pending and time.monotonic()<deadline:root.update();time.sleep(.01)
            self.assertFalse(d.pending)
        try:
            d.user.insert(0,'analyst');d.password.insert(0,'synthetic-password');d.connect.invoke();wait()
            with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=False):d.discovery_button.invoke()
            self.assertFalse(observed)
            with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
                d.discovery_button.invoke();wait()
                self.assertEqual(len(d.discovery_tree.get_children()),1)
                d.discovery_button.invoke();wait()
            self.assertEqual(len(d.discovery_tree.get_children()),2)
            self.assertIn('Ajoutés : 1',d.discovery_summary.cget('text'))
            self.assertEqual(calls,['login','clients'])
            d.disconnect.invoke();wait()
            self.assertIsNone(d.discovery.raw);self.assertFalse(d.discovery_tree.get_children())
        finally:
            if not d.closed:d.close();wait()
            if not d.closed:d.close()
if __name__=='__main__':unittest.main()
