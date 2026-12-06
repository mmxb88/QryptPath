"""Revision tracking with genuine inventory comparison and actual Tk widgets."""
import json,tempfile,unittest
from pathlib import Path
import msp_windows_client_desktop_lab as base
from qryptpath.msp_workspace import Workspace
from qryptpath.msp_dashboard import revision_history,progress
from qryptpath.msp_windows_client_desktop import Client,Refused

class ComparisonFixture(base.Fixture):
    def __init__(self,workspace):
        super().__init__();self.workspace=workspace
    def __call__(self,name,owner,op,**args):
        if op in ('history','compare'):
            self.calls.append(op)
            assert name==base.NAME and owner==base.OWNER and args['token']==base.TOKEN and args['tenant']=='alpha'
            if op==self.refuse:return {'ok':False,'error':'permission-refused'}
            result=self.workspace.history('alpha') if op=='history' else self.workspace.compare('alpha',args['before'],args['after'])
            return {'ok':True,'result':result}
        return super().__call__(name,owner,op,**args)

class TrackingTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.w=Workspace.create(Path(tmp.name)/'fixture.db')
        raw=json.loads((Path(__file__).resolve().parents[1]/'examples/synthetic.json').read_bytes());raw['tenant']='alpha'
        self.w.save('alpha',json.dumps(raw).encode(),'json',[60,180],0)
        asset=next(a for a in raw['assets'] if a['role']=='key-establishment')
        asset['algorithm']='ML-KEM-768'
        self.w.save('alpha',json.dumps(raw).encode(),'json',[60,180],1)
        self.f=ComparisonFixture(self.w);self.c=Client(base.NAME,base.OWNER,self.f)
        self.c.login('analyst','fictional-password')
    def test_real_comparison(self):
        h=self.c.history('alpha')
        self.assertEqual(h,{2:(60,180),1:(60,180)})
        p=self.c.compare('alpha',1,2,h[1])
        self.assertEqual(p['retained'],5);self.assertEqual(len(p['changed']),1)
        self.assertEqual(p['delta']['quantum-vulnerable'],-1)
        self.assertEqual(p['delta']['pqc-algorithm-reported'],1)
    def test_cross_scope_refused(self):
        with self.assertRaises(Refused):self.c.history('beta')
        with self.assertRaises(Refused):self.c.compare('beta',1,2,(60,180))
    def test_bad_delta(self):
        value=self.w.compare('alpha',1,2);value['count_delta']['quantum-vulnerable']=9
        with self.assertRaises(ValueError):progress(value,'alpha',1,2,(60,180))
    def test_history_duplicate(self):
        rows=self.w.history('alpha')
        with self.assertRaises(ValueError):revision_history(rows+rows)
    def test_horizon_mismatch(self):
        with self.assertRaises(ValueError):self.c.compare('alpha',1,2,(1,2))
    def test_gui_tracking_and_clear(self):
        import tkinter as tk
        from qryptpath.msp_windows_client_desktop import Desktop
        import time
        self.c.logout()
        root=tk.Tk();root.withdraw();d=Desktop(root,self.c)
        try:
            def wait():
                end=time.monotonic()+5
                while d.pending and time.monotonic()<end:root.update();time.sleep(.01)
                self.assertFalse(d.pending)
            d.user.insert(0,'analyst');d.password.insert(0,'fictional-password')
            d.connect.invoke();wait()
            d.history_button.invoke();wait()
            self.assertEqual((d.before.get(),d.after.get()),('1','2'))
            d.compare_button.invoke();wait()
            self.assertIn('ML-KEM-768',d.progress_text.get('1.0','end'))
            self.assertIn('aucune preuve',d.progress_text.get('1.0','end'))
            d.logout();wait()
            self.assertFalse(d.history_rows)
            self.assertFalse(d.progress_text.get('1.0','end').strip())
        finally:root.destroy()

if __name__=='__main__':unittest.main()
