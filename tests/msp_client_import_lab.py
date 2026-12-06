"""Synthetic import tests: actual inventory assessment and revision persistence."""
import base64,json,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
import msp_windows_client_desktop_lab as base
from qryptpath.msp_workspace import Workspace
from qryptpath.msp_windows_client_desktop import Client,Refused
from qryptpath.msp_client_import import prepare,MAX_IMPORT_BYTES
from qryptpath.msp_windows_rpc import encode_frame
from qryptpath.msp_windows_overlapped import LIMIT
from qryptpath.msp_pilot import assess

class ImportTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.raw=json.loads((Path(__file__).resolve().parents[1]/'examples/synthetic.json').read_bytes());self.raw['tenant']='alpha'
        self.data=json.dumps(self.raw).encode()
        self.file=self.root/'sample.json';self.file.write_bytes(self.data)
        self.w=Workspace.create(self.root/'test.db')
        self.w.save('alpha',self.data,'json',[60,180],0)
        self.calls=[];self.refuse=False;self.lose=False
        def transport(name,owner,op,**args):
            self.calls.append(op)
            assert name==base.NAME and owner==base.OWNER
            if op=='login':return {'ok':True,'result':base.TOKEN}
            assert args['token']==base.TOKEN
            if op=='clients':return {'ok':True,'result':self.w.clients()}
            if op=='logout':return {'ok':True,'result':None}
            if op=='save':
                if self.refuse:return {'ok':False,'error':'permission-refused'}
                try:
                    rev=self.w.save(args['tenant'],base64.b64decode(args['raw_b64'],validate=True),args['fmt'],args['horizon'],args['expected_revision'])
                except ValueError:return {'ok':False,'error':'invalid-request'}
                if self.lose:raise OSError('response lost')
                return {'ok':True,'result':rev}
            raise AssertionError(op)
        self.c=Client(base.NAME,base.OWNER,transport)
        self.c.login('analyst','fictional-password')
    def preview(self):
        return self.c.prepare_import('alpha',self.file,(60,180))
    def test_preview_and_commit(self):
        p=self.preview()
        self.assertEqual(p.assets,5);self.assertEqual(p.expected_revision,1)
        self.assertEqual(self.calls,['login','clients'])
        self.file.write_bytes(b'changed after preview')
        self.assertEqual(self.c.commit_import(p),2)
        self.assertEqual(self.w.read('alpha',2)['report']['source_sha256'],p.sha256)
        self.assertEqual(self.c.tenants,{'alpha':2})
        with self.assertRaises(Refused):self.c.commit_import(p)
        self.assertEqual(self.calls.count('save'),1)
    def test_csv(self):
        raw=b'id,role,algorithm,duration_months,confidentiality_months,criticality,depends_on,evidence\nca,signature,RSA,1,,5,,synthetic\n'
        p=self.root/'sample.csv';p.write_bytes(raw)
        draft=self.c.prepare_import('alpha',p,(60,180))
        self.assertEqual(draft.assets,1);self.assertEqual(self.c.commit_import(draft),2)
        self.assertEqual(self.w.read('alpha',2)['report']['inventory_size'],1)
    def test_scope_and_bad_input(self):
        with self.assertRaises(Refused):self.c.prepare_import('beta',self.file,(60,180))
        other=dict(self.raw,tenant='beta')
        with self.assertRaises(ValueError):prepare(json.dumps(other).encode(),'json','alpha',1,(60,180))
        with self.assertRaises(ValueError):prepare(b'bad','json','alpha',1,(60,180))
        with self.assertRaises(ValueError):prepare(b'x'*(MAX_IMPORT_BYTES+1),'json','alpha',1,(60,180))
        self.assertNotIn('save',self.calls)
    def test_server_refusal(self):
        p=self.preview();self.refuse=True
        with self.assertRaises(Refused):self.c.commit_import(p)
        self.assertIsNone(self.c.token);self.assertEqual(len(self.w.history('alpha')),1)
        self.assertEqual(self.calls.count('save'),1)
    def test_concurrent_revision(self):
        p=self.preview();self.w.save('alpha',self.data,'json',[60,180],1)
        with self.assertRaises(Refused):self.c.commit_import(p)
        self.assertIsNone(self.c.token);self.assertEqual(len(self.w.history('alpha')),2)
        self.assertEqual(self.calls.count('save'),1)
    def test_lost_reply_no_replay(self):
        p=self.preview();self.lose=True
        with self.assertRaises(OSError):self.c.commit_import(p)
        self.assertIsNone(self.c.token);self.assertEqual(len(self.w.history('alpha')),2)
        self.assertEqual(self.calls.count('save'),1)
    def test_response_limit(self):
        # CSV omits repeated field names; the resulting assessment expands.
        header='id,role,algorithm,duration_months,confidentiality_months,criticality,depends_on,evidence\n'
        raw=(header+''.join(f'asset-{i:05d},key-establishment,ECDH,1,120,3,,'+ 'e'*100+'\n' for i in range(3500))).encode()
        self.assertLessEqual(len(raw),MAX_IMPORT_BYTES)
        report=assess(raw,'csv',[60,180],'alpha')
        wire=encode_frame(dict(ok=True,result=dict(tenant='alpha',revision=2,created='x'*64,report=report)))
        self.assertGreater(len(wire)-4,LIMIT)
        with self.assertRaisesRegex(ValueError,'transport frame limit'):prepare(raw,'csv','alpha',1,(60,180))
    def test_gui_confirm_and_save(self):
        import tkinter as tk
        from qryptpath.msp_windows_client_desktop import Desktop
        root=tk.Tk();root.withdraw();d=Desktop(root,self.c);d.tenant.set('alpha');d.sync()
        def wait():
            end=time.monotonic()+5
            while d.pending and time.monotonic()<end:root.update();time.sleep(.01)
            self.assertFalse(d.pending)
        try:
            d.horizon_lo.insert(0,'60');d.horizon_hi.insert(0,'180')
            with patch('qryptpath.msp_windows_client_desktop.filedialog.askopenfilename',return_value=str(self.file)):
                d.preview_button.invoke();wait()
            self.assertIsNotNone(d.prepared);self.assertIn('5 actifs',d.import_preview.cget('text'))
            self.assertNotIn('save',self.calls)
            with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=False):
                d.save_button.invoke()
            self.assertNotIn('save',self.calls)
            with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
                d.save_button.invoke();wait()
            self.assertIsNone(d.prepared);self.assertEqual(self.c.tenants['alpha'],2)
            self.assertIn('révision 2',d.status.cget('text'))
        finally:
            if not d.closed:d.close()
            wait()
            if not d.closed:d.close()

if __name__=='__main__':unittest.main()
