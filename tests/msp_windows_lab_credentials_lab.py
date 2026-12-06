import json,tempfile,unittest
from pathlib import Path
from qryptpath.msp_windows_lab_credentials import bootstrap,analyst

class CredentialTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.p=Path(self.temp.name)/'credentials.json'
        self.a='a'*32;self.b='b'*32
    def write(self,data):
        self.p.write_text(json.dumps(data),encoding='utf-8')
    def test_distinct(self):
        self.write({'admin_password':self.a,'analyst_password':self.b})
        self.assertEqual(bootstrap(self.p),(self.a,self.b))
    def test_equal_refused(self):
        self.write({'admin_password':self.a,'analyst_password':self.a})
        with self.assertRaises(ValueError):bootstrap(self.p)
    def test_missing_and_extra_refused(self):
        for data in ({'analyst_password':self.b},{'admin_password':self.a,'analyst_password':self.b,'extra':True}):
            self.write(data)
            with self.assertRaises(ValueError):bootstrap(self.p)
    def test_bad_password_refused(self):
        for bad in ('short','a'*23+' ','é'*32,'a'*129,None):
            self.write({'analyst_password':bad})
            with self.assertRaises(ValueError):analyst(self.p)
    def test_duplicate_and_oversized_refused(self):
        self.p.write_text('{"analyst_password":"'+self.a+'","analyst_password":"'+self.b+'"}',encoding='utf-8')
        with self.assertRaises(ValueError):analyst(self.p)
        self.p.write_bytes(b'x'*4097)
        with self.assertRaises(ValueError):analyst(self.p)
    def test_client_only(self):
        self.write({'analyst_password':self.b})
        self.assertEqual(analyst(self.p),self.b)
        self.write({'analyst_password':self.b,'admin_password':self.a})
        with self.assertRaises(ValueError):analyst(self.p)

if __name__=='__main__':unittest.main()
