import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from qryptpath.msp_cert_desktop import CertificateSession,collect_windows

def fixture():
    return {'schema':'qryptpath-windows-store-1','location':'CurrentUser','store':'My',
            'total':2,'rows':[{'public_key_oid':'1.2.840.113549.1.1.1',
                             'signature_oid':'1.2.840.113549.1.1.11','count':2}]}

class CertificateDesktopSessionTests(unittest.TestCase):
    def setUp(self):
        self.s=CertificateSession()
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)
        self.src=self.path/'store.json'
        self.src.write_text(json.dumps(fixture()),encoding='utf-8')

    def test_import_and_export(self):
        r=self.s.import_file(self.src)
        self.assertEqual(r['total'],2)
        self.s.export(self.path/'report.html','html','en')
        self.assertIn('Windows cryptographic inventory',(self.path/'report.html').read_text(encoding='utf-8'))
        self.s.export(self.path/'report.json','json','fr')
        self.assertEqual(json.loads((self.path/'report.json').read_text(encoding='utf-8')),r)

    def test_refuse_overwrite(self):
        self.s.import_file(self.src)
        old=self.src.read_bytes()
        with self.assertRaises(FileExistsError): self.s.export(self.src,'json','fr')
        self.assertEqual(self.src.read_bytes(),old)

    def test_refuse_invalid_scope(self):
        with self.assertRaises(ValueError): collect_windows('Remote','Root')

    def test_non_windows_refusal(self):
        with patch('qryptpath.msp_cert_desktop.sys.platform','linux'):
            with self.assertRaises(OSError): collect_windows('CurrentUser','My')

    def test_error_clears_import(self):
        self.s.import_file(self.src)
        with self.assertRaises(OSError): self.s.import_file(self.path/'missing')
        self.assertIsNone(self.s.report)

    def test_error_clears_collection(self):
        self.s.import_file(self.src)
        with patch('qryptpath.msp_cert_desktop.collect_windows',side_effect=OSError):
            with self.assertRaises(OSError): self.s.collect('CurrentUser','My')
        self.assertIsNone(self.s.report)

    def test_clear(self):
        self.s.import_file(self.src)
        self.s.clear()
        with self.assertRaises(ValueError): self.s.export(self.path/'report.html','html','fr')

if __name__=='__main__': unittest.main()
