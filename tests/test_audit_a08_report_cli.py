"""Offline CLI regression tests with synthetic inventories and disposable keys."""
import json
import tempfile
import unittest
from pathlib import Path
from contextlib import redirect_stdout,redirect_stderr
from io import StringIO
from qryptpath.msp_report_cli import main
from qryptpath.msp_encrypted_workspace import generate_key

SOURCE=Path(__file__).resolve().parents[1]/'examples/synthetic.json'


class ReportCLITests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.key=self.base/'report.key'
        generate_key(self.key)
        self.bundle=self.base/'report.bundle.json'
        self.output=self.base/'report.json'

    def run_cli(self,operation,extra=(),key=None,revision=2,fmt='json'):
        args=[operation,'--source',str(SOURCE),'--input-format','json',
              '--tenant','demo-only','--revision',str(revision),'--horizon','60','180',
              '--format',fmt,'--key-file',str(key or self.key),'--bundle',str(self.bundle),*extra]
        with redirect_stdout(StringIO()) as out,redirect_stderr(StringIO()) as err:
            code=main(args)
        return code,out.getvalue(),err.getvalue()

    def test_create_verify_extract(self):
        self.assertEqual(self.run_cli('create')[0],0)
        code,out,_=self.run_cli('verify',('--extract',str(self.output)))
        self.assertEqual(code,0)
        self.assertTrue(json.loads(out)['authenticated'])
        self.assertFalse(json.loads(self.output.read_bytes())['evidence_verified'])

    def test_html_roundtrip(self):
        self.assertEqual(self.run_cli('create',fmt='html')[0],0)
        self.assertEqual(self.run_cli('verify',('--extract',str(self.output)),fmt='html')[0],0)
        self.assertIn(b'<!doctype html>',self.output.read_bytes())

    def test_no_overwrite(self):
        self.assertEqual(self.run_cli('create')[0],0)
        before=self.bundle.read_bytes()
        self.assertEqual(self.run_cli('create')[0],2)
        self.assertEqual(self.bundle.read_bytes(),before)
        self.output.write_bytes(b'keep')
        self.assertEqual(self.run_cli('verify',('--extract',str(self.output)))[0],2)
        self.assertEqual(self.output.read_bytes(),b'keep')

    def test_tampered_container_no_extract(self):
        self.assertEqual(self.run_cli('create')[0],0)
        self.bundle.write_bytes(self.bundle.read_bytes()+b' ')
        self.assertEqual(self.run_cli('verify',('--extract',str(self.output)))[0],2)
        self.assertFalse(self.output.exists())

    def test_wrong_key_and_revision(self):
        self.assertEqual(self.run_cli('create')[0],0)
        other=self.base/'other.key'
        generate_key(other)
        for kw in (dict(key=other),dict(revision=3)):
            code,out,err=self.run_cli('verify',('--extract',str(self.output)),**kw)
            self.assertEqual(code,2)
            self.assertEqual(out,'')
            self.assertNotIn(other.read_bytes().hex(),err)
            self.assertFalse(self.output.exists())

    def test_invalid_key_no_bundle(self):
        self.key.write_bytes(b'bad')
        self.assertEqual(self.run_cli('create')[0],2)
        self.assertFalse(self.bundle.exists())

    def test_create_refuses_extract(self):
        self.assertEqual(self.run_cli('create',('--extract',str(self.output)))[0],2)
        self.assertFalse(self.bundle.exists())
        self.assertFalse(self.output.exists())
