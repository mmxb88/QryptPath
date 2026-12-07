"""Actual frozen-package tests, plus inert negative controls."""
import hashlib,json,sys,tempfile,unittest
from pathlib import Path
from native_distribution_inventory import report,inspect_pe,import_names
from stage_local_build import sha,verify

ROOT=Path(sys.argv.pop(1)).absolute()
PACKAGE=ROOT/'source/dist/QryptPath-MSP-Server'
RECEIPT=ROOT/'build-receipt.json'
DIGEST=sha(RECEIPT)

class Tests(unittest.TestCase):
    def test_actual_package(self):
        r=report(PACKAGE,RECEIPT,DIGEST)
        self.assertEqual(r['files'],verify(PACKAGE,RECEIPT,DIGEST))
        self.assertIn('QryptPath-MSP-Server.exe',r['native'])
        self.assertTrue(any(n.endswith('.pyd') for n in r['native']))
        self.assertTrue(r['dependency_edges'])
        self.assertTrue(all(x['machine']=='AMD64' for x in r['native'].values()))
        self.assertFalse(r['redistribution_authorized'])
        self.assertFalse(r['static_import_resolution_verified'])
        self.assertFalse(r['license_review_complete'])
    def test_wrong_receipt_refused(self):
        with self.assertRaises(ValueError):report(PACKAGE,RECEIPT,'0'*64)
    def test_inert_file_and_changed_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'inert.exe';p.write_bytes(b'not a PE')
            rec=dict(bytes=p.stat().st_size,sha256=sha(p))
            with self.assertRaisesRegex(ValueError,'invalid native PE'):inspect_pe(p,rec)
            p.write_bytes(b'changed!')
            with self.assertRaisesRegex(ValueError,'changed'):inspect_pe(p,rec)
    def test_actual_pe_wrong_machine_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'wrong.exe'
            raw=bytearray((PACKAGE/'QryptPath-MSP-Server.exe').read_bytes())
            pos=int.from_bytes(raw[60:64],'little')+4
            raw[pos:pos+2]=(0x14c).to_bytes(2,'little')
            p.write_bytes(raw)
            with self.assertRaisesRegex(ValueError,'non-x64'):inspect_pe(p,dict(bytes=len(raw),sha256=sha(p)))
if __name__=='__main__':
    result=unittest.main(verbosity=2,exit=False).result
    if not result.wasSuccessful():raise SystemExit(1)
    print('ALPHA58_NATIVE_INVENTORY_TESTS_OK tests='+str(result.testsRun))
