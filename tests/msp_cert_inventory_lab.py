import json
import tempfile
import unittest
from pathlib import Path
from qryptpath.msp_cert_inventory import assess_store, render_store, main

def fixture():
    return {'schema':'qryptpath-windows-store-1','location':'CurrentUser','store':'Root',
            'total':3,'rows':[{'public_key_oid':'1.2.840.113549.1.1.1',
             'signature_oid':'2.16.840.1.101.3.4.3.18','count':2},
             {'public_key_oid':'2.999.1','signature_oid':'2.999.2','count':1}]}

def raw(doc=None):
    return json.dumps(fixture() if doc is None else doc).encode()

class CertificateReportTests(unittest.TestCase):
    def test_counts_distinct(self):
        r=assess_store(raw())
        self.assertEqual(r['total'],3)
        self.assertEqual(r['counts']['public-key'],{'classical':2,'pqc-reported':0,'unknown':1})
        self.assertEqual(r['counts']['certificate-signature'],{'classical':0,'pqc-reported':2,'unknown':1})
        self.assertFalse(r['chain_verified'])
        self.assertFalse(r['migration_authorized'])

    def test_utf16(self):
        r=assess_store(raw().decode().encode('utf-16'))
        self.assertEqual(r['counts'],assess_store(raw())['counts'])

    def test_empty(self):
        r=assess_store(raw(dict(fixture(),total=0,rows=[])))
        self.assertEqual(r['coverage'],'unknown')

    def test_reject_duplicate_json(self):
        with self.assertRaises(ValueError): assess_store(raw().replace(b'"total": 3',b'"total": 3, "total": 3'))

    def test_reject_inconsistent_count(self):
        with self.assertRaises(ValueError): assess_store(raw(dict(fixture(),total=4)))

    def test_reject_private_metadata(self):
        d=fixture()
        d['rows'][0]['subject']='private'
        with self.assertRaises(ValueError): assess_store(raw(d))

    def test_report(self):
        r=assess_store(raw())
        fr=render_store(r,'fr')
        en=render_store(r,'en')
        self.assertIn('Inventaire cryptographique Windows',fr)
        self.assertIn('Windows cryptographic inventory',en)
        self.assertIn("default-src 'none'",en)
        self.assertIn(r['source_sha256'],fr)
        self.assertIn('do not sum',en)
        self.assertNotIn('<script',en)

    def test_cli_preserves_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            src=Path(tmp)/'store.json'
            dst=Path(tmp)/'report.html'
            src.write_bytes(raw())
            args=[str(src),'--output',str(dst)]
            self.assertEqual(main(args),0)
            old=dst.read_bytes()
            self.assertEqual(main(args),2)
            self.assertEqual(dst.read_bytes(),old)
            self.assertEqual(src.read_bytes(),raw())

if __name__=='__main__': unittest.main()
