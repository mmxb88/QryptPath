import json
import tempfile
import unittest
from pathlib import Path
from qryptpath.msp_pilot import assess, read_inventory, render_html, main, MAX_BYTES

ROOT=Path(__file__).resolve().parents[1]
CSV=(ROOT/'examples/msp-pilot.csv').read_bytes()
JSON=(ROOT/'examples/synthetic.json').read_bytes()

class PilotTests(unittest.TestCase):
    def test_csv_json_equivalence(self):
        a=assess(CSV,'csv',[60,180],'demo-only')
        b=assess(JSON,'json',[60,180])
        self.assertEqual(a['analysis'],b['analysis'])
        self.assertEqual(a['counts'],b['counts'])
        self.assertNotEqual(a['source_sha256'],b['source_sha256'])

    def test_expected_summary(self):
        r=assess(CSV,'csv',[60,180],'demo-only')
        self.assertEqual(r['inventory_size'],5)
        self.assertEqual(r['critical_path_months'],18)
        self.assertEqual(r['counts']['quantum-vulnerable'],2)
        self.assertEqual(r['review_order'],['ca','gateway','legacy-vpn','storage','lab-kem'])
        self.assertFalse(r['migration_authorized'])
        self.assertFalse(r['evidence_verified'])

    def test_bom(self):
        self.assertEqual(read_inventory(b'\xef\xbb\xbf'+CSV,'csv','demo-only'),read_inventory(CSV,'csv','demo-only'))

    def test_missing_tenant(self):
        with self.assertRaises(ValueError): assess(CSV,'csv',[60,180])

    def test_bad_columns(self):
        with self.assertRaises(ValueError): assess(CSV.replace(b'algorithm',b'id',1),'csv',[60,180],'demo-only')

    def test_extra_field(self):
        with self.assertRaises(ValueError): assess(CSV+b'bad,unknown,unknown,0,,1,,e,extra\n','csv',[60,180],'demo-only')

    def test_invalid_number(self):
        with self.assertRaises(ValueError): assess(CSV.replace(b'RSA,8',b'RSA,-1'),'csv',[60,180],'demo-only')

    def test_duplicate_json(self):
        with self.assertRaises(ValueError): assess(b'{"tenant":"a","tenant":"b","assets":[]}','json',[60,180])

    def test_cycle(self):
        with self.assertRaises(ValueError): assess(CSV.replace(b'5,,synthetic-ca',b'5,gateway,synthetic-ca'),'csv',[60,180],'demo-only')

    def test_limit(self):
        with self.assertRaises(ValueError): assess(b' '* (MAX_BYTES+1),'json',[60,180])

    def test_html(self):
        r=assess(CSV,'csv',[60,180],'demo-only')
        fr=render_html(r,'fr'); en=render_html(r,'en')
        self.assertIn('Plan de migration post-quantique',fr)
        self.assertIn('Post-quantum migration plan',en)
        self.assertIn("default-src 'none'",fr)
        self.assertIn('Maher Daoud-Brikci',fr)
        self.assertIn(r['source_sha256'],en)
        self.assertNotIn('<script',fr)
        self.assertIn('PQC déclaré, non vérifié',fr)

    def test_cli_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'report.json'
            args=[str(ROOT/'examples/msp-pilot.csv'),'--input-format','csv','--tenant','demo-only','--horizon','60','180','--format','json','--output',str(p)]
            self.assertEqual(main(args),0)
            raw=p.read_bytes()
            self.assertEqual(json.loads(raw)['inventory_size'],5)
            self.assertEqual(main(args),2)
            self.assertEqual(p.read_bytes(),raw)

    def test_cli_invalid_no_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'report.html'
            self.assertEqual(main([str(ROOT/'examples/msp-pilot.csv'),'--input-format','csv','--horizon','60','180','--output',str(p)]),2)
            self.assertFalse(p.exists())

if __name__=='__main__': unittest.main()
