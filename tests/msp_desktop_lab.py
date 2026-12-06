"""Headless desktop session acceptance; real Tk journey separately."""
import json
import tempfile
import unittest
from pathlib import Path
from qryptpath.msp_desktop import Session

ROOT=Path(__file__).resolve().parents[1]
CSV=ROOT/'examples/msp-pilot.csv'
JSON=ROOT/'examples/synthetic.json'

class SessionTests(unittest.TestCase):
    def setUp(self):
        self.s=Session()
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out=Path(tmp.name)

    def test_csv(self):
        r=self.s.analyze(CSV,'demo-only',[60,180])
        self.assertEqual(r['inventory_size'],5)
        self.assertEqual(r['counts']['quantum-vulnerable'],2)

    def test_json(self):
        r=self.s.analyze(JSON,'',[60,180])
        self.assertEqual(r['analysis']['tenant'],'demo-only')
        self.assertFalse(r['migration_authorized'])

    def test_invalid_clears(self):
        self.s.analyze(JSON,'',[60,180])
        with self.assertRaises(ValueError): self.s.analyze(JSON,'another',[60,180])
        self.assertIsNone(self.s.report)
        with self.assertRaises(ValueError): self.s.export(self.out/'no.html','html','fr')

    def test_missing_clears(self):
        self.s.analyze(JSON,'',[60,180])
        with self.assertRaises(OSError): self.s.analyze(self.out/'missing.csv','demo-only',[60,180])
        self.assertIsNone(self.s.report)

    def test_export_bilingual(self):
        self.s.analyze(JSON,'',[60,180])
        for language,phrase in [('fr','Plan de migration post-quantique'),('en','Post-quantum migration plan')]:
            p=self.out/(language+'.html')
            self.s.export(p,'html',language)
            self.assertIn(phrase,p.read_text(encoding='utf-8'))

    def test_export_json(self):
        r=self.s.analyze(JSON,'',[60,180])
        p=self.out/'report.json'
        self.s.export(p,'json','fr')
        self.assertEqual(json.loads(p.read_text(encoding='utf-8')),r)

    def test_no_overwrite(self):
        self.s.analyze(JSON,'',[60,180])
        p=self.out/'existing.html'
        p.write_bytes(b'keep')
        with self.assertRaises(FileExistsError): self.s.export(p,'html','fr')
        self.assertEqual(p.read_bytes(),b'keep')

    def test_clear(self):
        self.s.analyze(JSON,'',[60,180])
        self.s.clear()
        self.assertIsNone(self.s.report)

if __name__=='__main__': unittest.main()
