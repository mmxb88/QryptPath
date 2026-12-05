import importlib.util
import unittest
from io import BytesIO
from pathlib import Path
from qryptpath.msp_pdf import pdf_report

LOG=(Path(__file__).parent/'fixtures'/'r4c-targeted.log').read_bytes()


@unittest.skipUnless(all(importlib.util.find_spec(x) for x in ('reportlab','pypdf')), 'optional PDF lab dependencies')
class MSPPDFTests(unittest.TestCase):
    def read(self, data):
        from pypdf import PdfReader
        reader=PdfReader(BytesIO(data)); self.assertEqual(len(reader.pages),1)
        return reader.pages[0].extract_text()

    def test_languages(self):
        for lang,notice in [('fr','AUCUNE MIGRATION AUTORISÉE'),('en','NO MIGRATION AUTHORIZED')]:
            s=self.read(pdf_report(LOG,language=lang)); self.assertIn(notice,s)
            self.assertIn('X25519MLKEM768',s); self.assertIn('ECDSA-P256',s); self.assertIn('edge-a',s)

    def test_blocked(self):
        s=self.read(pdf_report(LOG,budget=99,language='en'))
        self.assertIn('No admitted schedule.',s); self.assertIn('infeasible',s)

    def test_integrity(self):
        self.assertEqual(pdf_report(LOG),pdf_report(LOG))
        for log,lang in [(LOG+b'!','fr'),(LOG,'es')]:
            with self.assertRaises(ValueError): pdf_report(log,language=lang)

    def test_twenty_scenarios(self):
        for budget in (80,99,100,120,200):
            for staff in (1,2,3,4):
                s=self.read(pdf_report(LOG,budget,staff,'en'))
                self.assertIn(f'Fictional budget: {budget} units | Staff: {staff}',s)
                self.assertEqual('No admitted schedule.' in s,budget<100)
