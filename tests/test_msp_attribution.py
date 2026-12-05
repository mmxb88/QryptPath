import importlib.util
import json
import unittest
from io import BytesIO
from pathlib import Path
from qryptpath.msp_demo import demo, render
from qryptpath.msp_bilingual import build_bilingual
from qryptpath.msp_interactive import build
from qryptpath.msp_pdf import pdf_report
from test_msp_bilingual import Scan

LOG = (Path(__file__).parent/'fixtures'/'r4c-targeted.log').read_bytes()


class AttributionTests(unittest.TestCase):
    def test_html(self):
        for html in (render(demo(LOG)), build(LOG), build_bilingual(LOG)):
            self.assertIn('<meta name="author" content="Maher Daoud-Brikci">', html)
            self.assertIn('© 2026 Maher Daoud-Brikci · MIT', html)
            self.assertNotIn('https://', html)
        self.assertEqual(build_bilingual(LOG).count('© 2026 Maher Daoud-Brikci · MIT'), 2)

    def test_json(self):
        scan = Scan(); scan.feed(build_bilingual(LOG))
        reports = json.loads(''.join(scan.payload))
        self.assertEqual(len(reports), 20)
        for report in reports.values():
            self.assertEqual(report['project'], dict(name='QryptPath', founder='Maher Daoud-Brikci', copyright_year=2026, license='MIT'))
            self.assertFalse(report['migration_ready'])

    @unittest.skipUnless(all(importlib.util.find_spec(x) for x in ('reportlab','pypdf')), 'optional PDF dependencies')
    def test_pdf(self):
        from pypdf import PdfReader
        for language in ('fr','en'):
            reader = PdfReader(BytesIO(pdf_report(LOG, language=language)))
            self.assertEqual(reader.metadata.author, 'Maher Daoud-Brikci')
            self.assertIn('Maher Daoud-Brikci | MIT', reader.pages[0].extract_text())
