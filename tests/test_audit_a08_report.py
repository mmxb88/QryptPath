"""Report consistency checks, independent of platform and optional libraries."""
import unittest
from pathlib import Path
from qryptpath.msp_pilot import assess, render_html
from qryptpath.msp_dashboard import dashboard

RAW=(Path(__file__).resolve().parents[1]/'examples/synthetic.json').read_bytes()


class ReportAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.r=assess(RAW,'json',[60,180])

    def refused(self):
        with self.assertRaises(ValueError):
            dashboard(self.r,'demo-only')
        with self.assertRaises(ValueError):
            render_html(self.r,'en')

    def test_unsigned_source_label(self):
        self.assertIn('Supplied inventory SHA-256 (unsigned)',render_html(self.r,'en'))
        self.assertIn('non signé',render_html(self.r,'fr'))

    def test_invalid_digest(self):
        self.r['source_sha256']='not a digest'
        self.refused()

    def test_false_assurance(self):
        self.r['evidence_verified']=True
        self.refused()

    def test_false_classification_with_consistent_counts(self):
        row=self.r['analysis']['assets'][0]
        previous=row['classification']
        row['classification']='unknown-review-required'
        self.r['counts'][previous]-=1
        self.r['counts']['unknown-review-required']+=1
        self.refused()

    def test_inconsistent_finish(self):
        row=self.r['analysis']['assets'][0]
        row['earliest_finish_months']+=1
        self.refused()

    def test_cycle(self):
        row=self.r['analysis']['assets'][0]
        row['depends_on']=[row['id']]
        self.refused()

    def test_inconsistent_margin(self):
        row=next(r for r in self.r['analysis']['assets'] if r['margin_months'] is not None)
        row['margin_months'][1]+=1
        self.refused()

    def test_boolean_count(self):
        key=next(k for k,v in self.r['counts'].items() if v==1)
        self.r['counts'][key]=True
        self.refused()
