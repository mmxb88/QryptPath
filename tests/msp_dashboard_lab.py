import copy,json,unittest
from pathlib import Path
from qryptpath.msp_pilot import assess
from qryptpath.msp_dashboard import dashboard

class DashboardTests(unittest.TestCase):
    def setUp(self):
        fixture=json.loads((Path(__file__).resolve().parents[1]/'examples/synthetic.json').read_bytes());fixture['tenant']='alpha'
        self.r=assess(json.dumps(fixture).encode(),'json',[60,180])
    def test_summary(self):
        d=dashboard(self.r,'alpha')
        self.assertEqual(d['size'],5);self.assertEqual(d['critical_path'],18)
        self.assertEqual(d['counts']['quantum-vulnerable'],2)
        self.assertEqual([r['id'] for r in d['rows']],self.r['review_order'])
        self.assertEqual(d['horizon'],[60,180])
    def test_scope(self):
        with self.assertRaises(ValueError):dashboard(self.r,'beta')
    def test_counts(self):
        self.r['counts']['quantum-vulnerable']=0
        with self.assertRaises(ValueError):dashboard(self.r,'alpha')
    def test_unverified_only(self):
        self.r['migration_authorized']=True
        with self.assertRaises(ValueError):dashboard(self.r,'alpha')
    def test_schedule(self):
        self.r['critical_path_months']=0
        with self.assertRaises(ValueError):dashboard(self.r,'alpha')
    def test_order(self):
        self.r['review_order'].reverse()
        with self.assertRaises(ValueError):dashboard(self.r,'alpha')

if __name__=='__main__':unittest.main()
