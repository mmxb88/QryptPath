import copy,json,unittest
from pathlib import Path
from qryptpath.core import plan
from qryptpath.__main__ import unique_pairs

class TestPlan(unittest.TestCase):
    def setUp(self): self.doc=json.loads((Path(__file__).parents[1]/'examples/synthetic.json').read_text())
    def result(self): return {a['id']:a for a in plan(self.doc,[60,180])['assets']}
    def test_dependency(self): self.assertEqual(self.result()['gateway']['earliest_finish_months'],12)
    def test_margin(self): self.assertEqual(self.result()['gateway']['margin_months'],[-48,72])
    def test_unknown(self): self.assertEqual(self.result()['legacy-vpn']['urgency'],'unknown-not-safe')
    def test_pqc_not_verified(self): self.assertEqual(self.result()['lab-kem']['classification'],'pqc-algorithm-reported')
    def test_signature_separate(self): self.assertIsNone(self.result()['ca']['margin_months'])
    def test_symmetric_review(self): self.assertEqual(self.result()['storage']['classification'],'symmetric-policy-review')
    def test_role_mismatch(self):
        self.doc['assets'][0]['algorithm']='ML-KEM-768'; self.assertEqual(self.result()['ca']['classification'],'unknown-review-required')
    def test_duplicate(self):
        self.doc['assets'].append(copy.deepcopy(self.doc['assets'][0])); self.assertRaises(ValueError, self.result)
    def test_missing(self):
        self.doc['assets'][0]['depends_on']=['absent']; self.assertRaises(ValueError,self.result)
    def test_cycle(self):
        self.doc['assets'][0]['depends_on']=['gateway']; self.assertRaises(ValueError,self.result)
    def test_negative(self):
        self.doc['assets'][0]['duration_months']=-1; self.assertRaises(ValueError,self.result)
    def test_bool(self):
        self.doc['assets'][0]['criticality']=True; self.assertRaises(ValueError,self.result)
    def test_deterministic(self):
        first=plan(self.doc,[60,180]); self.doc['assets'].reverse(); self.assertEqual(first,plan(self.doc,[60,180]))
    def test_horizon(self): self.assertRaises(ValueError,plan,self.doc,[180,60])
    def test_unknown_lifetime(self):
        self.doc['assets'][1]['confidentiality_months']=None; self.assertEqual(self.result()['gateway']['urgency'],'manual-priority-review')
    def test_invalid_json_duplicate(self): self.assertRaises(ValueError,unique_pairs,[('a',1),('a',2)])
    def test_tenant_in_output(self): self.assertEqual(plan(self.doc,[60,180])['tenant'],'demo-only')
    def test_self_cycle(self):
        self.doc['assets'][0]['depends_on']=['ca']; self.assertRaises(ValueError,self.result)
    def test_empty(self):
        self.doc['assets']=[]; self.assertEqual(plan(self.doc,[60,180])['assets'],[])
