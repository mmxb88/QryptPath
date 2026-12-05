import copy
import itertools
import random
import unittest
from qryptpath.scheduler_scale_search import search_scale_compatible
from qryptpath.scheduler_scale_compat import plan_scale_compatible, verify_scale_compatible
from test_scale_compat import matrix, link, LABELS
from test_scale_policy import fixture


def run(d,p,m,**kw):
    return search_scale_compatible(d,p,m,expected_version='v1',exact_nodes=0,**kw)


class ScaleSearchTests(unittest.TestCase):
    def test_repair_large(self):
        d,p=fixture(1000,365)
        d['capacities']['staff']=[10]*365
        # Independent pairs: one endpoint must finish before its peer starts.
        pairs=[('initial','initial'),('during:fast','initial'),('after:fast','initial'),('after:fast','during:fast'),('after:fast','after:fast')]
        ids=sorted(r['id'] for r in d['tasks'])
        m=matrix(d,p,[link(a,b,pairs) for a,b in zip(ids[::2],ids[1::2])])
        base=plan_scale_compatible(d,p,m,expected_version='v1',exact_nodes=0)
        self.assertEqual(base['status'],'compatibility-search-blocked')
        r=run(d,p,m); self.assertEqual(r['status'],'feasible')
        self.assertEqual(len(r['schedule']),1000)
        self.assertTrue(verify_scale_compatible(d,p,m,r,expected_version='v1')['feasible'])
        self.assertFalse(r['migration_ready'])
        b=run(d,p,m,placement_limit=1)
        self.assertEqual(b['status'],'compatibility-search-limit'); self.assertEqual(b['placement_attempts'],1)
        self.assertIsNone(b['schedule'])

    def test_mixed_choices(self):
        d,p=fixture(10,24)
        ids=sorted(r['id'] for r in d['tasks'])
        pairs=[('initial','initial'),('during:fast','initial'),('after:fast','initial'),('after:fast','during:slow'),('after:fast','after:slow')]
        m=matrix(d,p,[link(a,b,pairs) for a,b in zip(ids[::2],ids[1::2])])
        # Unplaced neighbors cannot force a first choice; fast first works here.
        r=run(d,p,m); self.assertEqual(r['status'],'feasible')
        self.assertEqual([x['alternative'] for x in r['schedule']],['fast','slow']*5)
        self.assertTrue(verify_scale_compatible(d,p,m,r,expected_version='v1')['feasible'])

    def test_small_oracle(self):
        rng=random.Random(3603); rescued=0
        for i in range(150):
            d,p=fixture(2,4); d['capacities']['staff']=[rng.randint(0,4) for _ in range(4)]
            pairs=[x for x in itertools.product(LABELS,repeat=2) if rng.random()<.75]
            m=matrix(d,p,[link('0','1',pairs)]); before=copy.deepcopy((d,p,m))
            exact=plan_scale_compatible(d,p,m,expected_version='v1')
            base=plan_scale_compatible(d,p,m,expected_version='v1',exact_nodes=0)
            r=run(d,p,m,placement_limit=100)
            self.assertEqual((d,p,m),before)
            if r['schedule'] is not None:
                self.assertEqual(exact['status'],'optimal')
                self.assertTrue(verify_scale_compatible(d,p,m,r,expected_version='v1')['feasible'])
                rescued+=base['schedule'] is None
            if r['status']=='infeasible': self.assertEqual(exact['status'],'infeasible')
            if base['schedule'] is not None: self.assertEqual(r['schedule'],base['schedule'])
            self.assertLessEqual(r['placement_attempts'],100)
        print('R3.6c rescued:',rescued)
        self.assertGreater(rescued,0)

    def test_guards(self):
        d,p=fixture(); d['tasks'][1]['depends_on']=['0']; m=matrix(d,p,[])
        self.assertEqual(run(d,p,m)['status'],'compatibility-blocked')
        p['approvals']=[]; m=matrix(d,p,[])
        self.assertEqual(run(d,p,m)['status'],'policy-blocked')
        for limit in (True,0,1000001):
            with self.assertRaises(ValueError): run(d,p,m,placement_limit=limit)
