import copy
import itertools
import random
import unittest
from qryptpath.scheduler_coupled import digest
from qryptpath.scheduler_scale_compat import plan_scale_compatible, verify_scale_compatible, violations
from test_scale_policy import fixture


def matrix(d,p,links): return dict(input_sha256=digest([d,p]),links=links)
def link(a,b,pairs): return dict(left=a,right=b,allowed=[list(x) for x in pairs])
def run(d,p,m,**kw): return plan_scale_compatible(d,p,m,expected_version='v1',**kw)
LABELS=['initial','during:fast','after:fast','during:slow','after:slow']


class ScaleCompatTests(unittest.TestCase):
    def test_large(self):
        d,p=fixture(1000,365); d['capacities']['staff']=[10]*365
        for i,r in enumerate(d['tasks']):
            if i>=10: r['depends_on']=[str(i-10)]
        m=matrix(d,p,[link(r['id'],x,itertools.product(LABELS,repeat=2)) for r in d['tasks'] for x in r['depends_on']])
        r=run(d,p,m); self.assertEqual(r['status'],'feasible'); self.assertEqual(len(r['schedule']),1000); self.assertEqual(r['declared_links'],990)
        self.assertTrue(verify_scale_compatible(d,p,m,r,expected_version='v1')['feasible'])
        m['links'].pop(); self.assertEqual(run(d,p,m)['status'],'compatibility-blocked')

    def test_exact_repair(self):
        d,p=fixture(); pairs=[('initial','initial'),('during:slow','during:slow'),('after:slow','after:slow')]
        m=matrix(d,p,[link('0','1',pairs)]); r=run(d,p,m)
        self.assertEqual(r['status'],'optimal'); self.assertEqual([q['alternative'] for q in r['schedule']],['slow','slow'])
        self.assertEqual(run(d,p,m,exact_nodes=0)['status'],'compatibility-search-blocked')
        self.assertFalse(r['migration_ready']); self.assertFalse(r['compatibility_verified'])

    def test_missing_and_invalid(self):
        d,p=fixture(); d['tasks'][1]['depends_on']=['0']; m=matrix(d,p,[])
        self.assertEqual(run(d,p,m)['missing_links'],[['0','1']])
        for pairs in ([('initial','unknown')],[('initial','initial')]*2):
            with self.assertRaises(ValueError): run(d,p,matrix(d,p,[link('0','1',pairs)]))
        m=matrix(d,p,[link('0','1',[])])
        self.assertEqual(run(d,p,m)['reason'],'initial-state-denied')
        m['input_sha256']='0'*64
        with self.assertRaises(ValueError): run(d,p,m)

    def test_verifier(self):
        d,p=fixture(); m=matrix(d,p,[link('0','1',itertools.product(LABELS,repeat=2))]); r=run(d,p,m)
        self.assertTrue(verify_scale_compatible(d,p,m,r,expected_version='v1')['feasible'])
        q=copy.deepcopy(r); q['objective']=[0,0,0]
        with self.assertRaises(ValueError): verify_scale_compatible(d,p,m,q,expected_version='v1')
        q=copy.deepcopy(r); q['migration_ready']=True
        with self.assertRaises(ValueError): verify_scale_compatible(d,p,m,q,expected_version='v1')
        m['links'][0]['allowed']=[]; q=copy.deepcopy(r); q['matrix_sha256']=digest(m)
        with self.assertRaises(ValueError): verify_scale_compatible(d,p,m,q,expected_version='v1')

    def test_boundary_oracle(self):
        rng=random.Random(3602)
        for i in range(500):
            ps=[]
            for k in ('a','b'):
                s=rng.randrange(365); e=rng.randint(s+1,365); ps.append(dict(id=k,start=s,finish=e,alternative=rng.choice(('fast','slow'))))
            allowed={x for x in itertools.product(LABELS,repeat=2) if rng.random()<.75}
            def state(p,t): return 'initial' if t<p['start'] else ('during:' if t<p['finish'] else 'after:')+p['alternative']
            expected=next((t for t in range(-1,366) if tuple(state(p,t) for p in ps) not in allowed),None)
            self.assertEqual(violations(ps,{('a','b'):allowed},365),[] if expected is None else [['a','b',expected]])
