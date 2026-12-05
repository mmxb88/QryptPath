import copy
import random
import unittest
from qryptpath.scheduler_scale_policy import plan_scale_policy, verify_scale_incumbent
from qryptpath.scheduler_alternatives import schedule_alternatives
from test_scheduler_alternatives import alt,task,model


def fixture(n=2,h=3):
    d=model([task(str(i),[alt('fast',1,2),alt('slow',2,1)],h) for i in range(n)],budget=2*n,calendar=[max(1,n)]*h)
    p=dict(tenant=d['tenant'],version='v1',approvals=[dict(task=r['id'],alternative=a['id'],reference='claim') for r in d['tasks'] for a in r['alternatives']])
    return d,p


def run(d,p,**kw): return plan_scale_policy(d,p,expected_version='v1',**kw)


class ScalePolicyTests(unittest.TestCase):
    def test_1000_tasks(self):
        d,p=fixture(1000,365); d['capacities']['staff']=[10]*365
        p['approvals']=[a for a in p['approvals'] if a['alternative']=='slow']
        r=run(d,p); self.assertEqual(r['status'],'feasible'); self.assertEqual(r['objective'],[200,200,1000]); self.assertEqual(len(r['schedule']),1000)
        self.assertTrue(verify_scale_incumbent(d,p,r,expected_version='v1')['feasible'])
        self.assertFalse(r['compatibility_verified']); self.assertFalse(r['rollback_verified'])

    def test_policy_and_tamper(self):
        d,p=fixture(); p['approvals']=[a for a in p['approvals'] if a['alternative']=='slow']; r=run(d,p)
        for field,value in [('input_sha256','0'*64),('migration_ready',True),('objective',[0,0,0])]:
            with self.assertRaises(ValueError): verify_scale_incumbent(d,p,dict(r,**{field:value}),expected_version='v1')
        q=copy.deepcopy(r); q['schedule'][0]['alternative']='fast'
        with self.assertRaises(ValueError): verify_scale_incumbent(d,p,q,expected_version='v1')
        p['approvals'].pop(); self.assertEqual(run(d,p)['status'],'policy-blocked')
        d['tasks'][0]['alternatives'][0]['duration']=True
        with self.assertRaises(ValueError): run(d,p)

    def test_bounds_and_limit(self):
        d,p=fixture(); d['budget']=1
        self.assertEqual(run(d,p)['reason'],'minimum-cost-bound')
        d,p=fixture(); d['capacities']['staff']=[0]*3
        self.assertEqual(run(d,p,exact_nodes=0)['status'],'heuristic-blocked')
        self.assertEqual(run(d,p)['status'],'infeasible')
        d,p=fixture(); r=run(d,p,exact_nodes=1); self.assertEqual(r['status'],'feasible'); self.assertFalse(r['model_optimal'])

    def test_validation(self):
        d,p=fixture(); d['tasks'][0]['depends_on']=['1']; d['tasks'][1]['depends_on']=['0']; p['approvals']=[]
        with self.assertRaises(ValueError): run(d,p)
        d,p=fixture(); p['version']='v2'
        with self.assertRaises(ValueError): run(d,p)
        d,p=fixture(); p['approvals'].append(p['approvals'][0])
        with self.assertRaises(ValueError): run(d,p)

    def test_exact_parity(self):
        rng=random.Random(3601)
        for i in range(200):
            d,p=fixture(rng.randint(0,4),4); d['capacities']['staff']=[rng.randint(0,3) for _ in range(4)]; d['budget']=rng.randint(0,8)
            for r in d['tasks']:
                for a in r['alternatives']: a['margin_offset']=rng.randint(-2,2)
            before=copy.deepcopy((d,p)); out=run(d,p); exact=schedule_alternatives(d)
            with self.subTest(i=i):
                self.assertEqual((d,p),before); self.assertEqual(out['status'],exact['status']); self.assertEqual(out['objective'],exact['objective']); self.assertEqual(out['schedule'],exact['schedule'])
                if out['schedule'] is not None: self.assertTrue(verify_scale_incumbent(d,p,out,expected_version='v1')['feasible'])
