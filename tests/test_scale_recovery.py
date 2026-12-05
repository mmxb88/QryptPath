import copy
import itertools
import unittest
from qryptpath.scheduler_coupled import digest
from qryptpath.scheduler_scale_recovery import plan_scale_recovery, verify_scale_recovery
from test_scale_policy import fixture
from test_scale_compat import matrix, link, LABELS
from test_scheduler_recovery import record


def setup(n=2, h=3):
    d,p=fixture(n,h)
    m=matrix(d,p,[])
    r=dict(input_sha256=digest([d,p]),matrix_sha256=digest(m),limits={t['id']:2 for t in d['tasks']},records=[record(t['id'],a['id'],phase) for t in d['tasks'] for a in t['alternatives'] for phase in ('during','after')])
    return d,p,m,r


def run(args, **kw): return plan_scale_recovery(*args,expected_version='v1',**kw)


def rebind(args):
    d,p,m,r=args
    m['input_sha256']=digest([d,p]); r['input_sha256']=digest([d,p]); r['matrix_sha256']=digest(m)


class ScaleRecoveryTests(unittest.TestCase):
    def test_large(self):
        args=setup(1000,365); d,p,m,r=args
        d['capacities']['staff']=[10]*365
        for i,t in enumerate(d['tasks']):
            if i>=10: t['depends_on']=[str(i-10)]
        m['links']=[link(t['id'],x,itertools.product(LABELS,repeat=2)) for t in d['tasks'] for x in t['depends_on']]
        for rec in r['records']:
            if rec['alternative']=='fast': rec['outcome']='failed'
        rebind(args); before=copy.deepcopy(args); out=run(args)
        self.assertEqual(out['status'],'feasible'); self.assertEqual(len(out['candidate']['schedule']),1000)
        self.assertTrue(all(x['alternative']=='slow' for x in out['candidate']['schedule']))
        self.assertEqual(out['candidate']['objective'],[200,200,1000])
        self.assertEqual(args,before)
        v=verify_scale_recovery(*args,out,expected_version='v1')
        self.assertTrue(v['feasible']); self.assertFalse(v['rollback_feasibility_verified']); self.assertFalse(v['migration_ready'])

    def test_missing_failed_and_over_limit(self):
        args=setup(); r=args[-1]; r['records'].pop(0)
        out=run(args); self.assertEqual(out['candidate']['schedule'][0]['alternative'],'slow')
        r['records'][1]['elapsed_periods']=3
        self.assertEqual(run(args)['status'],'recovery-blocked')
        r['records'][1]['elapsed_periods']=2; r['records'][1]['outcome']='failed'
        self.assertEqual(run(args)['status'],'recovery-blocked')

    def test_guard_precedence(self):
        args=setup(); d,p,m,r=args; d['tasks'][1]['depends_on']=['0']; rebind(args)
        self.assertEqual(run(args)['status'],'compatibility-blocked')
        p['approvals']=[]; rebind(args)
        self.assertEqual(run(args)['status'],'policy-blocked')
        r['records'][0]['elapsed_periods']=True
        with self.assertRaises(ValueError): run(args)

    def test_binding_and_tampering(self):
        args=setup(); out=run(args)
        for k,v in [('input_sha256','0'*64),('migration_ready',True),('status','infeasible')]:
            with self.assertRaises(ValueError): verify_scale_recovery(*args,dict(out,**{k:v}),expected_version='v1')
        q=copy.deepcopy(out); q['candidate']['objective']=[0,0,0]
        with self.assertRaises(ValueError): verify_scale_recovery(*args,q,expected_version='v1')
        args[-1]['records'][0]['rehearsal']='changed'
        with self.assertRaises(ValueError): verify_scale_recovery(*args,out,expected_version='v1')
        args[-1]['matrix_sha256']='0'*64
        with self.assertRaises(ValueError): run(args)

    def test_validation_and_compatibility(self):
        args=setup(); d,p,m,r=args; r['records'].append(r['records'][0])
        with self.assertRaises(ValueError): run(args)
        args=setup(); d,p,m,r=args; m['links']=[link('0','1',[('initial','initial')])]; rebind(args)
        self.assertEqual(run(args)['status'],'infeasible')
        self.assertEqual(run(args,exact_nodes=0,placement_limit=1)['status'],'compatibility-search-limit')
