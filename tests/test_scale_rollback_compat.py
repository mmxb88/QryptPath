import itertools
import unittest
from qryptpath.scheduler_coupled import digest
from qryptpath.scheduler_scale_rollback_compat import plan_scale_rollback_compatible
from test_scale_recovery import setup, run, rebind
from test_scale_rollback import scenario
from test_scale_compat import link, LABELS

STATES=('failed','restoring','restored')
ORDER=[('failed','failed'),('failed','restoring'),('failed','restored'),('restoring','restored'),('restored','restored')]


def solve(args,f,s,links,**kw):
    return plan_scale_rollback_compatible(*args,f,s,dict(scenario_sha256=digest(s),links=links),expected_version='v1',**kw)


class ScaleRollbackCompatTests(unittest.TestCase):
    def test_large(self):
        args=setup(1000,365); d,p,m,r=args
        d['capacities']['staff']=[10]*365
        for i,row in enumerate(d['tasks']):
            if i>=10: row['depends_on']=[str(i-10)]
        m['links']=[link(k,row['id'],itertools.product(LABELS,repeat=2)) for row in d['tasks'] for k in row['depends_on']]
        r['limits']={k:365 for k in r['limits']}; rebind(args)
        f=run(args); s=scenario(f,365)
        links=[link(l['left'],l['right'],ORDER) for l in m['links']]
        out=solve(args,f,s,links)
        self.assertEqual(out['status'],'feasible'); self.assertEqual(out['makespan'],100)
        self.assertEqual(len(out['schedule']),1000); self.assertTrue(out['declared_rollback_compatibility_checked'])
        self.assertFalse(out['rollback_verified']); self.assertFalse(out['migration_ready'])
        self.assertEqual(solve(args,f,s,links[:-1])['status'],'compatibility-blocked')

    def test_repair_and_limit(self):
        args=setup(10,24); f=run(args); s=scenario(f,24,24)
        links=[link(str(i),str(i+1),ORDER) for i in range(0,10,2)]
        out=solve(args,f,s,links,exact_nodes=0)
        # Greedy order can fail when the second endpoint must restore first.
        if out['schedule'] is not None:
            ps={p['id']:p for p in out['schedule']}
            for i in range(0,10,2): self.assertLessEqual(ps[str(i+1)]['finish'],ps[str(i)]['start'])
        else: self.assertEqual(out['status'],'compatibility-search-blocked')
        # Orient the restriction in the construction order to exercise successful repair.
        links=[link(str(i+1),str(i),ORDER) for i in range(0,10,2)]
        out=solve(args,f,s,links,exact_nodes=0)
        self.assertEqual(out['status'],'feasible'); self.assertTrue(out['declared_rollback_compatibility_checked'])
        self.assertEqual(solve(args,f,s,links,exact_nodes=0,placement_limit=1)['status'],'compatibility-search-limit')

    def test_small_and_constant(self):
        args=setup(); f=run(args); s=scenario(f,3,3)
        self.assertEqual(solve(args,f,s,[link('0','1',ORDER)])['makespan'],2)
        self.assertEqual(solve(args,f,s,[link('0','1',[])])['status'],'infeasible')
        s=scenario(f,-1,3)
        self.assertEqual(solve(args,f,s,[link('0','1',[('unchanged','unchanged')])])['schedule'],[])
        self.assertEqual(solve(args,f,s,[link('0','1',[])])['status'],'infeasible')

    def test_invalid_and_missing_action(self):
        args=setup(); f=run(args); s=scenario(f,3,3); s['actions'].pop()
        self.assertEqual(solve(args,f,s,[])['status'],'recovery-blocked')
        with self.assertRaises(ValueError): solve(args,f,s,[link('0','1',[('invalid','failed')])])
        with self.assertRaises(ValueError): solve(args,f,s,[link('0','1',ORDER),link('1','0',ORDER)])
        with self.assertRaises(ValueError): plan_scale_rollback_compatible(*args,f,s,dict(scenario_sha256='0'*64,links=[]),expected_version='v1')
