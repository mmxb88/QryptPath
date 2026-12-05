import copy
import itertools
import unittest
from qryptpath.scheduler_coupled import digest
from qryptpath.scheduler_scale_rollback import plan_scale_rollback
from test_scale_recovery import setup, run, rebind
from test_scale_compat import link, LABELS


def scenario(f,t,h=365):
    return dict(forward_sha256=digest(f),failure_period=t,horizon=h,capacities={'staff':[10]*h},budget=1000,actions=[dict(task=p['id'],alternative=p['alternative'],phase='during' if t<p['finish'] else 'after',duration=1,demands={'staff':1},cost=1) for p in f['candidate']['schedule'] if p['start']<=t])


def rollback(args,f,s,**kw):
    return plan_scale_rollback(*args,f,s,expected_version='v1',**kw)


class ScaleRollbackTests(unittest.TestCase):
    def test_large(self):
        args=setup(1000,365); d,p,m,r=args
        d['capacities']['staff']=[10]*365
        for i,row in enumerate(d['tasks']):
            if i>=10: row['depends_on']=[str(i-10)]
        m['links']=[link(row['id'],k,itertools.product(LABELS,repeat=2)) for row in d['tasks'] for k in row['depends_on']]
        r['limits']={k:365 for k in r['limits']}
        rebind(args); f=run(args); s=scenario(f,365); before=copy.deepcopy((args,f,s))
        out=rollback(args,f,s)
        self.assertEqual(out['status'],'feasible'); self.assertEqual(len(out['schedule']),1000); self.assertEqual(out['makespan'],100)
        self.assertEqual(out['fixed_cost'],1000); self.assertTrue(out['declared_rollback_schedule_checked'])
        self.assertFalse(out['rollback_compatibility_verified']); self.assertFalse(out['migration_ready'])
        self.assertEqual((args,f,s),before)
        ps={p['id']:p for p in out['schedule']}
        for i in range(10,1000): self.assertLessEqual(ps[str(i)]['finish'],ps[str(i-10)]['start'])

    def test_phase_boundaries(self):
        args=setup(); f=run(args)
        for t in (-1,0,1,3):
            s=scenario(f,t,3); out=rollback(args,f,s)
            self.assertEqual(set(p['id'] for p in out['schedule']),{a['task'] for a in s['actions']})
            self.assertFalse(out['rollback_verified'])

    def test_guards(self):
        args=setup(); f=run(args); s=scenario(f,3,3)
        s['actions'].pop(); self.assertEqual(rollback(args,f,s)['status'],'recovery-blocked')
        s['capacities']['staff'][0]=True
        with self.assertRaises(ValueError): rollback(args,f,s)
        s=scenario(f,3,3); s['forward_sha256']='0'*64
        with self.assertRaises(ValueError): rollback(args,f,s)
        s=scenario(f,3,3); s['actions'][0]['phase']='during'
        with self.assertRaises(ValueError): rollback(args,f,s)
        s=scenario(f,3,3); f['candidate']['objective']=[0,0,0]; s['forward_sha256']=digest(f)
        with self.assertRaises(ValueError): rollback(args,f,s)

    def test_budget_capacity_and_limit(self):
        args=setup(); f=run(args); s=scenario(f,3,3); s['budget']=0
        self.assertEqual(rollback(args,f,s)['status'],'infeasible')
        s['budget']=100; s['capacities']['staff']=[0]*3
        self.assertEqual(rollback(args,f,s)['status'],'infeasible')
        s['capacities']['staff']=[10]*3; out=rollback(args,f,s,exact_nodes=1)
        self.assertTrue(out['declared_rollback_schedule_checked']); self.assertFalse(out['model_optimal'])

    def test_rehearsal_floor(self):
        args=setup(); r=args[-1]
        for rec in r['records']: rec['elapsed_periods']=2
        f=run(args); s=scenario(f,3,3)
        with self.assertRaises(ValueError): rollback(args,f,s)
        for a in s['actions']: a['duration']=2
        self.assertEqual(rollback(args,f,s)['makespan'],2)
