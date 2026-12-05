import copy
import unittest
from qryptpath.scheduler_coupled import digest
from qryptpath.scheduler_scale_coverage import assess_scale_coverage
from test_scale_recovery import setup, run, rebind
from test_scale_rollback import scenario


def fixture(n=2,h=3):
    args=setup(n,h); d,p,m,r=args
    if n>10:
        d['capacities']['staff']=[10]*h
        r['limits']={k:h for k in r['limits']}
        rebind(args)
    f=run(args)
    cases=[]
    for t in range(-1,h+1):
        s=scenario(f,t,h)
        cases.append(dict(scenario=s,matrix=dict(scenario_sha256=digest(s),links=[])))
    return args,f,cases


def solve(args,f,cases,**kw):
    return assess_scale_coverage(*args,f,cases,expected_version='v1',**kw)


def bind(c): c['matrix']['scenario_sha256']=digest(c['scenario'])


class ScaleCoverageTests(unittest.TestCase):
    def test_complete(self):
        args,f,cases=fixture(); before=copy.deepcopy((args,f,cases)); r=solve(args,f,cases)
        self.assertEqual(r['status'],'covered'); self.assertEqual(r['feasible_periods'],[-1,0,1,2,3])
        self.assertTrue(r['all_model_feasible']); self.assertTrue(r['all_model_optimal'])
        self.assertEqual(r['worst_incumbent_makespan'],1); self.assertFalse(r['migration_ready'])
        self.assertEqual((args,f,cases),before); cases.reverse(); self.assertEqual(solve(args,f,cases),r)

    def test_missing_deferred_and_duplicate(self):
        args,f,cases=fixture(); r=solve(args,f,cases,case_limit=2)
        self.assertEqual(r['status'],'case-limit'); self.assertEqual(r['deferred_periods'],[1,2,3]); self.assertFalse(r['all_model_feasible'])
        cases.pop(); r=solve(args,f,cases,case_limit=2)
        self.assertEqual(r['status'],'coverage-blocked'); self.assertEqual(r['missing_periods'],[3])
        cases.append(cases[0]); self.assertRaises(ValueError,solve,args,f,cases)

    def test_infeasible_and_blocked(self):
        args,f,cases=fixture(); cases[2]['scenario']['budget']=0; bind(cases[2])
        cases[3]['scenario']['actions'].pop(); bind(cases[3]); r=solve(args,f,cases)
        self.assertEqual(r['status'],'infeasible'); self.assertEqual(r['infeasible_periods'],[1]); self.assertEqual(r['blocked_periods'],[2])
        self.assertFalse(r['all_model_feasible'])

    def test_binding_and_limits(self):
        args,f,cases=fixture(); cases[-1]['matrix']['scenario_sha256']='0'*64
        with self.assertRaises(ValueError): solve(args,f,cases,case_limit=1)
        for n in (True,0,368):
            with self.assertRaises(ValueError): solve(args,f,cases,case_limit=n)
        args,f,cases=fixture(); r=solve(args,f,cases,exact_nodes=0)
        self.assertTrue(r['all_model_feasible']); self.assertFalse(r['all_model_optimal'])

    def test_367_periods(self):
        args,f,cases=fixture(1,365)
        r=solve(args,f,cases,exact_nodes=0)
        self.assertEqual(r['processed_cases'],367); self.assertEqual(r['status'],'covered')
        self.assertEqual(r['worst_incumbent_makespan'],1); self.assertFalse(r['all_model_optimal'])

    def test_large_partial(self):
        args,f,cases=fixture(1000,365)
        r=solve(args,f,[cases[-1]],case_limit=1,exact_nodes=0)
        self.assertEqual(r['status'],'coverage-blocked'); self.assertEqual(r['feasible_periods'],[365])
        self.assertEqual(len(r['missing_periods']),366); self.assertEqual(r['worst_incumbent_makespan'],100)
