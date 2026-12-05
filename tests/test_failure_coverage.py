import copy
import unittest
from qryptpath.scheduler_coupled import digest
from qryptpath.scheduler_coverage import assess_failure_coverage
from test_scheduler_coupled import fixture_at


def fixture():
    d,p,r,f,_ = fixture_at(-1)
    cases=[]
    for t in range(-1,d['horizon']+1):
        s=fixture_at(t)[-1]
        cases.append(dict(scenario=s,matrix=dict(scenario_sha256=digest(s),links=[])))
    return d,p,r,f,cases


def run(args, **kw):
    return assess_failure_coverage(*args,expected_version='v1',**kw)


def rebind(case):
    case['matrix']['scenario_sha256']=digest(case['scenario'])


class CoverageTests(unittest.TestCase):
    def test_complete_and_order(self):
        args=fixture(); before=copy.deepcopy(args); r=run(args)
        self.assertEqual(r['status'],'covered')
        self.assertEqual(r['feasible_periods'],[-1,0,1,2,3])
        self.assertEqual(r['worst_incumbent_makespan'],2)
        self.assertTrue(r['all_model_feasible']); self.assertTrue(r['all_searches_optimal'])
        self.assertFalse(r['migration_ready']); self.assertFalse(r['rollback_verified'])
        self.assertEqual(args,before)
        args[-1].reverse(); self.assertEqual(run(args),r)

    def test_missing_and_duplicate(self):
        args=fixture(); args[-1].pop(2); r=run(args)
        self.assertEqual(r['status'],'coverage-blocked'); self.assertEqual(r['missing_periods'],[1])
        self.assertFalse(r['all_model_feasible'])
        args[-1].append(args[-1][0])
        with self.assertRaises(ValueError): run(args)

    def test_infeasible_and_blocked(self):
        args=fixture(); c=args[-1][2]; c['scenario']['budget']=0; rebind(c)
        r=run(args); self.assertEqual(r['status'],'infeasible'); self.assertEqual(r['infeasible_periods'],[1])
        c=args[-1][3]; c['scenario']['actions'].pop(); rebind(c)
        r=run(args); self.assertEqual(r['blocked_periods'],[2]); self.assertFalse(r['all_model_feasible'])
        args=fixture(); c=args[-1][3]; c['scenario']['actions'].pop(); rebind(c)
        self.assertEqual(run(args)['status'],'model-blocked')

    def test_limits(self):
        args=fixture(); r=run(args,per_case_limit=1)
        self.assertEqual(r['status'],'search-limit'); self.assertEqual(r['feasible_periods'],[-1])
        self.assertEqual(r['unresolved_periods'],[0,1,2,3]); self.assertLessEqual(r['work_units'],5)
        for lim in range(1,30):
            r=run(args,per_case_limit=lim)
            self.assertLessEqual(r['work_units'],5*lim)
            self.assertEqual(r['all_model_feasible'],len(r['feasible_periods'])==5)
            if r['all_model_feasible']:
                self.assertEqual(r['status'],'covered')
                self.assertEqual(r['all_searches_optimal'],not r['search_limited_periods'])

    def test_invalid_even_if_missing(self):
        args=fixture(); args[-1].pop(); args[-1][0]['matrix']['scenario_sha256']='0'*64
        with self.assertRaises(ValueError): run(args)
        args=fixture(); args[-1].clear(); args[3]['candidate']['objective']=[0,0,0]
        with self.assertRaises(ValueError): run(args)
        for t in (True,-2,4):
            args=fixture(); args[-1][0]['scenario']['failure_period']=t
            with self.assertRaises(ValueError): run(args)

    def test_binding(self):
        args=fixture(); args[-1][0]['scenario']['forward_sha256']='0'*64; rebind(args[-1][0])
        with self.assertRaises(ValueError): run(args)
        args=fixture(); a=run(args); args[-1][0]['scenario']['budget']+=1; rebind(args[-1][0]); b=run(args)
        self.assertNotEqual(a['cases_sha256'],b['cases_sha256'])
        self.assertEqual(a['forward_sha256'],b['forward_sha256'])
