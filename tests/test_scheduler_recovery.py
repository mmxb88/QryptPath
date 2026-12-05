import copy
import unittest
from qryptpath.scheduler_policy import prepare
from qryptpath.scheduler_recovery import plan_with_recovery, verify_recovery_incumbent
from test_scheduler_policy import fixture


def record(k, a, phase, elapsed=1, outcome='passed'):
    return dict(task=k, alternative=a, phase=phase, procedure='proc', restore_point='snapshot',
                rehearsal='run', integrity_check='check', elapsed_periods=elapsed, outcome=outcome)


def setup():
    d, p = fixture()
    p['approvals'].append(dict(task='a', alternative='fast', reference='claim-fast'))
    _, _, digest = prepare(d, p, 'v1')
    r = dict(tenant='synthetic', policy_version='v1', planning_input_sha256=digest,
             max_recovery_periods={'a': 2, 'b': 2}, records=[record(k, a, phase)
                 for k, a in [('a', 'fast'), ('a', 'slow'), ('b', 'x')] for phase in ('during', 'after')])
    return d, p, r


def plan(d, p, r, **kw):
    return plan_with_recovery(d, p, r, expected_version='v1', **kw)


class RecoveryTests(unittest.TestCase):
    def test_select_and_verify(self):
        d, p, r = setup(); before = copy.deepcopy((d,p,r))
        result = plan(d,p,r)
        self.assertEqual(result['status'], 'optimal')
        self.assertEqual(result['candidate']['schedule'][0]['alternative'], 'fast')
        v = verify_recovery_incumbent(d,p,r,result,expected_version='v1')
        self.assertTrue(v['feasible']); self.assertTrue(v['recovery_claims_checked'])
        self.assertFalse(v['rollback_feasibility_verified']); self.assertFalse(v['migration_ready'])
        self.assertEqual((d,p,r),before)

    def test_missing_phase_and_rto(self):
        d,p,r = setup(); r['records'].pop(0)
        self.assertEqual(plan(d,p,r)['candidate']['schedule'][0]['alternative'], 'slow')
        r['records'][1]['elapsed_periods'] = 3
        result = plan(d,p,r)
        self.assertEqual(result['status'],'recovery-blocked')
        self.assertEqual(result['recovery_blocked_tasks'],['a']); self.assertIsNone(result['candidate'])

    def test_failed_and_boundary(self):
        d,p,r=setup(); r['records'][0]['elapsed_periods']=2
        self.assertEqual(plan(d,p,r)['candidate']['schedule'][0]['alternative'],'fast')
        r['records'][0]['outcome']='failed'
        self.assertEqual(plan(d,p,r)['candidate']['schedule'][0]['alternative'],'slow')

    def test_policy_cannot_be_bypassed(self):
        d,p,r=setup(); p['approvals']=[a for a in p['approvals'] if a['task']!='a']
        r['planning_input_sha256']=prepare(d,p,'v1')[2]
        result=plan(d,p,r)
        self.assertEqual(result['status'],'policy-blocked'); self.assertEqual(result['policy_blocked_tasks'],['a'])
        self.assertIsNone(result['candidate'])

    def test_scope_and_schema(self):
        for field,value in [('tenant','other'),('policy_version','v2'),('planning_input_sha256','0'*64),('max_recovery_periods',{'a':2})]:
            d,p,r=setup(); r[field]=value
            with self.assertRaises(ValueError): plan(d,p,r,node_limit=1)
        for field,value in [('phase','unknown'),('alternative','unknown'),('elapsed_periods',True),('outcome','unknown'),('restore_point','')]:
            d,p,r=setup(); r['records'][0][field]=value
            with self.assertRaises(ValueError): plan(d,p,r,node_limit=1)
        d,p,r=setup(); r['records'].append(copy.deepcopy(r['records'][0]))
        with self.assertRaises(ValueError): plan(d,p,r)
        d,p,r=setup(); d['budget']+=1
        with self.assertRaises(ValueError): plan(d,p,r)

    def test_tamper_and_search_limit(self):
        d,p,r=setup(); result=plan(d,p,r)
        for key,value in [('status','infeasible'),('recovery_sha256','0'*64),('migration_ready',True)]:
            with self.assertRaises(ValueError): verify_recovery_incumbent(d,p,r,dict(result,**{key:value}),expected_version='v1')
        q=copy.deepcopy(result); q['candidate']['objective']=[0,0,0]
        with self.assertRaises(ValueError): verify_recovery_incumbent(d,p,r,q,expected_version='v1')
        r['records'][0]['rehearsal']='changed'
        with self.assertRaises(ValueError): verify_recovery_incumbent(d,p,r,result,expected_version='v1')
        self.assertEqual(plan(d,p,r,node_limit=1)['status'],'search-limit')

    def test_infeasible_distinct(self):
        d,p,r=setup(); d['capacities']['staff']=[0]*d['horizon']
        r['planning_input_sha256']=prepare(d,p,'v1')[2]
        self.assertEqual(plan(d,p,r)['status'],'infeasible')
