import copy
import unittest
from qryptpath.scheduler_policy import plan_with_policy, verify_incumbent
from test_scheduler_alternatives import alt, task, model


def fixture():
    d = model([task('a', [alt('fast'), alt('slow', 2)]), task('b', [alt('x')], deps=['a'])])
    d['links'] = []
    p = dict(tenant='synthetic', version='v1', approvals=[dict(task='a', alternative='slow', reference='claim-a'), dict(task='b', alternative='x', reference='claim-b')])
    return d,p


def plan(d,p,**kw):
    return plan_with_policy(d,p,expected_version='v1',**kw)


class PolicyTests(unittest.TestCase):
    def test_filter_and_verify(self):
        d,p=fixture(); before=copy.deepcopy((d,p))
        r=plan(d,p)
        self.assertEqual(r['status'],'optimal')
        self.assertEqual(r['schedule'][0]['alternative'],'slow')
        self.assertEqual(r['objective'],[3,3,0])
        self.assertEqual((d,p),before)
        v=verify_incumbent(d,p,r,expected_version='v1')
        self.assertTrue(v['feasible']); self.assertFalse(v['optimality_verified']); self.assertFalse(v['migration_ready'])

    def test_blocked_and_infeasible_distinct(self):
        d,p=fixture(); p['approvals'].pop()
        self.assertEqual(plan(d,p)['blocked_tasks'],['b'])
        self.assertEqual(plan(d,p)['status'],'policy-blocked')
        d,p=fixture(); d['tasks'][1]['deadline']=2
        self.assertEqual(plan(d,p)['status'],'infeasible')
        d,p=fixture(); self.assertEqual(plan(d,p,node_limit=1)['status'],'search-limit')

    def test_version_scope_duplicates(self):
        for field,value in [('tenant','other'),('version','v2')]:
            d,p=fixture(); p[field]=value
            with self.assertRaises(ValueError): plan(d,p)
        d,p=fixture(); p['approvals'].append(p['approvals'][0])
        with self.assertRaises(ValueError): plan(d,p)
        d,p=fixture(); p['approvals'][0]['alternative']='unknown'
        with self.assertRaises(ValueError): plan(d,p)

    def test_unapproved_invalid_input_still_rejected(self):
        d,p=fixture(); d['tasks'][0]['alternatives'][0]['duration']=True
        with self.assertRaises(ValueError): plan(d,p,node_limit=1)

    def test_tampering(self):
        d,p=fixture(); r=plan(d,p)
        for field,value in [('input_sha256','0'*64),('migration_ready',True),('policy_version','v2'),('objective',[0,0,0]),('objective',[True,3,0]),('schedule',[])]:
            q=dict(r,**{field:value})
            with self.assertRaises(ValueError): verify_incumbent(d,p,q,expected_version='v1')
        for field,value in [('alternative','fast'),('finish',1),('start',True)]:
            q=copy.deepcopy(r); q['schedule'][0][field]=value
            with self.assertRaises(ValueError): verify_incumbent(d,p,q,expected_version='v1')
        p['approvals'][0]['reference']='changed'
        with self.assertRaises(ValueError): verify_incumbent(d,p,r,expected_version='v1')

    def test_links_filter(self):
        d,p=fixture(); d['links']=[dict(left='a',right='b',allowed=[['initial','initial'],['during:fast','initial'],['after:fast','during:x'],['after:fast','after:x']])]
        self.assertEqual(plan(d,p)['status'],'infeasible')
        p['approvals'][0]['alternative']='fast'
        self.assertEqual(plan(d,p)['status'],'optimal')

    def test_independent_resource_and_precedence(self):
        d,p=fixture(); r=plan(d,p); r['schedule'][1].update(start=1,finish=2)
        with self.assertRaises(ValueError): verify_incumbent(d,p,r,expected_version='v1')
        d,p=fixture(); d['tasks'][1]['depends_on']=[]; r=plan(d,p)
        r['schedule'][1].update(start=0,finish=1); r['objective']=[2,2,0]
        with self.assertRaises(ValueError): verify_incumbent(d,p,r,expected_version='v1')
