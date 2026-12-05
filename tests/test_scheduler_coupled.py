import copy
import unittest
from qryptpath.scheduler_coupled import digest, plan_coupled
from test_scheduler_recovery import setup, plan


def fixture_at(t):
    d,p,r=setup()
    f=plan(d,p,r)
    actions=[]
    for q in f['candidate']['schedule']:
        if t >= q['start']:
            actions.append(dict(task=q['id'], alternative=q['alternative'],
                                phase='during' if t < q['finish'] else 'after',
                                duration=1, demands={'staff':1}, cost=1))
    s=dict(forward_sha256=digest(f),failure_period=t,horizon=3,capacities={'staff':[1]*3},budget=2,actions=actions)
    return d,p,r,f,s


def run(args, **kw):
    return plan_coupled(*args, expected_version='v1', **kw)


class CoupledTests(unittest.TestCase):
    def test_boundaries(self):
        for t,expected in [(-1,{'a':'initial','b':'initial'}),(0,{'a':'during','b':'initial'}),
                           (1,{'a':'after','b':'during'}),(2,{'a':'after','b':'after'}),(3,{'a':'after','b':'after'})]:
            with self.subTest(t=t):
                args=fixture_at(t); before=copy.deepcopy(args); out=run(args)
                self.assertEqual(out['phases'],expected)
                self.assertEqual(out['status'],'optimal')
                self.assertEqual(args,before)
                self.assertFalse(out['rollback_verified']); self.assertFalse(out['rollback_compatibility_verified'])
                self.assertFalse(out['migration_ready'])

    def test_reverse_order_and_budget(self):
        args=fixture_at(2); out=run(args)
        self.assertEqual(out['schedule'],[dict(id='a',start=1,finish=2),dict(id='b',start=0,finish=1)])
        args[-1]['budget']=1
        self.assertEqual(run(args)['status'],'infeasible')

    def test_missing_and_mismatched_actions(self):
        args=fixture_at(2); args[-1]['actions'].pop()
        self.assertEqual(run(args)['status'],'recovery-blocked')
        for field,value in [('alternative','slow'),('phase','during'),('task','z')]:
            args=fixture_at(2); args[-1]['actions'][0][field]=value
            with self.assertRaises(ValueError): run(args)
        args=fixture_at(0); args[-1]['actions'].append(dict(task='b',alternative='x',phase='during',duration=1,demands={'staff':1},cost=1))
        with self.assertRaises(ValueError): run(args)

    def test_forward_binding_and_validation(self):
        args=fixture_at(2); args[-1]['forward_sha256']='0'*64
        with self.assertRaises(ValueError): run(args)
        args=fixture_at(2); args[3]['candidate']['objective']=[0,0,0]; args[-1]['forward_sha256']=digest(args[3])
        with self.assertRaises(ValueError): run(args)
        args=fixture_at(2); args[2]['records'][0]['rehearsal']='different'
        with self.assertRaises(ValueError): run(args)

    def test_rehearsal_floor_and_deadline(self):
        d,p,r,_,s=fixture_at(0)
        next(x for x in r['records'] if (x['task'],x['alternative'],x['phase'])==('a','fast','during'))['elapsed_periods']=2
        f=plan(d,p,r); s['forward_sha256']=digest(f)
        with self.assertRaises(ValueError): run((d,p,r,f,s))
        s['actions'][0]['duration']=2
        self.assertEqual(run((d,p,r,f,s))['makespan'],2)
        s['actions'][0]['duration']=3
        self.assertEqual(run((d,p,r,f,s))['status'],'infeasible')

    def test_search_limit_and_invalid_time(self):
        args=fixture_at(2)
        self.assertEqual(run(args,node_limit=1)['status'],'search-limit')
        for t in (True,-2,4):
            args=fixture_at(2); args[-1]['failure_period']=t
            with self.assertRaises(ValueError): run(args)
