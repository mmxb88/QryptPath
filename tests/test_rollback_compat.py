import copy
import itertools
import random
import unittest
from qryptpath.scheduler_coupled import digest
from qryptpath.scheduler_rollback_compat import plan_rollback_compatible
from test_scheduler_coupled import fixture_at


def matrix(args, pairs, endpoints=('a','b')):
    return dict(scenario_sha256=digest(args[-1]), links=[dict(left=endpoints[0], right=endpoints[1], allowed=[list(p) for p in pairs])])


def run(args, m, **kw):
    return plan_rollback_compatible(*args, m, expected_version='v1', **kw)


class RollbackCompatibilityTests(unittest.TestCase):
    def test_reverse_order(self):
        args=fixture_at(2)
        pairs=[('failed','failed'),('failed','restoring'),('failed','restored'),('restoring','restored'),('restored','restored')]
        m=matrix(args,pairs); before=copy.deepcopy((args,m)); r=run(args,m)
        self.assertEqual(r['status'],'optimal')
        self.assertEqual(r['schedule'],[dict(id='a',start=1,finish=2),dict(id='b',start=0,finish=1)])
        self.assertTrue(r['declared_compatibility_checked'])
        self.assertFalse(r['rollback_compatibility_verified']); self.assertFalse(r['migration_ready'])
        self.assertEqual((args,m),before)
        self.assertEqual(run(args,matrix(args,[p[::-1] for p in pairs],('b','a')))['schedule'],r['schedule'])

    def test_incompatible_reverse_order(self):
        args=fixture_at(2)
        m=matrix(args,[('failed','failed'),('restoring','restoring'),('restored','restored')])
        self.assertEqual(run(args,m)['status'],'infeasible')

    def test_constant_endpoint(self):
        args=fixture_at(0)
        m=matrix(args,[(s,'unchanged') for s in ('failed','restoring','restored')])
        self.assertEqual(run(args,m)['status'],'optimal')
        m['links'][0]['allowed'].pop(1)
        self.assertEqual(run(args,m)['status'],'infeasible')
        args=fixture_at(-1)
        self.assertEqual(run(args,matrix(args,[('unchanged','unchanged')]))['schedule'],[])

    def test_scope_and_schema(self):
        args=fixture_at(2); m=matrix(args,[('failed','failed')])
        for change in ({'left':'z'},{'right':'a'},{'allowed':[['unknown','failed']]},{'allowed':[['failed','failed']]*2}):
            q=copy.deepcopy(m); q['links'][0].update(change)
            with self.assertRaises(ValueError): run(args,q,node_limit=1)
        q=copy.deepcopy(m); q['links'].append(q['links'][0])
        with self.assertRaises(ValueError): run(args,q)
        m['scenario_sha256']='0'*64
        with self.assertRaises(ValueError): run(args,m)

    def test_required_link_coverage(self):
        from qryptpath.scheduler_policy import prepare
        from test_scheduler_recovery import plan
        d,p,r,f,s=fixture_at(2)
        labels_a=['initial','during:fast','after:fast','during:slow','after:slow']
        labels_b=['initial','during:x','after:x']
        d['links']=[dict(left='a',right='b',allowed=[list(x) for x in itertools.product(labels_a,labels_b)])]
        r['planning_input_sha256']=prepare(d,p,'v1')[2]
        f=plan(d,p,r); s['forward_sha256']=digest(f); args=(d,p,r,f,s)
        out=run(args,dict(scenario_sha256=digest(s),links=[]))
        self.assertEqual(out['status'],'compatibility-blocked'); self.assertEqual(out['missing_links'],[['a','b']])
        args[-1]['actions'].pop()
        self.assertEqual(run(args,dict(scenario_sha256=digest(s),links=[]))['status'],'recovery-blocked')

    def test_seeded_oracle(self):
        rng=random.Random(3407); labels=('failed','restoring','restored')
        for i in range(200):
            args=fixture_at(2); s=args[-1]; s['capacities']['staff']=[rng.randint(0,2) for _ in range(3)]
            pairs={p for p in itertools.product(labels,repeat=2) if rng.random()<.7}
            if i%2==0: pairs.update([('failed','failed'),('failed','restoring'),('restoring','restored'),('restored','restored')])
            m=matrix(args,sorted(pairs)); best=None
            def state(start,t): return 'failed' if t<start else 'restoring' if t==start else 'restored'
            for a,b in itertools.product(range(2),repeat=2):
                if b+1>a or any(s['capacities']['staff'][t]<1 for t in (a,b)): continue
                if any((state(a,t),state(b,t)) not in pairs for t in range(-1,4)): continue
                score=(max(a,b)+1,a,b)
                if best is None or score<best: best=score
            out=run(args,m)
            with self.subTest(i=i):
                self.assertEqual(out['status'],'infeasible' if best is None else 'optimal')
                if best is not None: self.assertEqual((out['makespan'],*(p['start'] for p in out['schedule'])),best)
                for lim in (1,5,15):
                    b=run(args,m,node_limit=lim)
                    self.assertLessEqual(b['work_units'],lim)
                    if b['status']!='search-limit': self.assertEqual(b['status'],out['status'])
                    if b['schedule'] is not None:
                        a,c=[p['start'] for p in b['schedule']]
                        self.assertGreaterEqual(a,c+1); self.assertTrue(all((state(a,t),state(c,t)) in pairs for t in range(-1,4)))
                        self.assertTrue(all(s['capacities']['staff'][t]>=1 for t in (a,c)))
