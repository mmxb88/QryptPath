"""Multi-link synthetic qualification; no real interoperability claim."""
import copy
import itertools
import random
import unittest
from collections import Counter
from qryptpath.scheduler_compatibility import schedule_compatible
from test_scheduler_alternatives import alt, task, model
from test_scheduler_compatibility import brute


def link(a, b, pairs):
    return dict(left=a, right=b, allowed=[list(p) for p in pairs])


def verify(d, result):
    rows = {r['id']: r for r in d['tasks']}
    ps = {p['id']: p for p in result['schedule']}
    assert len(result['schedule']) == len(rows) and set(ps) == set(rows)
    opts = {k: next(a for a in rows[k]['alternatives'] if a['id'] == p['alternative']) for k, p in ps.items()}
    for k, p in ps.items():
        assert 0 <= p['start'] < p['finish'] <= rows[k]['deadline']
        assert p['finish'] - p['start'] == opts[k]['duration']
        assert all(ps[x]['finish'] <= p['start'] for x in rows[k]['depends_on'])
    cost = sum(a['cost'] for a in opts.values())
    assert cost <= d['budget']
    for r, calendar in d['capacities'].items():
        for t, cap in enumerate(calendar):
            assert sum(opts[k]['demands'][r] for k,p in ps.items() if p['start'] <= t < p['finish']) <= cap
    def state(k,t):
        p=ps[k]
        return 'initial' if t < p['start'] else ('during:' if t < p['finish'] else 'after:') + p['alternative']
    for l in d['links']:
        assert all([state(l['left'],t),state(l['right'],t)] in l['allowed'] for t in range(-1,d['horizon']+1))
    assert result['objective'] == [max([0]+[p['finish']+opts[k]['margin_offset'] for k,p in ps.items()]), max([0]+[p['finish'] for p in ps.values()]), cost]


class NetworkTests(unittest.TestCase):
    def test_transitive_synchrony(self):
        d=model([task(k,[alt('x')]) for k in 'abc'],calendar=(3,3,3))
        pairs=[('initial','initial'),('during:x','during:x'),('after:x','after:x')]
        d['links']=[link('a','b',pairs),link('b','c',pairs)]
        self.assertEqual([p['start'] for p in schedule_compatible(d)['schedule']],[0,0,0])
        d['capacities']['staff']=[2]*3
        self.assertEqual(schedule_compatible(d)['status'],'infeasible')

    def test_cyclic_final_constraints(self):
        d=model([task(k,[alt('x'),alt('y')]) for k in 'abc'],calendar=(3,3,3))
        labels=['initial','during:x','during:y','after:x','after:y']
        pairs=[p for p in itertools.product(labels,repeat=2) if p[0][:6]!='after:' or p[1][:6]!='after:' or p[0]!=p[1]]
        d['links']=[link(a,b,pairs) for a,b in itertools.combinations('abc',2)]
        self.assertEqual(schedule_compatible(d)['status'],'infeasible')
        d['links'].pop()
        self.assertEqual(schedule_compatible(d)['status'],'optimal')

    def test_dense_limit(self):
        d=model([task(k,[alt('x')],deadline=1) for k in 'abcdefgh'],calendar=(8,))
        pairs=[('initial','initial'),('during:x','during:x'),('after:x','after:x')]
        d['links']=[link(a,b,pairs) for a,b in itertools.combinations('abcdefgh',2)]
        r=schedule_compatible(d)
        self.assertEqual(r['declared_links'],28)
        verify(d,r)
        d['links'][-1]['allowed'].pop()
        self.assertEqual(schedule_compatible(d)['status'],'infeasible')

    def test_network_oracle(self):
        rng=random.Random(3402)
        counts=Counter()
        for i in range(300):
            n=3+i%3; h=3; ids=list('abcde'[:n])
            rows=[task(k,[alt(a,1,rng.randint(0,2),rng.randint(0,1),rng.randint(-2,2)) for a in 'xy'],h) for k in ids]
            d=model(rows,2*n,[n]*h)
            d['capacities']['lab']=[n]*h
            for row in rows:
                for a in row['alternatives']: a['demands']['lab']=rng.randint(0,1)
            labels=['initial','during:x','during:y','after:x','after:y']
            edges=list(itertools.combinations(ids,2))
            d['links']=[]
            for a,b in edges:
                if rng.random()<.25 and ids.index(b)-ids.index(a)>1: continue
                pairs=[p for p in itertools.product(labels,repeat=2) if rng.random()<.72]
                if i%2==0:
                    pairs=list(set(pairs)|{('initial','initial'),('during:x','during:x'),('after:x','after:x')})
                d['links'].append(link(a,b,sorted(pairs)))
            if i%4==3: d['budget']=rng.randint(0,n)
            expected=brute(d); before=copy.deepcopy(d); r=schedule_compatible(d)
            with self.subTest(i=i):
                self.assertEqual(d,before)
                self.assertEqual(r['status'],'infeasible' if expected is None else 'optimal')
                self.assertFalse(r['migration_ready'])
                counts[r['status']]+=1
                if expected is not None:
                    verify(d,r)
                    self.assertEqual((tuple(r['objective']),tuple(p['alternative'] for p in r['schedule']),tuple(p['start'] for p in r['schedule'])),(expected[:3],expected[3],expected[4]))
                for limit in (1,15,60):
                    b=schedule_compatible(d,node_limit=limit)
                    self.assertLessEqual(b['work_units'],limit)
                    self.assertFalse(b['migration_ready'])
                    counts['bounded-'+b['status']]+=1
                    if b['status']=='infeasible': self.assertIsNone(expected)
                    if b['status']=='optimal': self.assertEqual(b['objective'],list(expected[:3]))
                    if b['schedule'] is not None: verify(d,b)
                d['tasks'].reverse()
                for row in rows: row['alternatives'].reverse()
                d['links']=[link(l['right'],l['left'],[p[::-1] for p in reversed(l['allowed'])]) for l in reversed(d['links'])]
                self.assertEqual(schedule_compatible(d),r)
        print('R3.4b network counts:',dict(sorted(counts.items())))
        self.assertGreaterEqual(counts['optimal'],150)
