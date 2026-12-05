import copy
import itertools
import random
import unittest
from qryptpath.scheduler_compatibility import schedule_compatible
from qryptpath.scheduler_alternatives import schedule_alternatives
from test_scheduler_alternatives import alt, task, model


def fixture(allowed):
    d = model([task('a', [alt('x')]), task('b', [alt('x')])], calendar=(2, 2, 2))
    d['links'] = [dict(left='a', right='b', allowed=[list(p) for p in allowed])]
    return d


def brute(d):
    rows = sorted(d['tasks'], key=lambda x: x['id'])
    best = None
    for options in itertools.product(*(r['alternatives'] for r in rows)):
        cost = sum(a['cost'] for a in options)
        if cost > d['budget']:
            continue
        for starts in itertools.product(*(range(r['deadline']-a['duration']+1) for r,a in zip(rows,options))):
            ends = [s+a['duration'] for s,a in zip(starts,options)]
            idx = {r['id']: i for i,r in enumerate(rows)}
            if any(ends[idx[p]] > starts[i] for i,r in enumerate(rows) for p in r['depends_on']):
                continue
            if any(sum(a['demands'][resource] for i,a in enumerate(options) if starts[i] <= t < ends[i]) > cap for resource,c in d['capacities'].items() for t,cap in enumerate(c)):
                continue
            def label(i,t):
                if t < starts[i]: return 'initial'
                return ('after:' if t >= ends[i] else 'during:') + options[i]['id']
            if any([label(idx[l['left']],t),label(idx[l['right']],t)] not in l['allowed'] for l in d['links'] for t in range(-1,d['horizon']+1)):
                continue
            score = (max([0]+[e+a['margin_offset'] for e,a in zip(ends,options)]), max(ends,default=0), cost, tuple(a['id'] for a in options), starts)
            if best is None or score < best: best=score
    return best


class CompatibilityTests(unittest.TestCase):
    def test_simultaneous_required(self):
        d=fixture([('initial','initial'),('during:x','during:x'),('after:x','after:x')])
        r=schedule_compatible(d)
        self.assertEqual(r['objective'],[1,1,0])
        self.assertEqual([p['start'] for p in r['schedule']],[0,0])
        d['capacities']['staff']=[1]*3
        self.assertEqual(schedule_compatible(d)['status'],'infeasible')

    def test_order_required(self):
        d=fixture([('initial','initial'),('during:x','initial'),('after:x','initial'),('after:x','during:x'),('after:x','after:x')])
        self.assertEqual([p['start'] for p in schedule_compatible(d)['schedule']],[0,1])

    def test_unknown_initial_and_final(self):
        d=fixture([('during:x','during:x'),('after:x','after:x')])
        self.assertFalse(schedule_compatible(d)['initial_allowed'])
        self.assertEqual(schedule_compatible(d)['status'],'infeasible')
        d=fixture([('initial','initial'),('during:x','during:x')])
        self.assertEqual(schedule_compatible(d)['status'],'infeasible')

    def test_invalid(self):
        d=fixture([('initial','initial')])
        for change in ({'left':'b'},{'right':'z'},{'allowed':[['initial','during:z']]},{'allowed':[['initial','initial']]*2}):
            q=copy.deepcopy(d); q['links'][0].update(change)
            with self.assertRaises(ValueError): schedule_compatible(q,node_limit=1)
        d['links'].append(dict(left='b',right='a',allowed=[]))
        with self.assertRaises(ValueError): schedule_compatible(d)

    def test_oracle_and_bounded(self):
        rng=random.Random(3401)
        for i in range(400):
            h=rng.randint(1,4)
            rows=[task(k,[alt(a,rng.randint(1,h),rng.randint(0,3),rng.randint(0,2),rng.randint(-3,3)) for a in ('x','y')],rng.randint(1,h), ['a'] if k=='b' and rng.random()<.3 else []) for k in ('a','b')]
            d=model(rows,rng.randint(0,6),[rng.randint(0,3) for _ in range(h)])
            labels=['initial','during:x','during:y','after:x','after:y']
            pairs=[list(p) for p in itertools.product(labels,repeat=2) if rng.random()<.7]
            d['links']=[dict(left='a',right='b',allowed=pairs)]
            expected=brute(d); before=copy.deepcopy(d); r=schedule_compatible(d)
            with self.subTest(i=i):
                self.assertEqual(d,before)
                self.assertEqual(r['status'],'infeasible' if expected is None else 'optimal')
                self.assertFalse(r['migration_ready'])
                if expected is not None:
                    self.assertEqual(r['objective'],list(expected[:3]))
                    self.assertEqual(tuple(p['alternative'] for p in r['schedule']),expected[3])
                    self.assertEqual(tuple(p['start'] for p in r['schedule']),expected[4])
                for limit in (1,5,20):
                    b=schedule_compatible(d,node_limit=limit)
                    self.assertLessEqual(b['work_units'],limit)
                    if b['status']=='infeasible': self.assertIsNone(expected)
                    if b['status']=='optimal': self.assertEqual(b['objective'],list(expected[:3]))
                    if b['schedule'] is not None:
                        # Fix selected options and deadlines; check incumbent directly.
                        ps={p['id']:p for p in b['schedule']}
                        opts={r['id']:next(a for a in r['alternatives'] if a['id']==ps[r['id']]['alternative']) for r in rows}
                        self.assertLessEqual(sum(a['cost'] for a in opts.values()),d['budget'])
                        for row in rows:
                            p=ps[row['id']]; a=opts[row['id']]
                            self.assertGreaterEqual(p['start'],0)
                            self.assertEqual(p['finish']-p['start'],a['duration'])
                            self.assertLessEqual(p['finish'],row['deadline'])
                            self.assertTrue(all(ps[x]['finish']<=p['start'] for x in row['depends_on']))
                        def label(k,t):
                            p=ps[k]
                            return 'initial' if t<p['start'] else ('during:' if t<p['finish'] else 'after:')+p['alternative']
                        for t in range(-1,h+1):
                            self.assertIn([label('a',t),label('b',t)],pairs)
                        for t,c in enumerate(d['capacities']['staff']):
                            self.assertLessEqual(sum(opts[k]['demands']['staff'] for k,p in ps.items() if p['start']<=t<p['finish']),c)
                d['tasks'].reverse(); d['links']=[dict(left='b',right='a',allowed=[p[::-1] for p in reversed(pairs)])]
                self.assertEqual(schedule_compatible(d),r)

    def test_no_links_parity(self):
        d=fixture([]); d['links']=[]
        a=schedule_alternatives({k:v for k,v in d.items() if k!='links'})
        b=schedule_compatible(d)
        for k in ('status','objective','schedule','migration_ready'): self.assertEqual(a[k],b[k])
