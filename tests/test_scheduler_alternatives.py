import copy
import itertools
import random
import unittest
from qryptpath.scheduler_alternatives import schedule_alternatives
from qryptpath.scheduler_multi import schedule_multi


def alt(k, duration=1, cost=0, demand=1, offset=0):
    return dict(id=k, duration=duration, cost=cost, demands={'staff': demand}, margin_offset=offset)


def task(k, options, deadline=3, deps=()):
    return dict(id=k, alternatives=options, deadline=deadline, depends_on=list(deps))


def model(rows, budget=10, calendar=(1, 1, 1)):
    return dict(tenant='synthetic', capacities={'staff': list(calendar)}, budget=budget,
                horizon=len(calendar), tasks=rows)


def oracle(d):
    rows = sorted(d['tasks'], key=lambda x: x['id'])
    best = None
    for choices in itertools.product(*(r['alternatives'] for r in rows)):
        cost = sum(a['cost'] for a in choices)
        if cost > d['budget']:
            continue
        for starts in itertools.product(*(range(r['deadline']-a['duration']+1) for r,a in zip(rows,choices))):
            ends = {r['id']: s+a['duration'] for r,a,s in zip(rows,choices,starts)}
            if any(ends[p] > s for r,s in zip(rows,starts) for p in r['depends_on']):
                continue
            if any(sum(a['demands'][resource] for r,a,s in zip(rows,choices,starts) if s <= t < ends[r['id']]) > cap
                   for resource,calendar in d['capacities'].items() for t,cap in enumerate(calendar)):
                continue
            score = (max([0]+[ends[r['id']]+a['margin_offset'] for r,a in zip(rows,choices)]),
                     max(ends.values(), default=0), cost, tuple(a['id'] for a in choices), starts)
            if best is None or score < best:
                best = score
    return best


class AlternativeTests(unittest.TestCase):
    def test_budget_tradeoff(self):
        d = model([task('a', [alt('slow', 2), alt('fast', 1, 5)])], budget=5)
        self.assertEqual(schedule_alternatives(d)['schedule'][0]['alternative'], 'fast')
        d['budget'] = 4
        self.assertEqual(schedule_alternatives(d)['schedule'][0]['alternative'], 'slow')

    def test_cost_and_ties(self):
        d = model([task('a', [alt('x', cost=2), alt('b', cost=1), alt('a', cost=1)])])
        r = schedule_alternatives(d)
        self.assertEqual(r['objective'], [1,1,1])
        self.assertEqual(r['schedule'][0]['alternative'], 'a')

    def test_invalid_unselected(self):
        d = model([task('a', [alt('a'), alt('z', cost=True)])])
        with self.assertRaises(ValueError): schedule_alternatives(d, node_limit=1)
        d = model([task('a', [alt('a', cost=99)], deps=['a'])], budget=0)
        with self.assertRaises(ValueError): schedule_alternatives(d)
        d = model([task('a', [alt('a'), alt('a')])])
        with self.assertRaises(ValueError): schedule_alternatives(d)

    def test_limits(self):
        d = model([task('a', [alt('a'), alt('b')])])
        for limit in (1,2,3,4):
            r = schedule_alternatives(d, node_limit=limit)
            self.assertEqual(r['status'], 'search-limit')
            self.assertLessEqual(r['work_units'], limit)
        self.assertEqual(schedule_alternatives(d, node_limit=3)['objective'], [1,1,0])
        d = model([task('a', [alt('a', cost=2)])], budget=1)
        self.assertEqual(schedule_alternatives(d, node_limit=1)['status'], 'infeasible')

    def test_empty(self):
        self.assertEqual(schedule_alternatives(model([]))['objective'], [0,0,0])

    def test_oracle_and_parity(self):
        rng = random.Random(3301)
        for i in range(600):
            h = rng.randint(1,4)
            rows = [task(str(k), [alt(str(a), rng.randint(1,h), rng.randint(0,5), rng.randint(0,2), rng.randint(-3,3)) for a in range(rng.randint(1,3))], rng.randint(1,h), [str(j) for j in range(k) if rng.random()<.3]) for k in range(rng.randint(0,3))]
            d = model(rows, rng.randint(0,9), [rng.randint(0,3) for _ in range(h)])
            d['capacities']['lab'] = [rng.randint(0,3) for _ in range(h)]
            for row in rows:
                for a in row['alternatives']:
                    a['demands']['lab'] = rng.randint(0,2)
            expected = oracle(d)
            before = copy.deepcopy(d)
            r = schedule_alternatives(d)
            with self.subTest(i=i):
                self.assertEqual(d,before)
                self.assertFalse(r['migration_ready'])
                self.assertEqual(r['status'], 'infeasible' if expected is None else 'optimal')
                if expected is not None:
                    self.assertEqual(r['objective'], list(expected[:3]))
                    self.assertEqual(tuple(p['alternative'] for p in r['schedule']), expected[3])
                    self.assertEqual(tuple(p['start'] for p in r['schedule']), expected[4])
                for limit in (1,5,20):
                    bounded = schedule_alternatives(d, node_limit=limit)
                    self.assertLessEqual(bounded['work_units'], limit)
                    if bounded['status'] == 'infeasible': self.assertIsNone(expected)
                    if bounded['status'] == 'optimal': self.assertEqual(bounded['objective'], list(expected[:3]))
                    if bounded['schedule'] is not None:
                        selected = {p['id']:p for p in bounded['schedule']}
                        chosen = [next(a for a in row['alternatives'] if a['id']==selected[row['id']]['alternative']) for row in rows]
                        self.assertLessEqual(sum(a['cost'] for a in chosen),d['budget'])
                        for row,a in zip(rows,chosen):
                            p=selected[row['id']]
                            self.assertGreaterEqual(p['start'],0)
                            self.assertEqual(p['finish']-p['start'],a['duration'])
                            self.assertLessEqual(p['finish'],row['deadline'])
                            self.assertTrue(all(selected[x]['finish']<=p['start'] for x in row['depends_on']))
                        for resource,calendar in d['capacities'].items():
                            for t,cap in enumerate(calendar):
                                self.assertLessEqual(sum(a['demands'][resource] for row,a in zip(rows,chosen) if selected[row['id']]['start']<=t<selected[row['id']]['finish']),cap)
                fixed = [dict(row['alternatives'][0], id=row['id'], deadline=row['deadline'], depends_on=row['depends_on']) for row in rows]
                single = dict(d, tasks=[dict(row, alternatives=row['alternatives'][:1]) for row in rows])
                old = schedule_multi(dict(d,tasks=fixed)); new=schedule_alternatives(single)
                self.assertEqual(old['status'],new['status'])
                if old['schedule'] is not None:
                    self.assertEqual(old['objective'],new['objective'][:2])
                    self.assertEqual(old['schedule'],[{k:v for k,v in p.items() if k!='alternative'} for p in new['schedule']])
                rows.reverse()
                for row in rows: row['alternatives'].reverse()
                self.assertEqual(schedule_alternatives(d),r)
