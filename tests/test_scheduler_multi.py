import copy
import itertools
import random
import unittest
from qryptpath.scheduler import schedule
from qryptpath.scheduler_multi import schedule_multi


def task(k, demands, duration=1, cost=1, deadline=3, deps=(), offset=0):
    return dict(id=k, demands=demands, duration=duration, cost=cost, deadline=deadline,
                depends_on=list(deps), margin_offset=offset)


def model(rows, capacities=None, budget=10, horizon=3):
    return dict(tenant='synthetic', tasks=rows, capacities=capacities or {'staff': [1]*horizon},
                budget=budget, horizon=horizon)


def brute(doc):
    rows = sorted(doc['tasks'], key=lambda r: r['id'])
    if sum(r['cost'] for r in rows) > doc['budget']:
        return None
    best = None
    for starts in itertools.product(*(range(r['deadline']-r['duration']+1) for r in rows)):
        ends = {r['id']: s+r['duration'] for r,s in zip(rows,starts)}
        if any(ends[d] > s for r,s in zip(rows,starts) for d in r['depends_on']):
            continue
        if any(sum(r['demands'][resource] for r,s in zip(rows,starts) if s <= t < ends[r['id']]) > cap
               for resource,calendar in doc['capacities'].items() for t,cap in enumerate(calendar)):
            continue
        score = (max([0]+[ends[r['id']]+r['margin_offset'] for r in rows]), max(ends.values(), default=0), starts)
        if best is None or score < best:
            best = score
    return best


class MultiTests(unittest.TestCase):
    def test_calendar_and_parallelism(self):
        d = model([task('a', {'staff':1,'lab':0}), task('b', {'staff':0,'lab':1})],
                  {'staff':[0,1,1], 'lab':[1,0,1]})
        r = schedule_multi(d)
        self.assertEqual(r['objective'], [2,2])
        self.assertEqual([x['start'] for x in r['schedule']], [1,0])

    def test_budget(self):
        d = model([task('a', {'staff':1}, cost=11)])
        r = schedule_multi(d, node_limit=1)
        self.assertEqual((r['status'],r['budget_exceeded'],r['nodes']), ('infeasible',True,0))
        self.assertIsNone(r['schedule'])
        d['budget']=11
        self.assertEqual(schedule_multi(d)['status'],'optimal')

    def test_invalid(self):
        d = model([task('a', {'staff':1})])
        for bad in ({'staff':True},{},{'staff':1,'extra':0},{'staff':-1}):
            q = copy.deepcopy(d); q['tasks'][0]['demands']=bad
            with self.assertRaises(ValueError): schedule_multi(q)
        d['capacities']['staff']=[1,1]
        with self.assertRaises(ValueError): schedule_multi(d)

    def test_limit(self):
        d = model([task('a', {'staff':1})])
        self.assertEqual(schedule_multi(d,node_limit=1)['status'],'search-limit')
        r = schedule_multi(d,node_limit=2)
        self.assertEqual(r['status'],'search-limit')
        self.assertEqual(r['objective'],[1,1])
        self.assertFalse(r['migration_ready'])

    def test_independent_oracle(self):
        rng=random.Random(3201)
        for i in range(500):
            h=rng.randint(1,5)
            resources=['staff','lab']
            rows=[]
            for k in range(rng.randint(0,4)):
                rows.append(task(str(k), {r:rng.randint(0,2) for r in resources}, rng.randint(1,h),
                                 rng.randint(0,4), rng.randint(1,h), [str(j) for j in range(k) if rng.random()<.3], rng.randint(-3,3)))
            d=model(rows,{r:[rng.randint(0,3) for _ in range(h)] for r in resources},rng.randint(0,10),h)
            before=copy.deepcopy(d)
            expected=brute(d); actual=schedule_multi(d)
            with self.subTest(i=i):
                self.assertEqual(d,before)
                self.assertFalse(actual['migration_ready'])
                self.assertEqual(actual['status'],'infeasible' if expected is None else 'optimal')
                if expected is not None:
                    self.assertEqual(actual['objective'],list(expected[:2]))
                    self.assertEqual(tuple(x['start'] for x in actual['schedule']),expected[2])
                else:
                    self.assertIsNone(actual['schedule'])
                d['tasks'].reverse()
                self.assertEqual(schedule_multi(d),actual)

    def test_single_resource_parity(self):
        rng=random.Random(3202)
        for i in range(300):
            capacity=rng.randint(1,3); h=4
            old=[]; new=[]
            for k in range(rng.randint(0,4)):
                demand=rng.randint(1,3); duration=rng.randint(1,h); deadline=rng.randint(1,h)
                deps=[str(j) for j in range(k) if rng.random()<.3]; offset=rng.randint(-3,3)
                old.append(dict(id=str(k),demand=demand,duration=duration,deadline=deadline,depends_on=deps,margin_offset=offset))
                new.append(task(str(k),{'staff':demand},duration,0,deadline,deps,offset))
            a=schedule(dict(tenant='synthetic',capacity=capacity,horizon=h,tasks=old))
            b=schedule_multi(model(new,{'staff':[capacity]*h},0,h))
            with self.subTest(i=i):
                for key in ('status','objective','schedule','nodes','migration_ready'):
                    self.assertEqual(a[key],b[key])
