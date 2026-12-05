import copy
import random
import unittest
from qryptpath.scheduler_greedy import schedule_greedy
from qryptpath.scheduler_multi import schedule_multi


def task(k, deps=(), deadline=6, demand=1, duration=1, cost=1, offset=0):
    return dict(id=k,depends_on=list(deps),deadline=deadline,demands={'staff':demand},duration=duration,cost=cost,margin_offset=offset)


def model(rows,h=6,capacity=2,budget=1000):
    return dict(tenant='lab',tasks=rows,horizon=h,capacities={'staff':[capacity]*h},budget=budget)


def check(test,d,r):
    ps={p['id']:p for p in r['schedule']}; rows={x['id']:x for x in d['tasks']}
    test.assertEqual(len(ps),len(r['schedule'])); test.assertEqual(set(ps),set(rows))
    for k,p in ps.items():
        a=rows[k]; test.assertTrue(0<=p['start']<p['finish']<=a['deadline'])
        test.assertEqual(p['finish']-p['start'],a['duration'])
        test.assertTrue(all(ps[x]['finish']<=p['start'] for x in a['depends_on']))
    for res,cal in d['capacities'].items():
        for t,cap in enumerate(cal):
            test.assertLessEqual(sum(rows[k]['demands'][res] for k,p in ps.items() if p['start']<=t<p['finish']),cap)
    test.assertLessEqual(sum(a['cost'] for a in rows.values()),d['budget'])
    test.assertEqual(r['objective'],[max([0]+[p['finish']+rows[k]['margin_offset'] for k,p in ps.items()]),max([0]+[p['finish'] for p in ps.values()])])


class GreedyTests(unittest.TestCase):
    def test_large(self):
        for n in (10,100,1000):
            d=model([task(str(i),deadline=100) for i in range(n)],h=100,capacity=10)
            r=schedule_greedy(d); self.assertEqual(r['status'],'feasible'); check(self,d,r)
            self.assertEqual(r['objective'][1],(n+9)//10); self.assertFalse(r['migration_ready'])

    def test_chain(self):
        d=model([task(str(i),[str(i-1)] if i else [],deadline=100) for i in range(100)],h=100)
        r=schedule_greedy(d); check(self,d,r); self.assertEqual(r['objective'][1],100)

    def test_proofs(self):
        self.assertEqual(schedule_greedy(model([task('a')],budget=0))['status'],'infeasible')
        self.assertEqual(schedule_greedy(model([task('a'),task('b',['a'],deadline=1)]))['reason'],'precedence-deadline-bound')
        self.assertEqual(schedule_greedy(model([task('a')],capacity=0))['status'],'heuristic-blocked')

    def test_invalid(self):
        for rows in ([task('a',['a'])],[task('a',['x'])],[task('a'),task('a')],[task('a',duration=True)]):
            with self.assertRaises(ValueError): schedule_greedy(model(rows,budget=0))

    def test_oracle(self):
        rng=random.Random(3501)
        for i in range(300):
            d=model([task(str(k),[str(j) for j in range(k) if rng.random()<.25],rng.randint(1,4),rng.randint(0,2),rng.randint(1,4),rng.randint(0,3),rng.randint(-2,2)) for k in range(rng.randint(0,5))],h=4,capacity=rng.randint(0,3),budget=rng.randint(0,10))
            before=copy.deepcopy(d); r=schedule_greedy(d); exact=schedule_multi(d)
            with self.subTest(i=i):
                self.assertEqual(d,before)
                if r['status']=='feasible':
                    check(self,d,r); self.assertEqual(exact['status'],'optimal'); self.assertGreaterEqual(r['objective'],exact['objective'])
                if r['status']=='infeasible': self.assertEqual(exact['status'],'infeasible')
                d['tasks'].reverse(); self.assertEqual(schedule_greedy(d),r)
