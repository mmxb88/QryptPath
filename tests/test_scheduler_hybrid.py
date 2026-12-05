import copy
import random
import unittest
from collections import Counter
from qryptpath.scheduler_hybrid import schedule_hybrid
from qryptpath.scheduler_multi import schedule_multi
from qryptpath.scheduler_portfolio import schedule_portfolio
from test_scheduler_greedy import task, model, check


class HybridTests(unittest.TestCase):
    def test_campaign(self):
        rng=random.Random(3502); counts=Counter()
        for i in range(600):
            h=6
            rows=[task(str(k), [str(j) for j in range(k) if rng.random()<.15],
                       rng.randint(3,h), rng.randint(0,2), rng.randint(1,3),
                       rng.randint(0,2), rng.randint(-4,4)) for k in range(rng.randint(2,6))]
            d=model(rows,h=h,capacity=3,budget=20)
            d['capacities']={r:[rng.randint(1,3) for _ in range(h)] for r in ('staff','lab')}
            for row in rows: row['demands']['lab']=rng.randint(0,2)
            before=copy.deepcopy(d); baseline=schedule_portfolio(d); exact=schedule_multi(d,node_limit=1000000)
            r=schedule_hybrid(d)
            with self.subTest(i=i):
                self.assertEqual(d,before)
                self.assertEqual(r['status'],exact['status'])
                self.assertNotIn('blocked_task',r)
                self.assertFalse(r['migration_ready'])
                self.assertFalse(r['optimality_verified'])
                counts[r['status']]+=1
                if r['capacity_certificate'] is not None: counts['capacity-certificate']+=1
                if r['status']=='optimal':
                    check(self,d,r); self.assertTrue(r['model_optimal']); self.assertEqual(r['schedule'],exact['schedule'])
                    if baseline['schedule'] is None: counts['rescued']+=1
                    elif r['objective'] < baseline['objective']: counts['improved']+=1
                b=schedule_hybrid(d,exact_nodes=1)
                self.assertLessEqual(b['exact_nodes'],1)
                if baseline['schedule'] is not None:
                    check(self,d,b); self.assertLessEqual(b['objective'],baseline['objective'])
                if b['status']=='infeasible': self.assertEqual(exact['status'],'infeasible')
                d['tasks'].reverse(); self.assertEqual(schedule_hybrid(d),r)
        print('R3.5c counts:',dict(sorted(counts.items())))
        self.assertEqual(counts['rescued'],1)

    def test_capacity_prefix(self):
        d=model([task(str(k),deadline=1) for k in range(10)],h=10,capacity=5)
        r=schedule_hybrid(d)
        self.assertEqual(r['status'],'infeasible')
        self.assertEqual(r['capacity_certificate'],dict(resource='staff',deadline=1,required=10,available=5))
        self.assertEqual(r['exact_status'],'not-run')

    def test_exact_limit_and_disable(self):
        d=model([task('a'),task('b')])
        r=schedule_hybrid(d,exact_nodes=1)
        self.assertEqual(r['status'],'feasible'); self.assertEqual(r['exact_status'],'search-limit')
        self.assertFalse(r['model_optimal']); check(self,d,r)
        self.assertEqual(schedule_hybrid(d,exact_nodes=0)['exact_status'],'not-run')
        for n in (True,-1,1000001):
            with self.assertRaises(ValueError): schedule_hybrid(d,exact_nodes=n)

    def test_large_and_validation(self):
        d=model([task(str(k),deadline=30) for k in range(30)],h=30,capacity=3)
        r=schedule_hybrid(d); self.assertEqual(r['status'],'feasible'); check(self,d,r)
        self.assertEqual(r['exact_status'],'not-run'); self.assertFalse(r['model_optimal'])
        d['tasks'][0]['duration']=True
        with self.assertRaises(ValueError): schedule_hybrid(d,exact_nodes=0)

    def test_prefix_not_sufficient(self):
        d=model([task('a',duration=2,deadline=3)],h=3,capacity=1)
        d['capacities']['staff']=[1,0,1]
        r=schedule_hybrid(d,exact_nodes=0)
        self.assertEqual(r['status'],'heuristic-blocked'); self.assertIsNone(r['capacity_certificate'])
        self.assertEqual(schedule_hybrid(d)['status'],'infeasible')
