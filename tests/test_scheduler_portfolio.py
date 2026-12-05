import copy
import random
import unittest
from collections import Counter
from qryptpath.scheduler_greedy import schedule_greedy
from qryptpath.scheduler_multi import schedule_multi
from qryptpath.scheduler_portfolio import schedule_portfolio
from test_scheduler_greedy import task, model, check


class PortfolioTests(unittest.TestCase):
    def test_exact_comparison(self):
        rng = random.Random(3502)
        counts = Counter()
        for i in range(600):
            h = 6
            rows = [task(str(k), [str(j) for j in range(k) if rng.random()<.15],
                         rng.randint(3,h), rng.randint(0,2), rng.randint(1,3),
                         rng.randint(0,2), rng.randint(-4,4)) for k in range(rng.randint(2,6))]
            d = model(rows,h=h,capacity=3,budget=20)
            d['capacities'] = {r:[rng.randint(1,3) for _ in range(h)] for r in ('staff','lab')}
            for row in rows:
                row['demands']['lab'] = rng.randint(0,2)
            before = copy.deepcopy(d)
            base = schedule_greedy(d)
            result = schedule_portfolio(d)
            exact = schedule_multi(d,node_limit=1000000)
            with self.subTest(i=i):
                self.assertEqual(d,before)
                self.assertNotEqual(exact['status'],'search-limit')
                counts['exact-'+exact['status']] += 1
                counts['base-'+base['status']] += 1
                counts['portfolio-'+result['status']] += 1
                self.assertFalse(result['migration_ready'])
                self.assertFalse(result['optimality_verified'])
                if result['status']=='feasible':
                    check(self,d,result)
                    self.assertEqual(exact['status'],'optimal')
                    self.assertGreaterEqual(result['objective'],exact['objective'])
                    counts['matches-exact'] += result['objective']==exact['objective']
                    if base['status']=='feasible':
                        self.assertLessEqual(result['objective'],base['objective'])
                        counts['improved-objective'] += result['objective']<base['objective']
                    else: counts['rescued'] += 1
                if base['status']=='feasible': self.assertEqual(result['status'],'feasible')
                if result['status']=='infeasible': self.assertEqual(exact['status'],'infeasible')
                d['tasks'].reverse()
                self.assertEqual(schedule_portfolio(d),result)
        print('R3.5b portfolio counts:',dict(sorted(counts.items())))
        self.assertGreater(counts['rescued']+counts['improved-objective'],0)

    def test_pass_limits(self):
        d = model([task('a'),task('b',offset=2)])
        b = schedule_greedy(d)
        p = schedule_portfolio(d,passes=1)
        self.assertEqual({k:v for k,v in p.items() if k not in ('selected_rule','attempts')},b)
        for n in (True,0,6):
            with self.assertRaises(ValueError): schedule_portfolio(d,passes=n)
        d['budget']=0
        self.assertEqual(len(schedule_portfolio(d)['attempts']),1)
        d['tasks'][0]['duration']=True
        with self.assertRaises(ValueError): schedule_portfolio(d)

    def test_dense_dag(self):
        # 20 layers of 50 tasks; every task depends on 20 prior-layer tasks.
        rows=[]
        for i in range(1000):
            layer=i//50
            deps=[str((layer-1)*50+j) for j in range(20)] if layer else []
            r=task(str(i),deps,deadline=365,cost=0)
            r['demands'].update({f'r{j}':1 for j in range(7)})
            rows.append(r)
        d=model(rows,h=365,capacity=100)
        d['capacities'].update({f'r{j}':[50]*365 for j in range(7)})
        d['capacities']['staff']=[0]+[50]*364
        result=schedule_portfolio(d)
        self.assertEqual(result['status'],'feasible')
        check(self,d,result)
        self.assertEqual(result['objective'][1],21)
        self.assertEqual(len(result['attempts']),5)
        self.assertEqual(sum(len(r['depends_on']) for r in rows),19000)
