import copy
import itertools
import random
import unittest
from collections import Counter
from qryptpath.scheduler_rollback import plan_rollback


def component(k, deps=(), state='after', duration=1, deadline=4, demand=1, cost=1):
    return dict(id=k, depends_on=list(deps), state=state, recovery=None if state=='initial' else
                dict(duration=duration, deadline=deadline, demands={'staff':demand}, cost=cost))


def snapshot(rows, calendar=(2,2,2,2), budget=20):
    return dict(tenant='lab', horizon=len(calendar), capacities={'staff':list(calendar)}, budget=budget, components=rows)


def oracle(d):
    rows = sorted((r for r in d['components'] if r['state']!='initial'),key=lambda r:r['id'])
    if any(r['recovery'] is None for r in rows): return 'recovery-blocked',None
    all_rows={r['id']:r for r in d['components']}
    def reaches(k,target):
        return target in all_rows[k]['depends_on'] or any(reaches(p,target) for p in all_rows[k]['depends_on'])
    if sum(r['recovery']['cost'] for r in rows)>d['budget']: return 'infeasible',None
    best=None
    for starts in itertools.product(*(range(r['recovery']['deadline']-r['recovery']['duration']+1) for r in rows)):
        ends=[s+r['recovery']['duration'] for r,s in zip(rows,starts)]
        if any(ends[j]>starts[i] for i,a in enumerate(rows) for j,b in enumerate(rows) if reaches(b['id'],a['id'])): continue
        if any(sum(r['recovery']['demands'][res] for i,r in enumerate(rows) if starts[i]<=t<ends[i])>cap for res,cal in d['capacities'].items() for t,cap in enumerate(cal)): continue
        score=(max(ends,default=0),starts)
        if best is None or score<best: best=score
    return ('optimal' if best is not None else 'infeasible'),best


class RollbackTests(unittest.TestCase):
    def test_reverse_transitive(self):
        d=snapshot([component('a'),component('b',['a'],state='initial'),component('c',['b'],state='during')])
        r=plan_rollback(d)
        self.assertEqual(r['rollback_dependencies'],{'a':['c'],'c':[]})
        self.assertEqual(r['schedule'],[dict(id='a',start=1,finish=2),dict(id='c',start=0,finish=1)])
        self.assertFalse(r['rollback_verified'])

    def test_missing_and_invalid(self):
        d=snapshot([component('a'),component('b')]); d['components'][0]['recovery']=None
        self.assertEqual(plan_rollback(d)['status'],'recovery-blocked')
        d['components'][1]['recovery']['duration']=True
        with self.assertRaises(ValueError): plan_rollback(d)

    def test_dag_validation(self):
        for rows in ([component('a',['missing'])],[component('a',['b']),component('b',['a'])],[component('a'),component('a')]):
            with self.assertRaises(ValueError): plan_rollback(snapshot(rows))

    def test_capacity_budget_deadline(self):
        d=snapshot([component('a',deadline=1),component('b',deadline=1)],calendar=(1,))
        self.assertEqual(plan_rollback(d)['status'],'infeasible')
        d['capacities']['staff']=[2]; self.assertEqual(plan_rollback(d)['makespan'],1)
        d['budget']=1; self.assertEqual(plan_rollback(d)['status'],'infeasible')

    def test_empty_and_limit(self):
        self.assertEqual(plan_rollback(snapshot([component('a',state='initial')]))['schedule'],[])
        d=snapshot([component('a')]); self.assertEqual(plan_rollback(d,node_limit=1)['status'],'search-limit')

    def test_seeded_oracle(self):
        rng=random.Random(3405); counts=Counter()
        for i in range(400):
            h=rng.randint(1,4); rows=[]
            for k in range(rng.randint(0,5)):
                r=component(str(k),[str(j) for j in range(k) if rng.random()<.35],rng.choice(('initial','during','after')),rng.randint(1,h),rng.randint(1,h),rng.randint(0,2),rng.randint(0,3))
                if r['recovery'] is not None and rng.random()<.08: r['recovery']=None
                rows.append(r)
            d=snapshot(rows,[rng.randint(0,3) for _ in range(h)],rng.randint(0,10))
            d['capacities']['lab']=[rng.randint(0,3) for _ in range(h)]
            for r in rows:
                if r['recovery'] is not None: r['recovery']['demands']['lab']=rng.randint(0,2)
            before=copy.deepcopy(d); status,best=oracle(d); result=plan_rollback(d)
            with self.subTest(i=i):
                self.assertEqual(d,before); self.assertEqual(result['status'],status); counts[status]+=1
                self.assertFalse(result['migration_ready']); self.assertFalse(result['rollback_verified'])
                if best is None: self.assertIsNone(result['schedule'])
                else: self.assertEqual((result['makespan'],tuple(p['start'] for p in result['schedule'])),best)
                for lim in (1,3,10):
                    b=plan_rollback(d,node_limit=lim); self.assertLessEqual(b['nodes'],lim); counts['bounded-'+b['status']]+=1
                    if b['status']!='search-limit': self.assertEqual(b['status'],status)
                    if b['schedule'] is not None:
                        selected={p['id']:p for p in b['schedule']}
                        active={r['id']:r['recovery'] for r in rows if r['state']!='initial'}
                        self.assertEqual(len(selected),len(b['schedule']))
                        self.assertEqual(set(selected),set(active))
                        for k,a in active.items():
                            p=selected[k]
                            self.assertGreaterEqual(p['start'],0)
                            self.assertEqual(p['finish']-p['start'],a['duration'])
                            self.assertLessEqual(p['finish'],a['deadline'])
                            self.assertTrue(all(selected[j]['finish']<=p['start'] for j in b['rollback_dependencies'][k]))
                        for res,cal in d['capacities'].items():
                            for t,cap in enumerate(cal):
                                self.assertLessEqual(sum(active[k]['demands'][res] for k,p in selected.items() if p['start']<=t<p['finish']),cap)
                        self.assertLessEqual(sum(a['cost'] for a in active.values()),d['budget'])
                        self.assertEqual(b['makespan'],max((p['finish'] for p in selected.values()),default=0))
                        self.assertGreaterEqual(b['makespan'],best[0])
                rows.reverse()
                self.assertEqual(plan_rollback(d),result)
        print('R3.4e counts:',dict(sorted(counts.items())))
