"""Independent small-instance oracle and bounded-search invariants."""
import copy
import itertools
import random
import unittest
from qryptpath.scheduler import schedule


def oracle(doc):
    rows = sorted(doc['tasks'], key=lambda r: r['id'])
    best = None
    for starts in itertools.product(*(range(r['deadline'] - r['duration'] + 1) for r in rows)):
        ends = {r['id']: s + r['duration'] for r, s in zip(rows, starts)}
        if any(ends[d] > s for r, s in zip(rows, starts) for d in r['depends_on']):
            continue
        if any(sum(r['demand'] for r, s in zip(rows, starts) if s <= t < ends[r['id']]) > doc['capacity'] for t in range(doc['horizon'])):
            continue
        score = (max([0] + [ends[r['id']] + r['margin_offset'] for r in rows]), max(ends.values(), default=0), starts)
        if best is None or score < best:
            best = score
    return best


def instances():
    rng = random.Random(3101)
    for _ in range(1000):
        horizon = rng.randint(1, 6)
        ids = rng.sample(list('abcdefgh'), rng.randint(0, 5))
        rows = []
        for i, key in enumerate(ids):
            rows.append(dict(id=key, duration=rng.randint(1, horizon), demand=rng.randint(1, 3), deadline=rng.randint(1, horizon), depends_on=[d for d in ids[:i] if rng.random() < .35], margin_offset=rng.randint(-8, 8)))
        rng.shuffle(rows)
        yield dict(tenant='synthetic', capacity=rng.randint(1, 4), horizon=horizon, tasks=rows)


class AdversarialSchedulerTests(unittest.TestCase):
    def test_oracle_and_permutation(self):
        for i, doc in enumerate(instances()):
            with self.subTest(i=i):
                before = copy.deepcopy(doc)
                expected = oracle(doc)
                result = schedule(doc)
                self.assertEqual(doc, before)
                self.assertFalse(result['migration_ready'])
                self.assertEqual(result['status'], 'infeasible' if expected is None else 'optimal')
                if expected is None:
                    self.assertIsNone(result['schedule'])
                    self.assertIsNone(result['objective'])
                else:
                    self.assertEqual(result['objective'], list(expected[:2]))
                    self.assertEqual(tuple(x['start'] for x in result['schedule']), expected[2])
                doc['tasks'].reverse()
                for row in doc['tasks']:
                    row['depends_on'].reverse()
                self.assertEqual(schedule(doc), result)

    def test_bounded_search(self):
        for i, doc in enumerate(instances()):
            exact = oracle(doc)
            for limit in (1, 3, 7):
                with self.subTest(i=i, limit=limit):
                    r = schedule(doc, node_limit=limit)
                    self.assertLessEqual(r['nodes'], limit)
                    self.assertFalse(r['migration_ready'])
                    if r['status'] == 'infeasible':
                        self.assertIsNone(exact)
                    if r['status'] == 'optimal':
                        self.assertIsNotNone(exact)
                        self.assertEqual(r['objective'], list(exact[:2]))
                    if r['schedule'] is not None:
                        rows = {x['id']: x for x in doc['tasks']}
                        placements = {x['id']: x for x in r['schedule']}
                        self.assertEqual(set(rows), set(placements))
                        for key, row in rows.items():
                            p = placements[key]
                            self.assertGreaterEqual(p['start'], 0)
                            self.assertEqual(p['finish'] - p['start'], row['duration'])
                            self.assertLessEqual(p['finish'], row['deadline'])
                            self.assertTrue(all(placements[d]['finish'] <= p['start'] for d in row['depends_on']))
                        for t in range(doc['horizon']):
                            self.assertLessEqual(sum(rows[k]['demand'] for k,p in placements.items() if p['start'] <= t < p['finish']), doc['capacity'])
                        score = (max([0] + [p['finish'] + rows[k]['margin_offset'] for k,p in placements.items()]), max([0] + [p['finish'] for p in placements.values()]))
                        self.assertEqual(r['objective'], list(score))
                        self.assertIsNotNone(exact)
                        self.assertGreaterEqual(score, exact[:2])
