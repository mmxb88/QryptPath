import itertools
import random
import unittest
from qryptpath.scheduler import schedule


def task(key, duration=1, demand=1, deadline=4, deps=(), offset=0):
    return dict(id=key, duration=duration, demand=demand, deadline=deadline,
                depends_on=list(deps), margin_offset=offset)


def doc(tasks, capacity=1, horizon=4):
    return dict(tenant='synthetic', capacity=capacity, horizon=horizon, tasks=tasks)


class SchedulerTests(unittest.TestCase):
    def test_precedence(self):
        r = schedule(doc([task('b', deps=['a']), task('a')], 2))
        self.assertEqual(r['status'], 'optimal')
        self.assertEqual([x['start'] for x in r['schedule']], [0, 1])
        self.assertFalse(r['migration_ready'])

    def test_capacity_and_deadline(self):
        r = schedule(doc([task('a', deadline=1), task('b', deadline=1)]))
        self.assertEqual(r['status'], 'infeasible')
        self.assertIsNone(r['schedule'])

    def test_limits(self):
        r = schedule(doc([task('a')]), node_limit=1)
        self.assertEqual(r['status'], 'search-limit')
        self.assertIsNone(r['objective'])
        r = schedule(doc([task('a')]), node_limit=2)
        self.assertEqual(r['status'], 'search-limit')
        self.assertEqual(r['objective'], [1, 1])

    def test_bad_input(self):
        for rows in ([task('a', deps=['b'])], [task('a', deps=['a'])],
                     [task('a'), task('a')], [task('a', duration=True)]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                schedule(doc(rows))

    def test_empty(self):
        self.assertEqual(schedule(doc([]))['objective'], [0, 0])

    def test_independent_enumeration(self):
        rng = random.Random(312)
        for _ in range(150):
            rows = [task(chr(97+i), rng.randint(1, 3), rng.randint(1, 2),
                         rng.randint(1, 4), [chr(97+j) for j in range(i) if rng.random() < .3],
                         rng.randint(-3, 3)) for i in range(4)]
            capacity = rng.randint(1, 3)
            best = None
            for starts in itertools.product(range(4), repeat=4):
                ends = [s + row['duration'] for s, row in zip(starts, rows)]
                if any(e > row['deadline'] for e, row in zip(ends, rows)):
                    continue
                if any(ends[ord(d)-97] > starts[i] for i, row in enumerate(rows) for d in row['depends_on']):
                    continue
                if any(sum(row['demand'] for i, row in enumerate(rows) if starts[i] <= t < ends[i]) > capacity for t in range(4)):
                    continue
                score = (max(0, max(e+row['margin_offset'] for e, row in zip(ends, rows))), max(ends), starts)
                if best is None or score < best:
                    best = score
            r = schedule(doc(list(reversed(rows)), capacity))
            self.assertEqual(r['status'], 'infeasible' if best is None else 'optimal')
            if best is not None:
                self.assertEqual(r['objective'], list(best[:2]))
                self.assertEqual(tuple(x['start'] for x in r['schedule']), best[2])


if __name__ == '__main__':
    unittest.main()
