"""Bounded exact scheduler for synthetic, explicitly supplied migration tasks."""
from .core import identifier, integer


def schedule(doc, *, node_limit=100000):
    """One resource pool, fixed durations, integer periods; no change authorization."""
    integer(node_limit, 1, 1000000)
    if not isinstance(doc, dict) or set(doc) != {'tenant', 'capacity', 'horizon', 'tasks'}:
        raise ValueError('invalid scheduling input')
    tenant = identifier(doc['tenant'])
    capacity = integer(doc['capacity'], 1, 100)
    horizon = integer(doc['horizon'], 1, 24)
    rows = doc['tasks']
    if not isinstance(rows, list) or len(rows) > 8:
        raise ValueError('small oracle task limit')
    tasks = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != {'id', 'duration', 'demand', 'deadline', 'depends_on', 'margin_offset'}:
            raise ValueError('invalid task fields')
        key = identifier(row['id'])
        if key in tasks:
            raise ValueError('duplicate task')
        deps = row['depends_on']
        if not isinstance(deps, list) or len(deps) > 8:
            raise ValueError('invalid dependencies')
        deps = tuple(sorted(identifier(d) for d in deps))
        if len(set(deps)) != len(deps):
            raise ValueError('duplicate dependency')
        tasks[key] = (integer(row['duration'], 1, 24), integer(row['demand'], 1, 100),
                      integer(row['deadline'], 1, horizon), deps,
                      integer(row['margin_offset'], -1200, 1200))
    order = []
    pending = set(tasks)
    if any(d not in tasks for t in tasks.values() for d in t[3]):
        raise ValueError('missing dependency')
    while pending:
        ready = sorted(k for k in pending if set(tasks[k][3]).issubset(order))
        if not ready:
            raise ValueError('cyclic dependency')
        order.extend(ready)
        pending.difference_update(ready)
    usage = [0] * horizon
    starts = {}
    best = None
    best_starts = None
    nodes = 0
    exhausted = False

    def visit(i, margin, makespan):
        nonlocal best, best_starts, nodes, exhausted
        if nodes == node_limit:
            exhausted = True
            return
        nodes += 1
        if best is not None and (margin, makespan) > best[:2]:
            return
        if i == len(order):
            score = (margin, makespan, tuple(starts[k] for k in sorted(tasks)))
            if best is None or score < best:
                best, best_starts = score, dict(starts)
            return
        k = order[i]
        duration, demand, deadline, deps, offset = tasks[k]
        earliest = max((starts[d] + tasks[d][0] for d in deps), default=0)
        for start in range(earliest, deadline - duration + 1):
            end = start + duration
            if any(usage[t] + demand > capacity for t in range(start, end)):
                continue
            starts[k] = start
            for t in range(start, end):
                usage[t] += demand
            visit(i + 1, max(margin, end + offset, 0), max(makespan, end))
            for t in range(start, end):
                usage[t] -= demand
            del starts[k]
            if exhausted:
                break

    visit(0, 0, 0)
    status = ('search-limit' if exhausted else 'optimal' if best is not None else 'infeasible')
    return {'tenant': tenant, 'status': status, 'nodes': nodes,
            'objective': list(best[:2]) if best is not None else None,
            'schedule': [{'id': k, 'start': best_starts[k], 'finish': best_starts[k] + tasks[k][0]}
                         for k in sorted(tasks)] if best_starts is not None else None,
            'migration_ready': False, 'assurance': 'synthetic-model-only'}
