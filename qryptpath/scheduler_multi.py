"""R3.2 isolated synthetic oracle: renewable calendars and a fixed cost cap."""
from .core import identifier, integer


def schedule_multi(doc, *, node_limit=100000):
    integer(node_limit, 1, 1000000)
    if not isinstance(doc, dict) or set(doc) != {'tenant', 'capacities', 'budget', 'horizon', 'tasks'}:
        raise ValueError('invalid model')
    tenant = identifier(doc['tenant'])
    horizon = integer(doc['horizon'], 1, 24)
    budget = integer(doc['budget'], 0, 1000000)
    raw = doc['capacities']
    if not isinstance(raw, dict) or not 1 <= len(raw) <= 8:
        raise ValueError('resource limit')
    caps = {}
    for name, calendar in raw.items():
        identifier(name)
        if not isinstance(calendar, list) or len(calendar) != horizon:
            raise ValueError('invalid capacity calendar')
        caps[name] = tuple(integer(v, 0, 100) for v in calendar)
    rows = doc['tasks']
    if not isinstance(rows, list) or len(rows) > 8:
        raise ValueError('task limit')
    tasks = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != {'id', 'duration', 'demands', 'cost', 'deadline', 'depends_on', 'margin_offset'}:
            raise ValueError('invalid task fields')
        k = identifier(row['id'])
        if k in tasks:
            raise ValueError('duplicate task')
        demands, deps = row['demands'], row['depends_on']
        if not isinstance(demands, dict) or set(demands) != set(caps):
            raise ValueError('explicit demand for every resource required')
        if not isinstance(deps, list) or len(deps) > 8:
            raise ValueError('invalid dependencies')
        deps = tuple(sorted(identifier(d) for d in deps))
        if len(set(deps)) != len(deps):
            raise ValueError('duplicate dependency')
        tasks[k] = (integer(row['duration'], 1, 24),
                    tuple((r, integer(demands[r], 0, 100)) for r in sorted(caps)),
                    integer(row['cost'], 0, 1000000), integer(row['deadline'], 1, horizon),
                    deps, integer(row['margin_offset'], -1200, 1200))
    if any(d not in tasks for t in tasks.values() for d in t[4]):
        raise ValueError('missing dependency')
    order, pending = [], set(tasks)
    while pending:
        ready = sorted(k for k in pending if set(tasks[k][4]).issubset(order))
        if not ready:
            raise ValueError('cyclic dependency')
        order.extend(ready)
        pending.difference_update(ready)
    cost = sum(t[2] for t in tasks.values())
    usage = {r: [0] * horizon for r in caps}
    starts, best, best_starts = {}, None, None
    nodes, exhausted = 0, False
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
        duration, demands, _, deadline, deps, offset = tasks[k]
        earliest = max((starts[d] + tasks[d][0] for d in deps), default=0)
        for start in range(earliest, deadline - duration + 1):
            end = start + duration
            if any(usage[r][t] + demand > caps[r][t] for r, demand in demands for t in range(start, end)):
                continue
            starts[k] = start
            for r, demand in demands:
                for t in range(start, end):
                    usage[r][t] += demand
            visit(i + 1, max(margin, end + offset, 0), max(makespan, end))
            for r, demand in demands:
                for t in range(start, end):
                    usage[r][t] -= demand
            del starts[k]
            if exhausted:
                break
    if cost <= budget:
        visit(0, 0, 0)
    status = 'search-limit' if exhausted else 'optimal' if best is not None else 'infeasible'
    return {'tenant': tenant, 'status': status, 'nodes': nodes, 'fixed_cost': cost,
            'budget_exceeded': cost > budget,
            'objective': list(best[:2]) if best is not None else None,
            'schedule': [{'id': k, 'start': best_starts[k], 'finish': best_starts[k] + tasks[k][0]}
                         for k in sorted(tasks)] if best_starts is not None else None,
            'migration_ready': False, 'assurance': 'synthetic-model-only'}
