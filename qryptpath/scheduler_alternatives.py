"""R3.3 synthetic alternative selection; no compatibility or authorization inference."""
from itertools import product
from .core import identifier, integer
from .scheduler_multi import schedule_multi


def schedule_alternatives(doc, *, node_limit=100000):
    """Budget counts one unit per combination plus all inner search nodes."""
    integer(node_limit, 1, 1000000)
    if not isinstance(doc, dict) or set(doc) != {'tenant', 'capacities', 'budget', 'horizon', 'tasks'}:
        raise ValueError('invalid model')
    tenant = identifier(doc['tenant'])
    h = integer(doc['horizon'], 1, 24)
    budget = integer(doc['budget'], 0, 1000000)
    caps = doc['capacities']
    if not isinstance(caps, dict) or not 1 <= len(caps) <= 8:
        raise ValueError('resource limit')
    for name, calendar in caps.items():
        identifier(name)
        if not isinstance(calendar, list) or len(calendar) != h:
            raise ValueError('invalid capacity calendar')
        for v in calendar:
            integer(v, 0, 100)
    rows = doc['tasks']
    if not isinstance(rows, list) or len(rows) > 8:
        raise ValueError('task limit')
    tasks = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != {'id', 'deadline', 'depends_on', 'alternatives'}:
            raise ValueError('invalid task')
        k = identifier(row['id'])
        if k in tasks:
            raise ValueError('duplicate task')
        deadline = integer(row['deadline'], 1, h)
        deps = row['depends_on']
        if not isinstance(deps, list) or len(deps) > 8:
            raise ValueError('invalid dependencies')
        deps = sorted(identifier(d) for d in deps)
        if len(set(deps)) != len(deps):
            raise ValueError('duplicate dependency')
        options = row['alternatives']
        if not isinstance(options, list) or not 1 <= len(options) <= 4:
            raise ValueError('alternative limit')
        choices = {}
        for a in options:
            if not isinstance(a, dict) or set(a) != {'id', 'duration', 'demands', 'cost', 'margin_offset'}:
                raise ValueError('invalid alternative')
            aid = identifier(a['id'])
            if aid in choices:
                raise ValueError('duplicate alternative')
            demands = a['demands']
            if not isinstance(demands, dict) or set(demands) != set(caps):
                raise ValueError('invalid demands')
            choices[aid] = dict(id=k, deadline=deadline, depends_on=deps,
                duration=integer(a['duration'], 1, 24), cost=integer(a['cost'], 0, 1000000),
                demands={r: integer(demands[r], 0, 100) for r in sorted(caps)},
                margin_offset=integer(a['margin_offset'], -1200, 1200))
        tasks[k] = (deps, choices)
    # Validate the entire DAG, even if no combination can be afforded.
    pending = set(tasks)
    if any(d not in tasks for deps, _ in tasks.values() for d in deps):
        raise ValueError('missing dependency')
    while pending:
        ready = {k for k in pending if not pending.intersection(tasks[k][0])}
        if not ready:
            raise ValueError('cyclic dependency')
        pending -= ready
    ids = sorted(tasks)
    best = None
    placement = None
    spent = combinations = 0
    truncated = False
    for combo in product(*(sorted(tasks[k][1]) for k in ids)):
        if spent == node_limit:
            truncated = True
            break
        spent += 1
        combinations += 1
        fixed = [tasks[k][1][a] for k, a in zip(ids, combo)]
        cost = sum(t['cost'] for t in fixed)
        if cost > budget:
            continue
        if spent == node_limit:
            truncated = True
            break
        r = schedule_multi(dict(tenant=tenant, horizon=h, capacities=caps, budget=budget, tasks=fixed),
                           node_limit=node_limit-spent)
        spent += r['nodes']
        if r['schedule'] is not None:
            score = (*r['objective'], cost, combo, tuple(p['start'] for p in r['schedule']))
            if best is None or score < best:
                best = score
                placement = [dict(p, alternative=a) for p, a in zip(r['schedule'], combo)]
        if r['status'] == 'search-limit':
            truncated = True
            break
    return dict(tenant=tenant, status='search-limit' if truncated else 'optimal' if best is not None else 'infeasible',
                work_units=spent, combinations_considered=combinations,
                objective=list(best[:3]) if best is not None else None, schedule=placement,
                migration_ready=False, assurance='synthetic-model-only')
