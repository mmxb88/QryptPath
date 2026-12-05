"""Synthetic full rollback of a declared failure snapshot; never executes changes."""
from .core import identifier, integer
from .scheduler_multi import schedule_multi


def plan_rollback(doc, *, node_limit=100000):
    integer(node_limit, 1, 1000000)
    if not isinstance(doc, dict) or set(doc) != {'tenant', 'horizon', 'capacities', 'budget', 'components'}:
        raise ValueError('invalid rollback model')
    tenant = identifier(doc['tenant'])
    horizon = integer(doc['horizon'], 1, 24)
    budget = integer(doc['budget'], 0, 1000000)
    caps = doc['capacities']
    if not isinstance(caps, dict) or not 1 <= len(caps) <= 8:
        raise ValueError('resource limit')
    for name, calendar in caps.items():
        identifier(name)
        if not isinstance(calendar, list) or len(calendar) != horizon:
            raise ValueError('invalid capacity calendar')
        for v in calendar:
            integer(v, 0, 100)
    rows = doc['components']
    if not isinstance(rows, list) or len(rows) > 8:
        raise ValueError('component limit')
    deps, changed, specs = {}, set(), {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != {'id', 'state', 'depends_on', 'recovery'}:
            raise ValueError('invalid component')
        k = identifier(row['id'])
        if k in deps:
            raise ValueError('duplicate component')
        raw = row['depends_on']
        if not isinstance(raw, list) or len(raw) > 8:
            raise ValueError('invalid dependencies')
        deps[k] = set(identifier(d) for d in raw)
        if len(deps[k]) != len(raw):
            raise ValueError('duplicate dependency')
        if row['state'] not in ('initial', 'during', 'after'):
            raise ValueError('unknown snapshot state')
        r = row['recovery']
        if row['state'] == 'initial':
            if r is not None:
                raise ValueError('initial component must not have a recovery action')
            continue
        changed.add(k)
        if r is None:
            continue
        if not isinstance(r, dict) or set(r) != {'duration', 'deadline', 'demands', 'cost'}:
            raise ValueError('invalid recovery action')
        demands = r['demands']
        if not isinstance(demands, dict) or set(demands) != set(caps):
            raise ValueError('explicit recovery demands required')
        specs[k] = dict(id=k, duration=integer(r['duration'], 1, 24),
                        deadline=integer(r['deadline'], 1, horizon),
                        demands={name: integer(v, 0, 100) for name, v in demands.items()},
                        cost=integer(r['cost'], 0, 1000000), margin_offset=0)
    if any(not ds.issubset(deps) for ds in deps.values()):
        raise ValueError('missing forward dependency')
    ancestors = {}
    pending = set(deps)
    while pending:
        ready = sorted(k for k in pending if deps[k].issubset(ancestors))
        if not ready:
            raise ValueError('cyclic forward dependency')
        for k in ready:
            ancestors[k] = deps[k].union(*(ancestors[d] for d in deps[k]))
        pending.difference_update(ready)
    blocked = sorted(changed - set(specs))
    reverse = {k: sorted(j for j in changed if k in ancestors[j]) for k in sorted(changed)}
    result = dict(tenant=tenant, required_components=sorted(changed), blocked_components=blocked,
                  rollback_dependencies=reverse, migration_ready=False, rollback_verified=False,
                  assurance='synthetic-snapshot-only')
    if blocked:
        return dict(result, status='recovery-blocked', nodes=0, schedule=None, makespan=None, fixed_cost=None)
    tasks = [dict(specs[k], depends_on=reverse[k]) for k in sorted(changed)]
    r = schedule_multi(dict(tenant=tenant, horizon=horizon, capacities=caps, budget=budget, tasks=tasks),
                       node_limit=node_limit)
    return dict(result, status=r['status'], nodes=r['nodes'], schedule=r['schedule'],
                makespan=None if r['objective'] is None else r['objective'][1], fixed_cost=r['fixed_cost'])
