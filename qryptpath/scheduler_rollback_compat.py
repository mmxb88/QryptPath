"""Synthetic compatibility during a coupled rollback; no execution or trust claim."""
from .core import identifier, integer
from .scheduler_coupled import digest, plan_coupled
from .scheduler_compatibility import schedule_compatible


LABELS = {'failed': 'initial', 'restoring': 'during:restore', 'restored': 'after:restore'}


def plan_rollback_compatible(doc, policy, recovery, forward, scenario, matrix, *, expected_version, node_limit=100000):
    integer(node_limit, 1, 1000000)
    # Validate the coupled inputs and derive the reverse DAG, not a final schedule.
    base = plan_coupled(doc, policy, recovery, forward, scenario,
                        expected_version=expected_version, node_limit=1)
    if not isinstance(matrix, dict) or set(matrix) != {'scenario_sha256', 'links'} or matrix['scenario_sha256'] != digest(scenario):
        raise ValueError('rollback matrix scope mismatch')
    phases = base['phases']
    active = set(base['required_components'])
    states = {k: set(LABELS) if k in active else {'unchanged'} for k in phases}
    links = matrix['links']
    if not isinstance(links, list) or len(links) > 28:
        raise ValueError('rollback link limit')
    seen, translated = set(), []
    constant_ok = True
    for link in links:
        if not isinstance(link, dict) or set(link) != {'left', 'right', 'allowed'}:
            raise ValueError('invalid rollback link')
        l, r = identifier(link['left']), identifier(link['right'])
        key = tuple(sorted((l, r)))
        if l == r or l not in states or r not in states or key in seen:
            raise ValueError('invalid or duplicate rollback link')
        seen.add(key)
        pairs = link['allowed']
        if not isinstance(pairs, list) or len(pairs) > 9:
            raise ValueError('rollback pair limit')
        allowed = set()
        for p in pairs:
            if not isinstance(p, list) or len(p) != 2 or any(not isinstance(x, str) for x in p):
                raise ValueError('invalid rollback pair')
            if p[0] not in states[l] or p[1] not in states[r] or tuple(p) in allowed:
                raise ValueError('unknown or duplicate rollback state pair')
            allowed.add(tuple(p))
        if l in active and r in active:
            translated.append(dict(left=l, right=r, allowed=[[LABELS[a], LABELS[b]] for a,b in sorted(allowed)]))
        else:
            # Every state of an active endpoint must occur, including the endpoints.
            constant_ok &= all((a,b) in allowed for a in states[l] for b in states[r])
    required = {tuple(sorted((l['left'], l['right']))) for l in doc['links']}
    missing = sorted(required - seen)
    out = dict(tenant=doc['tenant'], forward_sha256=base['forward_sha256'],
               scenario_sha256=base['scenario_sha256'], matrix_sha256=digest(matrix),
               phases=phases, missing_links=[list(x) for x in missing],
               blocked_components=base['blocked_components'], validation_nodes=base['nodes'],
               work_units=0, schedule=None, makespan=None, fixed_cost=None,
               declared_compatibility_checked=False, rollback_verified=False,
               rollback_compatibility_verified=False, migration_ready=False,
               assurance='synthetic-rollback-matrix-only')
    if base['blocked_components']:
        return dict(out, status='recovery-blocked')
    if missing:
        return dict(out, status='compatibility-blocked')
    if not constant_ok:
        return dict(out, status='infeasible')
    tasks = [dict(id=a['task'], deadline=min(scenario['horizon'], recovery['max_recovery_periods'][a['task']]),
                  depends_on=base['rollback_dependencies'][a['task']], alternatives=[dict(
                      id='restore', duration=a['duration'], cost=a['cost'], demands=a['demands'], margin_offset=0)])
             for a in scenario['actions']]
    result = schedule_compatible(dict(tenant=doc['tenant'], capacities=scenario['capacities'],
                horizon=scenario['horizon'], budget=scenario['budget'], tasks=tasks, links=translated), node_limit=node_limit)
    schedule = result['schedule']
    return dict(out, status=result['status'], work_units=result['work_units'],
                schedule=None if schedule is None else [{k:v for k,v in p.items() if k != 'alternative'} for p in schedule],
                makespan=None if schedule is None else result['objective'][1],
                fixed_cost=None if schedule is None else result['objective'][2],
                declared_compatibility_checked=schedule is not None)
