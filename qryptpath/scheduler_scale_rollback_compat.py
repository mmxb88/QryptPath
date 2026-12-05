"""Scenario-bound declared compatibility for scalable synthetic rollback."""
from .core import identifier, integer
from .scheduler_coupled import digest
from .scheduler_scale_rollback import plan_scale_rollback
from .scheduler_scale_search import search_scale_compatible
from .scheduler_scale_compat import verify_scale_compatible

LABELS = {'failed': 'initial', 'restoring': 'during:restore', 'restored': 'after:restore'}


def plan_scale_rollback_compatible(doc, policy, matrix, recovery, forward, scenario, rollback_matrix, *, expected_version, exact_nodes=100000, placement_limit=100000):
    integer(placement_limit, 1, 1000000)
    base = plan_scale_rollback(doc, policy, matrix, recovery, forward, scenario,
                               expected_version=expected_version, exact_nodes=exact_nodes)
    if not isinstance(rollback_matrix, dict) or set(rollback_matrix) != {'scenario_sha256', 'links'} or rollback_matrix['scenario_sha256'] != digest(scenario):
        raise ValueError('rollback matrix scope mismatch')
    phases = base['phases']
    active = {k for k, p in phases.items() if p != 'initial'}
    states = {k: set(LABELS) if k in active else {'unchanged'} for k in phases}
    raw = rollback_matrix['links']
    if not isinstance(raw, list) or len(raw) > 20000:
        raise ValueError('rollback link limit')
    seen, translated = set(), []
    constant_ok = True
    for link in raw:
        if not isinstance(link, dict) or set(link) != {'left', 'right', 'allowed'}:
            raise ValueError('invalid rollback link')
        a, b = identifier(link['left']), identifier(link['right'])
        key = tuple(sorted((a,b)))
        if a == b or a not in states or b not in states or key in seen:
            raise ValueError('invalid or duplicate rollback link')
        seen.add(key)
        pairs = link['allowed']; allowed = set()
        if not isinstance(pairs, list) or len(pairs) > 9:
            raise ValueError('rollback pair limit')
        for p in pairs:
            if not isinstance(p, list) or len(p) != 2 or any(not isinstance(x,str) for x in p) or p[0] not in states[a] or p[1] not in states[b] or tuple(p) in allowed:
                raise ValueError('invalid or duplicate rollback state pair')
            allowed.add(tuple(p))
        if a in active and b in active:
            translated.append(dict(left=a,right=b,allowed=[[LABELS[x],LABELS[y]] for x,y in sorted(allowed)]))
        else:
            constant_ok &= all((x,y) in allowed for x in states[a] for y in states[b])
    required = {tuple(sorted((l['left'],l['right']))) for l in matrix['links']}
    missing = sorted(required - seen)
    out = dict(base, matrix_sha256=digest(rollback_matrix), missing_links=[list(k) for k in missing],
               schedule=None,makespan=None,fixed_cost=None,model_optimal=False,
               declared_rollback_schedule_checked=False,declared_rollback_compatibility_checked=False,
               assurance='synthetic-scale-rollback-matrix-only')
    out.pop('reason',None)
    if base['blocked_components']: return dict(out,status='recovery-blocked')
    if missing: return dict(out,status='compatibility-blocked')
    if not constant_ok: return dict(out,status='infeasible',reason='constant-endpoint-denied')
    if base['status']=='infeasible': return dict(out,status='infeasible',reason=base.get('reason'))
    tasks = [dict(id=a['task'],deadline=min(scenario['horizon'],recovery['limits'][a['task']]),
                  depends_on=base['rollback_dependencies'][a['task']],alternatives=[dict(id='restore',duration=a['duration'],demands=a['demands'],cost=a['cost'],margin_offset=0)]) for a in scenario['actions']]
    d = dict(tenant=doc['tenant'],horizon=scenario['horizon'],capacities=scenario['capacities'],budget=scenario['budget'],tasks=tasks)
    p = dict(tenant=doc['tenant'],version=expected_version,approvals=[dict(task=a['id'],alternative='restore',reference='derived-claim') for a in tasks])
    m = dict(input_sha256=digest([d,p]),links=translated)
    r = search_scale_compatible(d,p,m,expected_version=expected_version,exact_nodes=exact_nodes,placement_limit=placement_limit)
    if r['schedule'] is None: return dict(out,status=r['status'])
    verify_scale_compatible(d,p,m,r,expected_version=expected_version)
    return dict(out,status=r['status'],schedule=[{k:v for k,v in q.items() if k!='alternative'} for q in r['schedule']],makespan=r['objective'][1],fixed_cost=r['objective'][2],model_optimal=r['model_optimal'],declared_rollback_schedule_checked=True,declared_rollback_compatibility_checked=True)
