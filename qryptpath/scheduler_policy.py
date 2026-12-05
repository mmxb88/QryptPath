"""Claimed planning approvals and independent incumbent feasibility checks."""
import copy
import hashlib
import json
from .core import identifier, integer
from .scheduler_compatibility import schedule_compatible


def prepare(doc, policy, expected_version):
    # Validate the entire original model, including options that will be excluded.
    schedule_compatible(doc, node_limit=1)
    if not isinstance(policy, dict) or set(policy) != {'tenant', 'version', 'approvals'}:
        raise ValueError('invalid policy')
    if policy['tenant'] != doc['tenant'] or identifier(policy['version']) != identifier(expected_version):
        raise ValueError('policy scope or version mismatch')
    options = {r['id']: {a['id'] for a in r['alternatives']} for r in doc['tasks']}
    approvals = policy['approvals']
    if not isinstance(approvals, list) or len(approvals) > 32:
        raise ValueError('approval limit')
    allowed = {k: set() for k in options}
    for a in approvals:
        if not isinstance(a, dict) or set(a) != {'task', 'alternative', 'reference'}:
            raise ValueError('invalid approval')
        k, opt = identifier(a['task']), identifier(a['alternative'])
        identifier(a['reference'])
        if k not in options or opt not in options[k] or opt in allowed[k]:
            raise ValueError('unknown or duplicate approval')
        allowed[k].add(opt)
    filtered = copy.deepcopy(doc)
    for r in filtered['tasks']:
        r['alternatives'] = [a for a in r['alternatives'] if a['id'] in allowed[r['id']]]
    states = {k: {'initial'} | {f'{phase}:{a}' for a in opts for phase in ('during', 'after')}
              for k, opts in allowed.items()}
    for l in filtered['links']:
        l['allowed'] = [p for p in l['allowed'] if p[0] in states[l['left']] and p[1] in states[l['right']]]
    digest = hashlib.sha256(json.dumps([doc, policy], sort_keys=True, separators=(',', ':'),
                                      ensure_ascii=True, allow_nan=False).encode('ascii')).hexdigest()
    return filtered, sorted(k for k, opts in allowed.items() if not opts), digest


def check_schedule(doc, placement, objective):
    """Recompute feasibility and objective directly; never certify optimality."""
    rows = {r['id']: r for r in doc['tasks']}
    if not isinstance(placement, list) or len(placement) != len(rows):
        raise ValueError('missing placements')
    ps, opts = {}, {}
    for p in placement:
        if not isinstance(p, dict) or set(p) != {'id', 'start', 'finish', 'alternative'}:
            raise ValueError('invalid placement')
        k, aid = identifier(p['id']), identifier(p['alternative'])
        if k not in rows or k in ps:
            raise ValueError('unknown or duplicate placement')
        a = next((a for a in rows[k]['alternatives'] if a['id'] == aid), None)
        if a is None:
            raise ValueError('alternative not approved')
        s = integer(p['start'], 0, doc['horizon'])
        e = integer(p['finish'], 1, rows[k]['deadline'])
        if e - s != a['duration']:
            raise ValueError('duration mismatch')
        ps[k], opts[k] = p, a
    cost = sum(a['cost'] for a in opts.values())
    if cost > doc['budget'] or any(ps[d]['finish'] > ps[k]['start'] for k in ps for d in rows[k]['depends_on']):
        raise ValueError('budget or precedence violation')
    for r, calendar in doc['capacities'].items():
        for t, cap in enumerate(calendar):
            if sum(opts[k]['demands'][r] for k,p in ps.items() if p['start'] <= t < p['finish']) > cap:
                raise ValueError('resource violation')
    def state(k, t):
        p = ps[k]
        if t < p['start']:
            return 'initial'
        return ('during:' if t < p['finish'] else 'after:') + p['alternative']
    for l in doc['links']:
        for t in range(-1, doc['horizon'] + 1):
            if [state(l['left'], t), state(l['right'], t)] not in l['allowed']:
                raise ValueError('compatibility violation')
    score = [max([0] + [p['finish'] + opts[k]['margin_offset'] for k,p in ps.items()]),
             max([0] + [p['finish'] for p in ps.values()]), cost]
    if not isinstance(objective, list) or any(type(x) is not int for x in objective) or objective != score:
        raise ValueError('objective mismatch')
    return score


def plan_with_policy(doc, policy, *, expected_version, node_limit=100000):
    integer(node_limit, 1, 1000000)
    filtered, blocked, digest = prepare(doc, policy, expected_version)
    if blocked:
        result = dict(status='policy-blocked', schedule=None, objective=None, work_units=0)
    else:
        result = schedule_compatible(filtered, node_limit=node_limit)
        if result['schedule'] is not None:
            check_schedule(filtered, result['schedule'], result['objective'])
    return dict(result, tenant=doc['tenant'], policy_version=expected_version, input_sha256=digest,
                blocked_tasks=blocked, migration_ready=False, assurance='claimed-policy-only')


def verify_incumbent(doc, policy, candidate, *, expected_version):
    filtered, blocked, digest = prepare(doc, policy, expected_version)
    if blocked or not isinstance(candidate, dict) or candidate.get('input_sha256') != digest or candidate.get('tenant') != doc['tenant'] or candidate.get('policy_version') != expected_version:
        raise ValueError('candidate scope mismatch or blocked policy')
    if candidate.get('migration_ready') is not False or candidate.get('assurance') != 'claimed-policy-only' or candidate.get('status') not in ('optimal', 'search-limit'):
        raise ValueError('invalid candidate claims')
    score = check_schedule(filtered, candidate.get('schedule'), candidate.get('objective'))
    return dict(feasible=True, objective=score, optimality_verified=False, migration_ready=False,
                assurance='claimed-policy-only')
