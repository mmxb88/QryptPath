"""Bind a synthetic rollback snapshot to a checked forward candidate."""
import hashlib
import json
from .core import identifier, integer
from .scheduler_recovery import verify_recovery_incumbent
from .scheduler_rollback import plan_rollback


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=True, allow_nan=False).encode('ascii')).hexdigest()


def plan_coupled(doc, policy, recovery, forward, scenario, *, expected_version, node_limit=100000):
    integer(node_limit, 1, 1000000)
    verify_recovery_incumbent(doc, policy, recovery, forward, expected_version=expected_version)
    if not isinstance(scenario, dict) or set(scenario) != {
        'forward_sha256', 'failure_period', 'horizon', 'capacities', 'budget', 'actions'
    }:
        raise ValueError('invalid failure scenario')
    forward_sha = digest(forward)
    if scenario['forward_sha256'] != forward_sha:
        raise ValueError('forward candidate mismatch')
    t = integer(scenario['failure_period'], -1, doc['horizon'])
    h = integer(scenario['horizon'], 1, 24)
    positions = {p['id']: p for p in forward['candidate']['schedule']}
    phases = {k: 'initial' if t < p['start'] else 'during' if t < p['finish'] else 'after'
              for k, p in positions.items()}
    records = {(r['task'], r['alternative'], r['phase']): r for r in recovery['records']}
    actions = scenario['actions']
    if not isinstance(actions, list) or len(actions) > 8:
        raise ValueError('invalid action count')
    specs = {}
    for a in actions:
        if not isinstance(a, dict) or set(a) != {'task', 'alternative', 'phase', 'duration', 'demands', 'cost'}:
            raise ValueError('invalid recovery action')
        k, aid = identifier(a['task']), identifier(a['alternative'])
        if (k not in positions or k in specs or phases[k] == 'initial'
                or a['phase'] != phases[k] or aid != positions[k]['alternative']):
            raise ValueError('action does not match failure snapshot')
        claim = records[(k, aid, phases[k])]
        duration = integer(a['duration'], 1, 24)
        if duration < claim['elapsed_periods']:
            raise ValueError('duration below declared rehearsal')
        specs[k] = dict(duration=duration, deadline=min(h, recovery['max_recovery_periods'][k]),
                        demands=a['demands'], cost=a['cost'])
    components = [dict(id=r['id'], depends_on=r['depends_on'], state=phases[r['id']],
                       recovery=specs.get(r['id'])) for r in doc['tasks']]
    result = plan_rollback(dict(tenant=doc['tenant'], horizon=h, capacities=scenario['capacities'],
                                budget=scenario['budget'], components=components), node_limit=node_limit)
    return dict(result, failure_period=t, forward_sha256=forward_sha, scenario_sha256=digest(scenario),
                phases=dict(sorted(phases.items())), assurance='synthetic-coupled-only',
                rollback_compatibility_verified=False)
