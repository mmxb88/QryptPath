"""Scalable recovery claim admission; not rollback planning or execution."""
from .core import identifier, integer
from .scheduler_coupled import digest
from .scheduler_scale_policy import prepare
from .scheduler_scale_compat import matrix_for, verify_scale_compatible
from .scheduler_scale_search import search_scale_compatible


def recovery_filter(doc, policy, matrix, recovery, version):
    _, blocked = prepare(doc, policy, version)
    _, missing = matrix_for(doc, policy, matrix)
    if not isinstance(recovery, dict) or set(recovery) != {'input_sha256', 'matrix_sha256', 'limits', 'records'} or recovery['input_sha256'] != digest([doc, policy]) or recovery['matrix_sha256'] != digest(matrix):
        raise ValueError('recovery scope mismatch')
    options = {r['id']: {a['id'] for a in r['alternatives']} for r in doc['tasks']}
    limits = recovery['limits']
    if not isinstance(limits, dict) or set(limits) != set(options):
        raise ValueError('explicit recovery limits required')
    for v in limits.values():
        integer(v, 1, 1200)
    records = recovery['records']; valid = {}
    if not isinstance(records, list) or len(records) > 8000:
        raise ValueError('recovery record limit')
    for r in records:
        if not isinstance(r, dict) or set(r) != {'task', 'alternative', 'phase', 'procedure', 'restore_point', 'rehearsal', 'integrity_check', 'elapsed_periods', 'outcome'}:
            raise ValueError('invalid recovery record')
        k, a = identifier(r['task']), identifier(r['alternative'])
        phase = r['phase']
        if k not in options or a not in options[k] or phase not in ('during', 'after'):
            raise ValueError('unknown recovery record')
        for field in ('procedure', 'restore_point', 'rehearsal', 'integrity_check'):
            identifier(r[field])
        elapsed = integer(r['elapsed_periods'], 1, 1200)
        key = (k, a, phase)
        if key in valid or r['outcome'] not in ('passed', 'failed'):
            raise ValueError('duplicate record or invalid outcome')
        valid[key] = r['outcome'] == 'passed' and elapsed <= limits[k]
    approvals = [a for a in policy['approvals'] if all(valid.get((a['task'], a['alternative'], phase), False) for phase in ('during', 'after'))]
    rb = sorted({a['task'] for a in policy['approvals']} - {a['task'] for a in approvals})
    p = dict(policy, approvals=approvals)
    m = dict(matrix, input_sha256=digest([doc, p]))
    return p, m, blocked, missing, rb


def plan_scale_recovery(doc, policy, matrix, recovery, *, expected_version, exact_nodes=100000, placement_limit=100000):
    integer(exact_nodes, 0, 1000000)
    integer(placement_limit, 1, 1000000)
    p, m, pb, missing, rb = recovery_filter(doc, policy, matrix, recovery, expected_version)
    out = dict(tenant=doc['tenant'], policy_version=expected_version, input_sha256=digest([doc, policy, matrix, recovery]), policy_blocked_tasks=pb, missing_links=[list(k) for k in missing], recovery_blocked_tasks=rb, candidate=None, rollback_verified=False, migration_ready=False, assurance='claimed-scale-recovery-only')
    if pb or missing or rb:
        return dict(out, status='policy-blocked' if pb else 'compatibility-blocked' if missing else 'recovery-blocked')
    candidate = search_scale_compatible(doc, p, m, expected_version=expected_version, exact_nodes=exact_nodes, placement_limit=placement_limit)
    if candidate['schedule'] is not None:
        verify_scale_compatible(doc, p, m, candidate, expected_version=expected_version)
    return dict(out, status=candidate['status'], candidate=candidate)


def verify_scale_recovery(doc, policy, matrix, recovery, result, *, expected_version):
    p, m, pb, missing, rb = recovery_filter(doc, policy, matrix, recovery, expected_version)
    if pb or missing or rb or not isinstance(result, dict) or result.get('input_sha256') != digest([doc, policy, matrix, recovery]) or result.get('tenant') != doc['tenant'] or result.get('policy_version') != expected_version or result.get('assurance') != 'claimed-scale-recovery-only' or any(result.get(k) is not False for k in ('rollback_verified', 'migration_ready')) or any(result.get(k) != [] for k in ('policy_blocked_tasks', 'missing_links', 'recovery_blocked_tasks')):
        raise ValueError('recovery candidate scope or admission mismatch')
    candidate = result.get('candidate')
    if not isinstance(candidate, dict) or candidate.get('status') != result.get('status'):
        raise ValueError('invalid candidate status')
    verified = verify_scale_compatible(doc, p, m, candidate, expected_version=expected_version)
    return dict(verified, recovery_claims_checked=True, rollback_feasibility_verified=False, assurance='claimed-scale-recovery-only')
