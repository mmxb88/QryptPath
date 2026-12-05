"""R3.4d: declared recovery admission, not a rollback executor or proof."""
import hashlib
import json
from .core import identifier, integer
from .scheduler_policy import prepare, plan_with_policy, verify_incumbent


PHASES = ('during', 'after')


def recovery_policy(doc, policy, recovery, expected_version):
    _, policy_blocked, input_sha = prepare(doc, policy, expected_version)
    if not isinstance(recovery, dict) or set(recovery) != {
        'tenant', 'policy_version', 'planning_input_sha256', 'max_recovery_periods', 'records'
    }:
        raise ValueError('invalid recovery declaration')
    if (recovery['tenant'] != doc['tenant'] or recovery['policy_version'] != expected_version
            or recovery['planning_input_sha256'] != input_sha):
        raise ValueError('recovery scope or planning input mismatch')
    options = {r['id']: {a['id'] for a in r['alternatives']} for r in doc['tasks']}
    limits = recovery['max_recovery_periods']
    if not isinstance(limits, dict) or set(limits) != set(options):
        raise ValueError('explicit recovery limit required per task')
    for value in limits.values():
        integer(value, 1, 1200)
    records = recovery['records']
    if not isinstance(records, list) or len(records) > 64:
        raise ValueError('recovery record limit')
    observed = {}
    for row in records:
        if not isinstance(row, dict) or set(row) != {
            'task', 'alternative', 'phase', 'procedure', 'restore_point',
            'rehearsal', 'integrity_check', 'elapsed_periods', 'outcome'
        }:
            raise ValueError('invalid recovery record')
        k, a = identifier(row['task']), identifier(row['alternative'])
        phase = row['phase']
        if k not in options or a not in options[k] or phase not in PHASES:
            raise ValueError('unknown recovery option or phase')
        for field in ('procedure', 'restore_point', 'rehearsal', 'integrity_check'):
            identifier(row[field])
        elapsed = integer(row['elapsed_periods'], 1, 1200)
        if row['outcome'] not in ('passed', 'failed'):
            raise ValueError('invalid recovery outcome')
        key = (k, a, phase)
        if key in observed:
            raise ValueError('duplicate recovery record')
        observed[key] = row['outcome'] == 'passed' and elapsed <= limits[k]
    eligible = [a for a in policy['approvals'] if all(
        observed.get((a['task'], a['alternative'], phase), False) for phase in PHASES)]
    approved_tasks = {a['task'] for a in policy['approvals']}
    recovery_blocked = sorted(approved_tasks - {a['task'] for a in eligible})
    filtered = dict(policy, approvals=eligible)
    digest = hashlib.sha256(json.dumps(recovery, sort_keys=True, separators=(',', ':'),
                                       ensure_ascii=True, allow_nan=False).encode('ascii')).hexdigest()
    return filtered, policy_blocked, recovery_blocked, input_sha, digest


def plan_with_recovery(doc, policy, recovery, *, expected_version, node_limit=100000):
    integer(node_limit, 1, 1000000)
    filtered, pb, rb, input_sha, digest = recovery_policy(doc, policy, recovery, expected_version)
    candidate = None
    if pb or rb:
        status = 'policy-blocked' if pb else 'recovery-blocked'
    else:
        candidate = plan_with_policy(doc, filtered, expected_version=expected_version, node_limit=node_limit)
        status = candidate['status']
    return dict(tenant=doc['tenant'], policy_version=expected_version, input_sha256=input_sha,
                recovery_sha256=digest, status=status, policy_blocked_tasks=pb,
                recovery_blocked_tasks=rb, candidate=candidate, migration_ready=False,
                assurance='claimed-recovery-only')


def verify_recovery_incumbent(doc, policy, recovery, result, *, expected_version):
    filtered, pb, rb, input_sha, digest = recovery_policy(doc, policy, recovery, expected_version)
    if (pb or rb or not isinstance(result, dict) or result.get('tenant') != doc['tenant']
            or result.get('policy_version') != expected_version or result.get('input_sha256') != input_sha
            or result.get('recovery_sha256') != digest or result.get('migration_ready') is not False
            or result.get('assurance') != 'claimed-recovery-only' or result.get('policy_blocked_tasks') != []
            or result.get('recovery_blocked_tasks') != []):
        raise ValueError('recovery candidate scope or admission mismatch')
    candidate = result.get('candidate')
    if not isinstance(candidate, dict) or result.get('status') != candidate.get('status'):
        raise ValueError('invalid candidate status')
    verified = verify_incumbent(doc, filtered, candidate, expected_version=expected_version)
    return dict(verified, recovery_claims_checked=True, rollback_feasibility_verified=False,
                assurance='claimed-recovery-only')
