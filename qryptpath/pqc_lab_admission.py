"""Exact historical lab evidence filter, never client or production attestation."""
import hashlib
from .core import identifier, integer
from .scheduler_coupled import digest
from .scheduler_scale_policy import prepare
from .scheduler_scale_compat import matrix_for, verify_scale_compatible
from .scheduler_scale_search import search_scale_compatible

LOG_SHA256 = 'fe70db4a2a85e0cc0d024ffb42c14f40a44cc5b5e3060b9e12ac77429cda595c'
SOURCE_COMMIT = 'e2dc95f169468d69fd35da0ea301ec403e98335a'


def profile():
    return dict(client='NSS-3.110', server='OpenSSL-3.5.5', protocol='TLS1.3', group='X25519MLKEM768', authentication='ECDSA-P256', transport='IPv4-loopback')


def plan_lab_supported(doc, policy, matrix, requirements, log, *, expected_version, exact_nodes=100000, placement_limit=100000):
    integer(exact_nodes, 0, 1000000); integer(placement_limit, 1, 1000000)
    _, blocked = prepare(doc, policy, expected_version)
    _, missing = matrix_for(doc, policy, matrix)
    if type(log) is not bytes or len(log) > 65536 or hashlib.sha256(log).hexdigest() != LOG_SHA256:
        raise ValueError('historical lab log mismatch')
    if not isinstance(requirements, dict) or set(requirements) != {'input_sha256','records'} or requirements['input_sha256'] != digest([doc,policy,matrix]):
        raise ValueError('requirement scope mismatch')
    options = {(r['id'],a['id']) for r in doc['tasks'] for a in r['alternatives']}
    records = requirements['records']; matches = {}
    if not isinstance(records,list) or len(records)>4000: raise ValueError('requirement limit')
    for row in records:
        if not isinstance(row,dict) or set(row) != {'task','alternative','profile'}: raise ValueError('invalid requirement')
        key = (identifier(row['task']),identifier(row['alternative']))
        target = row['profile']
        if key not in options or key in matches or not isinstance(target,dict) or set(target) != set(profile()): raise ValueError('invalid requirement scope')
        for value in target.values(): identifier(value)
        matches[key] = target == profile()
    allowed = [a for a in policy['approvals'] if matches.get((a['task'],a['alternative']),False)]
    unsupported = sorted({a['task'] for a in policy['approvals']} - {a['task'] for a in allowed})
    out = dict(tenant=doc['tenant'],input_sha256=digest([doc,policy,matrix,requirements,LOG_SHA256]),lab_log_sha256=LOG_SHA256,lab_source_commit=SOURCE_COMMIT,policy_blocked_tasks=blocked,missing_links=[list(k) for k in missing],lab_unsupported_tasks=unsupported,matched_approvals=len(allowed),candidate=None,assurance='historical-lab-profile-match-only',production_evidence_verified=False,migration_ready=False)
    if blocked or missing or unsupported:
        return dict(out,status='policy-blocked' if blocked else 'compatibility-blocked' if missing else 'lab-evidence-blocked')
    p = dict(policy,approvals=allowed); m = dict(matrix,input_sha256=digest([doc,p]))
    candidate = search_scale_compatible(doc,p,m,expected_version=expected_version,exact_nodes=exact_nodes,placement_limit=placement_limit)
    if candidate['schedule'] is not None:
        verify_scale_compatible(doc,p,m,candidate,expected_version=expected_version)
    return dict(out,status=candidate['status'],candidate=candidate)
