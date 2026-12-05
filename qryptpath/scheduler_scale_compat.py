"""Scalable declared pairwise compatibility admission, not production assurance."""
from .core import identifier, integer
from .scheduler_coupled import digest
from .scheduler_scale_policy import prepare, check, plan_scale_policy
from .scheduler_compatibility import schedule_compatible


def matrix_for(doc, policy, matrix):
    if not isinstance(matrix, dict) or set(matrix) != {'input_sha256', 'links'} or matrix['input_sha256'] != digest([doc, policy]):
        raise ValueError('matrix scope mismatch')
    states = {r['id']: {'initial'} | {f'{p}:{a["id"]}' for a in r['alternatives'] for p in ('during', 'after')} for r in doc['tasks']}
    required = {tuple(sorted((r['id'], d))) for r in doc['tasks'] for d in r['depends_on']}
    raw = matrix['links']
    if not isinstance(raw, list) or len(raw) > 20000:
        raise ValueError('link limit')
    links = {}
    for l in raw:
        if not isinstance(l, dict) or set(l) != {'left', 'right', 'allowed'}:
            raise ValueError('invalid link')
        a, b = identifier(l['left']), identifier(l['right'])
        key = tuple(sorted((a,b)))
        if a == b or a not in states or b not in states or key in links:
            raise ValueError('invalid or duplicate link')
        pairs = l['allowed']; allowed = set()
        if not isinstance(pairs, list) or len(pairs) > 81:
            raise ValueError('pair limit')
        for p in pairs:
            if not isinstance(p, list) or len(p) != 2 or any(not isinstance(x,str) for x in p) or p[0] not in states[a] or p[1] not in states[b]:
                raise ValueError('invalid state pair')
            pair = tuple(p if a == key[0] else reversed(p))
            if pair in allowed: raise ValueError('duplicate pair')
            allowed.add(pair)
        links[key] = allowed
    return links, sorted(required - links.keys())


def violations(schedule, links, horizon):
    ps = {p['id']: p for p in schedule}
    def state(p,t):
        return 'initial' if t < p['start'] else ('during:' if t < p['finish'] else 'after:') + p['alternative']
    bad = []
    for (a,b), allowed in sorted(links.items()):
        l,r = ps[a],ps[b]
        # Labels are piecewise constant; test every transition and both endpoints.
        for t in sorted({-1,horizon,l['start'],l['finish'],r['start'],r['finish']}):
            if (state(l,t),state(r,t)) not in allowed:
                bad.append([a,b,t]); break
    return bad


def plan_scale_compatible(doc, policy, matrix, *, expected_version, exact_nodes=100000):
    integer(exact_nodes,0,1000000)
    filtered, blocked = prepare(doc,policy,expected_version)
    links, missing = matrix_for(doc,policy,matrix)
    out = dict(tenant=doc['tenant'],policy_version=expected_version,input_sha256=digest([doc,policy]),matrix_sha256=digest(matrix),blocked_tasks=blocked,missing_links=[list(k) for k in missing],declared_links=len(links),violations=[],schedule=None,objective=None,model_optimal=False,declared_compatibility_checked=False,compatibility_verified=False,rollback_verified=False,migration_ready=False,assurance='claimed-scale-compatibility-only')
    if blocked: return dict(out,status='policy-blocked')
    if missing: return dict(out,status='compatibility-blocked')
    if any(('initial','initial') not in a for a in links.values()):
        return dict(out,status='infeasible',reason='initial-state-denied')
    if exact_nodes and len(filtered['tasks']) <= 8 and doc['horizon'] <= 24:
        states = {r['id']: {'initial'} | {f'{p}:{a["id"]}' for a in r['alternatives'] for p in ('during','after')} for r in filtered['tasks']}
        translated = [dict(left=a,right=b,allowed=[list(p) for p in sorted(v) if p[0] in states[a] and p[1] in states[b]]) for (a,b),v in sorted(links.items())]
        r = schedule_compatible(dict(filtered,links=translated),node_limit=exact_nodes)
        if r['schedule'] is not None:
            check(filtered,r['schedule'],r['objective'])
            if violations(r['schedule'],links,doc['horizon']): raise RuntimeError('solver compatibility mismatch')
            out.update(schedule=r['schedule'],objective=r['objective'],declared_compatibility_checked=True)
        return dict(out,status=r['status'],model_optimal=r['status']=='optimal')
    r = plan_scale_policy(doc,policy,expected_version=expected_version,exact_nodes=0)
    if r['schedule'] is None: return dict(out,status=r['status'])
    check(filtered,r['schedule'],r['objective'])
    bad = violations(r['schedule'],links,doc['horizon'])
    if bad: return dict(out,status='compatibility-search-blocked',violations=bad)
    return dict(out,status='feasible',schedule=r['schedule'],objective=r['objective'],declared_compatibility_checked=True)


def verify_scale_compatible(doc,policy,matrix,candidate,*,expected_version):
    filtered, blocked = prepare(doc,policy,expected_version)
    links, missing = matrix_for(doc,policy,matrix)
    if blocked or missing or not isinstance(candidate,dict) or candidate.get('input_sha256') != digest([doc,policy]) or candidate.get('matrix_sha256') != digest(matrix) or candidate.get('tenant') != doc['tenant'] or candidate.get('policy_version') != expected_version or candidate.get('status') not in ('feasible','optimal','search-limit') or candidate.get('declared_compatibility_checked') is not True or any(candidate.get(k) is not False for k in ('compatibility_verified','rollback_verified','migration_ready')) or candidate.get('assurance') != 'claimed-scale-compatibility-only':
        raise ValueError('candidate scope or claims mismatch')
    score = check(filtered,candidate.get('schedule'),candidate.get('objective'))
    if violations(candidate['schedule'],links,doc['horizon']): raise ValueError('incompatible schedule')
    return dict(feasible=True,objective=score,declared_compatibility_checked=True,optimality_verified=False,compatibility_verified=False,rollback_verified=False,migration_ready=False)
