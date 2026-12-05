"""Coverage of every discrete failure instant for one checked forward candidate."""
from .core import integer
from .scheduler_coupled import digest
from .scheduler_recovery import verify_recovery_incumbent
from .scheduler_rollback_compat import plan_rollback_compatible


def assess_failure_coverage(doc, policy, recovery, forward, cases, *, expected_version, per_case_limit=100000):
    """Independent failure scenarios, not simultaneous failures or production assurance."""
    integer(per_case_limit, 1, 1000000)
    verify_recovery_incumbent(doc, policy, recovery, forward, expected_version=expected_version)
    expected = set(range(-1, doc['horizon'] + 1))
    if not isinstance(cases, list) or len(cases) > len(expected):
        raise ValueError('invalid case count')
    indexed = {}
    for case in cases:
        if not isinstance(case, dict) or set(case) != {'scenario', 'matrix'}:
            raise ValueError('invalid failure case')
        s = case['scenario']
        if not isinstance(s, dict):
            raise ValueError('invalid failure scenario')
        t = integer(s.get('failure_period'), -1, doc['horizon'])
        if t in indexed:
            raise ValueError('duplicate failure period')
        indexed[t] = case
    missing = sorted(expected - indexed.keys())
    results = []
    for t, case in sorted(indexed.items()):
        result = plan_rollback_compatible(doc, policy, recovery, forward, case['scenario'], case['matrix'],
                                          expected_version=expected_version, node_limit=per_case_limit)
        results.append(dict(result, failure_period=t))
    feasible = [r['failure_period'] for r in results if r['schedule'] is not None and r['declared_compatibility_checked']]
    infeasible = [r['failure_period'] for r in results if r['status'] == 'infeasible']
    blocked = [r['failure_period'] for r in results if r['status'] in ('recovery-blocked', 'compatibility-blocked')]
    unresolved = [r['failure_period'] for r in results if r['status'] == 'search-limit' and r['schedule'] is None]
    limited = [r['failure_period'] for r in results if r['status'] == 'search-limit']
    all_feasible = not missing and set(feasible) == expected
    if missing:
        status = 'coverage-blocked'
    elif infeasible:
        status = 'infeasible'
    elif blocked:
        status = 'model-blocked'
    elif not all_feasible:
        status = 'search-limit'
    else:
        status = 'covered'
    return dict(tenant=doc['tenant'], forward_sha256=digest(forward),
                cases_sha256=digest([indexed[t] for t in sorted(indexed)]), status=status,
                expected_periods=sorted(expected), missing_periods=missing, feasible_periods=feasible,
                infeasible_periods=infeasible, blocked_periods=blocked, unresolved_periods=unresolved,
                search_limited_periods=limited, all_model_feasible=all_feasible,
                all_searches_optimal=all_feasible and not limited,
                work_units=sum(r['work_units'] for r in results),
                validation_nodes=sum(r['validation_nodes'] for r in results), per_case_limit=per_case_limit,
                worst_incumbent_makespan=max((r['makespan'] for r in results if r['schedule'] is not None), default=None),
                results=results, rollback_verified=False, migration_ready=False,
                assurance='synthetic-discrete-coverage-only')
