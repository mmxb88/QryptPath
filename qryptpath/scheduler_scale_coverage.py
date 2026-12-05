"""Bounded coverage of discrete failure periods, not physical recovery assurance."""
from .core import integer
from .scheduler_coupled import digest
from .scheduler_scale_recovery import verify_scale_recovery
from .scheduler_scale_rollback_compat import plan_scale_rollback_compatible


def assess_scale_coverage(doc, policy, matrix, recovery, forward, cases, *, expected_version,
                          case_limit=367, exact_nodes=100000, placement_limit=100000):
    integer(case_limit, 1, 367)
    integer(exact_nodes, 0, 1000000)
    integer(placement_limit, 1, 1000000)
    verify_scale_recovery(doc, policy, matrix, recovery, forward, expected_version=expected_version)
    expected = set(range(-1, doc['horizon'] + 1))
    if not isinstance(cases, list) or len(cases) > len(expected):
        raise ValueError('invalid case count')
    forward_sha = digest(forward)
    indexed = {}
    for c in cases:
        if not isinstance(c, dict) or set(c) != {'scenario', 'matrix'}:
            raise ValueError('invalid case')
        s, m = c['scenario'], c['matrix']
        if not isinstance(s, dict) or not isinstance(m, dict) or s.get('forward_sha256') != forward_sha or m.get('scenario_sha256') != digest(s):
            raise ValueError('case binding mismatch')
        t = integer(s.get('failure_period'), -1, doc['horizon'])
        if t in indexed:
            raise ValueError('duplicate failure period')
        indexed[t] = c
    missing = sorted(expected - indexed.keys())
    periods = sorted(indexed)
    results = []
    for t in periods[:case_limit]:
        c = indexed[t]
        r = plan_scale_rollback_compatible(doc, policy, matrix, recovery, forward, c['scenario'], c['matrix'],
                                           expected_version=expected_version, exact_nodes=exact_nodes, placement_limit=placement_limit)
        # Retain compact summaries, not every full calendar.
        feasible = r['schedule'] is not None and r['declared_rollback_schedule_checked'] and r['declared_rollback_compatibility_checked']
        results.append(dict(period=t,status=r['status'],feasible=feasible,model_optimal=feasible and r['model_optimal'],
                            makespan=r['makespan'] if feasible else None,scenario_sha256=r['scenario_sha256'],matrix_sha256=r['matrix_sha256']))
    deferred = periods[case_limit:]
    feasible = [r['period'] for r in results if r['feasible']]
    infeasible = [r['period'] for r in results if r['status'] == 'infeasible']
    blocked = [r['period'] for r in results if r['status'] in ('recovery-blocked','compatibility-blocked','policy-blocked')]
    unresolved = [r['period'] for r in results if not r['feasible'] and r['period'] not in infeasible and r['period'] not in blocked]
    covered = set(feasible) == expected
    status = ('coverage-blocked' if missing else 'infeasible' if infeasible else 'model-blocked' if blocked else
              'case-limit' if deferred else 'search-unresolved' if not covered else 'covered')
    return dict(tenant=doc['tenant'],forward_sha256=forward_sha,cases_sha256=digest([indexed[t] for t in periods]),
                status=status,expected_periods=sorted(expected),missing_periods=missing,deferred_periods=deferred,
                feasible_periods=feasible,infeasible_periods=infeasible,blocked_periods=blocked,unresolved_periods=unresolved,
                processed_cases=len(results),case_limit=case_limit,exact_nodes_per_solve=exact_nodes,placement_limit_per_case=placement_limit,
                all_model_feasible=covered,all_model_optimal=covered and all(r['model_optimal'] for r in results),
                worst_incumbent_makespan=max((r['makespan'] for r in results if r['feasible']),default=None),
                results=results,rollback_verified=False,migration_ready=False,assurance='synthetic-scale-coverage-only')
