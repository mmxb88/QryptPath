"""Bound a synthetic large-scale rollback plan to a checked forward candidate."""
from .core import identifier, integer
from .scheduler_coupled import digest
from .scheduler_scale_recovery import verify_scale_recovery
from .scheduler_hybrid import schedule_hybrid
from .scheduler_scale_policy import check


def plan_scale_rollback(doc, policy, matrix, recovery, forward, scenario, *, expected_version, exact_nodes=100000):
    integer(exact_nodes, 0, 1000000)
    verify_scale_recovery(doc, policy, matrix, recovery, forward, expected_version=expected_version)
    if not isinstance(scenario, dict) or set(scenario) != {'forward_sha256','failure_period','horizon','capacities','budget','actions'} or scenario['forward_sha256'] != digest(forward):
        raise ValueError('scenario scope mismatch')
    t = integer(scenario['failure_period'], -1, doc['horizon'])
    h = integer(scenario['horizon'], 1, 365)
    budget = integer(scenario['budget'], 0, 1000000)
    caps = scenario['capacities']
    if not isinstance(caps, dict) or not 1 <= len(caps) <= 8:
        raise ValueError('invalid resources')
    for r, cal in caps.items():
        identifier(r)
        if not isinstance(cal, list) or len(cal) != h: raise ValueError('invalid calendar')
        for v in cal: integer(v, 0, 100)
    ps = {p['id']:p for p in forward['candidate']['schedule']}
    phases = {k:'initial' if t < p['start'] else 'during' if t < p['finish'] else 'after' for k,p in ps.items()}
    active = {k for k in phases if phases[k] != 'initial'}
    records = {(r['task'],r['alternative'],r['phase']):r for r in recovery['records']}
    reverse = {k:[] for k in active}
    for row in doc['tasks']:
        if row['id'] in active:
            for dep in row['depends_on']:
                if phases[dep] != 'after': raise RuntimeError('invalid forward precedence snapshot')
                reverse[dep].append(row['id'])
    # Active tasks are ancestor-closed by verified forward precedence.
    actions = scenario['actions']; specs = {}
    if not isinstance(actions,list) or len(actions)>1000: raise ValueError('action limit')
    for a in actions:
        if not isinstance(a,dict) or set(a)!={'task','alternative','phase','duration','demands','cost'}: raise ValueError('invalid action')
        k, aid = identifier(a['task']), identifier(a['alternative'])
        if k not in active or k in specs or aid!=ps[k]['alternative'] or a['phase']!=phases[k]: raise ValueError('action snapshot mismatch')
        duration=integer(a['duration'],1,h)
        if duration<records[(k,aid,phases[k])]['elapsed_periods']: raise ValueError('duration below rehearsal claim')
        demands=a['demands']
        if not isinstance(demands,dict) or set(demands)!=set(caps): raise ValueError('invalid demands')
        specs[k]=dict(id=k,duration=duration,deadline=min(h,recovery['limits'][k]),demands={r:integer(v,0,100) for r,v in demands.items()},cost=integer(a['cost'],0,1000000),margin_offset=0,depends_on=sorted(reverse[k]))
    blocked=sorted(active-specs.keys())
    out=dict(tenant=doc['tenant'],forward_sha256=digest(forward),scenario_sha256=digest(scenario),failure_period=t,phases=phases,blocked_components=blocked,rollback_dependencies={k:sorted(v) for k,v in sorted(reverse.items())},schedule=None,makespan=None,fixed_cost=None,model_optimal=False,declared_rollback_schedule_checked=False,rollback_compatibility_verified=False,rollback_verified=False,migration_ready=False,assurance='synthetic-scale-rollback-only')
    if blocked: return dict(out,status='recovery-blocked')
    fixed=dict(tenant=doc['tenant'],horizon=h,capacities=caps,budget=budget,tasks=[specs[k] for k in sorted(specs)])
    result=schedule_hybrid(fixed,exact_nodes=exact_nodes)
    if result['schedule'] is None: return dict(out,status=result['status'],reason=result['reason'])
    # Recompute feasibility independently of the fixed-action solver.
    model=dict(fixed,tasks=[dict(id=r['id'],deadline=r['deadline'],depends_on=r['depends_on'],alternatives=[dict(id='restore',duration=r['duration'],demands=r['demands'],cost=r['cost'],margin_offset=0)]) for r in fixed['tasks']])
    check(model,[dict(p,alternative='restore') for p in result['schedule']],result['objective']+[result['fixed_cost']])
    return dict(out,status=result['status'],schedule=result['schedule'],makespan=result['objective'][1],fixed_cost=result['fixed_cost'],model_optimal=result['model_optimal'],declared_rollback_schedule_checked=True)
