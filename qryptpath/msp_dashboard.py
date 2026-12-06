"""Validated presentation model for the read-only MSP dashboard.

No new risk score, verified-evidence claim, migration authorization, or
quantum-computer forecast. Counts reflect the supplied inventory only.
"""
from .core import identifier,integer
from .msp_pilot import CLASS_ORDER,LABELS,ACTIONS

def dashboard(report,tenant):
    identifier(tenant)
    if type(report) is not dict or report.get('evidence_verified') is not False or report.get('migration_authorized') is not False:
        raise ValueError('unverified report required')
    a=report['analysis']
    if a['tenant']!=tenant:raise ValueError('tenant mismatch')
    horizon=a['horizon_months']
    if type(horizon) is not list or len(horizon)!=2 or integer(horizon[0],1,1200)>integer(horizon[1],1,1200):raise ValueError('invalid horizon')
    rows=a['assets']
    if type(rows) is not list or len(rows)!=integer(report['inventory_size'],0,10000):raise ValueError('invalid inventory size')
    counts={k:0 for k in CLASS_ORDER};by_id={}
    for r in rows:
        k=identifier(r['id']);classification=r['classification']
        if k in by_id or classification not in counts:raise ValueError('invalid asset')
        integer(r['criticality'],1,5)
        integer(r['earliest_finish_months'],0,12000000)
        identifier(r['algorithm']);identifier(r['role']);identifier(r['evidence'])
        if type(r['depends_on']) is not list or len(r['depends_on'])>10000:raise ValueError('invalid dependencies')
        for dep in r['depends_on']:identifier(dep)
        margin=r['margin_months']
        if margin is not None:
            if type(margin) is not list or len(margin)!=2 or any(type(x) is not int for x in margin) or margin[0]>margin[1]:raise ValueError('invalid scenario margin')
        counts[classification]+=1;by_id[k]=r
    for r in rows:
        if any(dep not in by_id for dep in r['depends_on']):raise ValueError('unknown dependency')
    if report['counts']!=counts:raise ValueError('inconsistent classification totals')
    critical=max((r['earliest_finish_months'] for r in rows),default=0)
    if report['critical_path_months']!=critical:raise ValueError('inconsistent schedule')
    order=sorted(by_id,key=lambda k:(CLASS_ORDER[by_id[k]['classification']],-by_id[k]['criticality'],k))
    if report['review_order']!=order:raise ValueError('inconsistent review order')
    return dict(tenant=tenant,size=len(rows),counts=counts,horizon=horizon,critical_path=critical,
                rows=[dict(id=k,algorithm=by_id[k]['algorithm'],classification=by_id[k]['classification'],
                           label=LABELS[by_id[k]['classification']][0],criticality=by_id[k]['criticality'],
                           finish=by_id[k]['earliest_finish_months'],action=ACTIONS[by_id[k]['classification']][0],
                           dependencies=by_id[k]['depends_on'],margin=by_id[k]['margin_months']) for k in order])
