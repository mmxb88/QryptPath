"""Validated presentation model for the read-only MSP dashboard.

No new risk score, verified-evidence claim, migration authorization, or
quantum-computer forecast. Counts reflect the supplied inventory only.
"""
import re
from .core import identifier,integer,plan,MAX_DEPENDENCY_REFERENCES
from .msp_pilot import CLASS_ORDER,LABELS,ACTIONS,VERSION,REVIEW_POLICY,review_sort_key

def dashboard(report,tenant):
    identifier(tenant)
    if type(report) is not dict or report.get('evidence_verified') is not False or report.get('migration_authorized') is not False:
        raise ValueError('unverified report required')
    if report.get('version')!=VERSION or type(report.get('source_sha256')) is not str or not re.fullmatch('[0-9a-f]{64}',report['source_sha256']):
        raise ValueError('invalid report version or source digest')
    a=report['analysis']
    if a['tenant']!=tenant:raise ValueError('tenant mismatch')
    horizon=a['horizon_months']
    if type(horizon) is not list or len(horizon)!=2 or integer(horizon[0],1,1200)>integer(horizon[1],1,1200):raise ValueError('invalid horizon')
    rows=a['assets']
    if type(rows) is not list or len(rows)!=integer(report['inventory_size'],0,10000):raise ValueError('invalid inventory size')
    counts={k:0 for k in CLASS_ORDER};by_id={};inventory=[];references=0
    for r in rows:
        k=identifier(r['id']);classification=r['classification']
        if k in by_id or classification not in counts:raise ValueError('invalid asset')
        integer(r['criticality'],1,5)
        integer(r['earliest_finish_months'],0,12000000)
        identifier(r['algorithm']);identifier(r['role']);identifier(r['evidence'])
        if type(r['depends_on']) is not list or len(r['depends_on'])>10000:raise ValueError('invalid dependencies')
        references+=len(r['depends_on'])
        if references>MAX_DEPENDENCY_REFERENCES:raise ValueError('dependency reference limit')
        for dep in r['depends_on']:identifier(dep)
        margin=r['margin_months']
        if margin is not None:
            if type(margin) is not list or len(margin)!=2 or any(type(x) is not int for x in margin) or margin[0]>margin[1]:raise ValueError('invalid scenario margin')
        duration=integer(r['duration_months'],0,1200)
        confidentiality=None
        if margin is not None:
            confidentiality=integer(margin[0]+horizon[1]-r['earliest_finish_months'],0,1200)
        inventory.append(dict(id=k,role=r['role'],algorithm=r['algorithm'],duration_months=duration,
                              confidentiality_months=confidentiality,criticality=r['criticality'],
                              depends_on=r['depends_on'],evidence=r['evidence']))
        counts[classification]+=1;by_id[k]=r
    for r in rows:
        if any(dep not in by_id for dep in r['depends_on']):raise ValueError('unknown dependency')
    expected=plan(dict(tenant=tenant,assets=inventory),horizon)
    for row in expected['assets']:
        supplied=by_id[row['id']]
        if any(supplied.get(field)!=value for field,value in row.items()):
            raise ValueError('inconsistent analysis result')
    if a.get('schedule')!=expected['schedule'] or a.get('assurance')!=expected['assurance']:
        raise ValueError('invalid analysis assurance')
    totals=report['counts']
    if type(totals) is not dict or set(totals)!=set(counts) or any(integer(totals[k],0,10000)!=v for k,v in counts.items()):
        raise ValueError('inconsistent classification totals')
    critical=max((r['earliest_finish_months'] for r in rows),default=0)
    if integer(report['critical_path_months'],0,12000000)!=critical:raise ValueError('inconsistent schedule')
    if 'review_policy' not in report:
        # Existing reports retain their original, explicitly limited ordering.
        order=sorted(by_id,key=lambda k:(CLASS_ORDER[by_id[k]['classification']],-by_id[k]['criticality'],k))
    elif report['review_policy']==REVIEW_POLICY:
        order=sorted(by_id,key=lambda k:review_sort_key(by_id[k]))
    else:raise ValueError('unknown review policy')
    if report['review_order']!=order:raise ValueError('inconsistent review order')
    return dict(tenant=tenant,size=len(rows),counts=counts,horizon=horizon,critical_path=critical,
                rows=[dict(id=k,algorithm=by_id[k]['algorithm'],classification=by_id[k]['classification'],
                           label=LABELS[by_id[k]['classification']][0],criticality=by_id[k]['criticality'],
                           finish=by_id[k]['earliest_finish_months'],action=ACTIONS[by_id[k]['classification']][0],
                           dependencies=by_id[k]['depends_on'],margin=by_id[k]['margin_months']) for k in order])


def revision_history(value):
    import re
    if type(value) is not list or not 1<=len(value)<=1000:raise ValueError('invalid history')
    result={}
    previous=1001
    for r in value:
        if type(r) is not dict or set(r)!={'revision','created','source_sha256','horizon'}:raise ValueError('invalid history row')
        rev=integer(r['revision'],1,1000)
        if rev>=previous:raise ValueError('invalid revision order')
        previous=rev
        if type(r['created']) is not str or not 1<=len(r['created'])<=64 or not r['created'].isascii():raise ValueError('invalid timestamp')
        if type(r['source_sha256']) is not str or not re.fullmatch('[0-9a-f]{64}',r['source_sha256']):raise ValueError('invalid digest')
        h=r['horizon']
        if type(h) is not list or len(h)!=2 or integer(h[0],1,1200)>integer(h[1],1,1200):raise ValueError('invalid horizon')
        result[rev]=tuple(h)
    return result

def progress(value,tenant,before,after,horizon):
    if type(value) is not dict or value.get('tenant')!=tenant or value.get('before')!=before or value.get('after')!=after or value.get('horizon')!=list(horizon):
        raise ValueError('comparison scope mismatch')
    if value.get('evidence_verified') is not False or value.get('migration_authorized') is not False:raise ValueError('unverified comparison required')
    counts=[]
    for name in ('before_counts','after_counts'):
        v=value[name]
        if type(v) is not dict or set(v)!=set(CLASS_ORDER):raise ValueError('invalid counts')
        counts.append({k:integer(v[k],0,10000) for k in CLASS_ORDER})
    delta={k:counts[1][k]-counts[0][k] for k in CLASS_ORDER}
    if value['count_delta']!=delta:raise ValueError('invalid count delta')
    groups=[]
    for name in ('added','removed'):
        v=value[name]
        if type(v) is not list or len(v)>10000:raise ValueError('invalid asset list')
        ids=[identifier(x) for x in v]
        if len(set(ids))!=len(ids):raise ValueError('duplicate asset')
        groups.append(ids)
    retained=integer(value['retained'],0,10000)
    if set(groups[0])&set(groups[1]) or sum(counts[0].values())!=retained+len(groups[1]) or sum(counts[1].values())!=retained+len(groups[0]):raise ValueError('invalid inventory totals')
    changed=value['changed']
    if type(changed) is not list or len(changed)>retained:raise ValueError('invalid change list')
    seen=set(groups[0]+groups[1]);rows=[]
    for r in changed:
        k=identifier(r['id'])
        if k in seen or r['before'] not in CLASS_ORDER or r['after'] not in CLASS_ORDER:raise ValueError('invalid change')
        seen.add(k)
        rows.append((k,identifier(r['before_algorithm']),identifier(r['after_algorithm']),LABELS[r['before']][0],LABELS[r['after']][0]))
    return dict(before=before,after=after,counts=counts,delta=delta,added=groups[0],removed=groups[1],changed=rows,retained=retained)
