"""Large-scale declared approvals and alternatives; no compatibility admission."""
from .core import identifier, integer
from .scheduler_coupled import digest
from .scheduler_alternatives import schedule_alternatives
from .scheduler_hybrid import schedule_hybrid


def prepare(doc, policy, version):
    if not isinstance(doc, dict) or set(doc) != {'tenant','horizon','capacities','budget','tasks'}:
        raise ValueError('invalid model')
    tenant = identifier(doc['tenant']); h = integer(doc['horizon'],1,365)
    integer(doc['budget'],0,1000000)
    caps = doc['capacities']
    if not isinstance(caps,dict) or not 1 <= len(caps) <= 8:
        raise ValueError('invalid resources')
    for k,cal in caps.items():
        identifier(k)
        if not isinstance(cal,list) or len(cal)!=h: raise ValueError('invalid calendar')
        for v in cal: integer(v,0,100)
    rows=doc['tasks']; tasks={}
    if not isinstance(rows,list) or len(rows)>1000: raise ValueError('task limit')
    for row in rows:
        if not isinstance(row,dict) or set(row)!={'id','deadline','depends_on','alternatives'}: raise ValueError('invalid task')
        k=identifier(row['id']); integer(row['deadline'],1,h)
        deps=row['depends_on']; opts=row['alternatives']
        if k in tasks or not isinstance(deps,list) or len(deps)>1000 or not isinstance(opts,list) or not 1<=len(opts)<=4: raise ValueError('invalid task fields')
        ds=[identifier(x) for x in deps]
        if len(set(ds))!=len(ds): raise ValueError('duplicate dependency')
        seen=set()
        for a in opts:
            if not isinstance(a,dict) or set(a)!={'id','duration','demands','cost','margin_offset'}: raise ValueError('invalid option')
            aid=identifier(a['id'])
            if aid in seen: raise ValueError('duplicate option')
            seen.add(aid)
            integer(a['duration'],1,h); integer(a['cost'],0,1000000); integer(a['margin_offset'],-1200,1200)
            if not isinstance(a['demands'],dict) or set(a['demands'])!=set(caps): raise ValueError('invalid demands')
            for v in a['demands'].values(): integer(v,0,100)
        tasks[k]=row
    if sum(len(r['depends_on']) for r in rows)>20000: raise ValueError('edge limit')
    pending={k:len(r['depends_on']) for k,r in tasks.items()}; children={k:[] for k in tasks}
    for k,r in tasks.items():
        for d in r['depends_on']:
            if d not in tasks: raise ValueError('unknown dependency')
            children[d].append(k)
    ready=[k for k,v in pending.items() if v==0]; count=0
    while ready:
        k=ready.pop(); count+=1
        for c in children[k]:
            pending[c]-=1
            if pending[c]==0: ready.append(c)
    if count!=len(tasks): raise ValueError('cyclic dependencies')
    if not isinstance(policy,dict) or set(policy)!={'tenant','version','approvals'} or policy['tenant']!=tenant or identifier(policy['version'])!=identifier(version): raise ValueError('policy scope mismatch')
    approvals=policy['approvals']; allowed=set()
    if not isinstance(approvals,list) or len(approvals)>4000: raise ValueError('approval limit')
    for a in approvals:
        if not isinstance(a,dict) or set(a)!={'task','alternative','reference'}: raise ValueError('invalid approval')
        k=identifier(a['task']); aid=identifier(a['alternative']); identifier(a['reference'])
        if (k,aid) in allowed or k not in tasks or not any(x['id']==aid for x in tasks[k]['alternatives']): raise ValueError('unknown or duplicate approval')
        allowed.add((k,aid))
    filtered=[dict(r,alternatives=sorted((a for a in r['alternatives'] if (r['id'],a['id']) in allowed),key=lambda a:a['id'])) for k,r in sorted(tasks.items())]
    return dict(doc,tasks=filtered), sorted(r['id'] for r in filtered if not r['alternatives'])


def check(doc, schedule, objective):
    rows={r['id']:r for r in doc['tasks']}; ps={}; opts={}
    if not isinstance(schedule,list) or len(schedule)!=len(rows): raise ValueError('invalid schedule')
    for p in schedule:
        if not isinstance(p,dict) or set(p)!={'id','alternative','start','finish'}: raise ValueError('invalid placement')
        k=identifier(p['id']); aid=identifier(p['alternative'])
        if k not in rows or k in ps: raise ValueError('unknown or duplicate placement')
        a=next((a for a in rows[k]['alternatives'] if a['id']==aid),None)
        if a is None: raise ValueError('unapproved alternative')
        s=integer(p['start'],0,doc['horizon']); e=integer(p['finish'],1,rows[k]['deadline'])
        if e-s!=a['duration']: raise ValueError('duration mismatch')
        ps[k]=p; opts[k]=a
    usage={r:[0]*doc['horizon'] for r in doc['capacities']}
    for k,p in ps.items():
        if any(ps[d]['finish']>p['start'] for d in rows[k]['depends_on']): raise ValueError('precedence violation')
        for r,v in opts[k]['demands'].items():
            for t in range(p['start'],p['finish']):
                usage[r][t]+=v
                if usage[r][t]>doc['capacities'][r][t]: raise ValueError('capacity violation')
    cost=sum(a['cost'] for a in opts.values())
    score=[max([0]+[p['finish']+opts[k]['margin_offset'] for k,p in ps.items()]),max([0]+[p['finish'] for p in ps.values()]),cost]
    if cost>doc['budget'] or not isinstance(objective,list) or any(type(v) is not int for v in objective) or objective!=score: raise ValueError('budget or objective mismatch')
    return score


def plan_scale_policy(doc, policy, *, expected_version, exact_nodes=100000):
    integer(exact_nodes,0,1000000)
    d,blocked=prepare(doc,policy,expected_version)
    out=dict(tenant=doc['tenant'],policy_version=expected_version,input_sha256=digest([doc,policy]),blocked_tasks=blocked,schedule=None,objective=None,attempts=0,exact_status='not-run',model_optimal=False,migration_ready=False,compatibility_verified=False,rollback_verified=False,assurance='claimed-scale-policy-only')
    if blocked: return dict(out,status='policy-blocked')
    if sum(min(a['cost'] for a in r['alternatives']) for r in d['tasks'])>d['budget']: return dict(out,status='infeasible',reason='minimum-cost-bound')
    # Reuse the exact alternative oracle only inside its original duration/horizon limits.
    if exact_nodes and len(d['tasks'])<=8 and d['horizon']<=24:
        exact=schedule_alternatives(d,node_limit=exact_nodes)
        out['exact_status']=exact['status']
        if exact['schedule'] is not None:
            check(d,exact['schedule'],exact['objective']); out.update(schedule=exact['schedule'],objective=exact['objective'])
        if exact['status'] in ('optimal','infeasible'):
            return dict(out,status=exact['status'],model_optimal=exact['status']=='optimal')
    rules=(lambda a:(a['cost'],a['duration']),lambda a:(a['duration'],a['cost']),lambda a:(a['duration']+a['margin_offset'],a['cost']),lambda a:(a['duration']*sum(a['demands'].values()),a['cost']))
    seen=set()
    def rank(s,o): return (tuple(o),tuple(p['alternative'] for p in s),tuple(p['start'] for p in s))
    for rule in rules:
        choices=[min(r['alternatives'],key=lambda a:(rule(a),a['id'])) for r in d['tasks']]
        key=tuple(a['id'] for a in choices)
        if key in seen: continue
        seen.add(key); out['attempts']+=1
        fixed=[dict(a,id=r['id'],deadline=r['deadline'],depends_on=r['depends_on']) for r,a in zip(d['tasks'],choices)]
        result=schedule_hybrid(dict(d,tasks=fixed),exact_nodes=0)
        if result['schedule'] is None: continue
        s=[dict(p,alternative=aid) for p,aid in zip(result['schedule'],key)]
        o=result['objective']+[result['fixed_cost']]; check(d,s,o)
        if out['schedule'] is None or rank(s,o)<rank(out['schedule'],out['objective']): out.update(schedule=s,objective=o)
    return dict(out,status='feasible' if out['schedule'] is not None else 'heuristic-blocked')


def verify_scale_incumbent(doc,policy,candidate,*,expected_version):
    d,blocked=prepare(doc,policy,expected_version)
    if blocked or not isinstance(candidate,dict) or candidate.get('input_sha256')!=digest([doc,policy]) or candidate.get('tenant')!=doc['tenant'] or candidate.get('policy_version')!=expected_version or candidate.get('status') not in ('feasible','optimal') or any(candidate.get(k) is not False for k in ('migration_ready','compatibility_verified','rollback_verified')) or candidate.get('assurance')!='claimed-scale-policy-only': raise ValueError('invalid candidate claims')
    score=check(d,candidate.get('schedule'),candidate.get('objective'))
    return dict(feasible=True,objective=score,optimality_verified=False,migration_ready=False,compatibility_verified=False,rollback_verified=False)
