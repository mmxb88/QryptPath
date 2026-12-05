"""Scalable fixed-action synthetic baseline; no policy or compatibility admission."""
import heapq
from .core import identifier, integer


def schedule_greedy(doc):
    return _schedule_greedy(doc, 'baseline')


def _schedule_greedy(doc, rule):
    if not isinstance(doc, dict) or set(doc) != {'tenant', 'capacities', 'budget', 'horizon', 'tasks'}:
        raise ValueError('invalid model')
    tenant = identifier(doc['tenant'])
    h = integer(doc['horizon'], 1, 365)
    budget = integer(doc['budget'], 0, 1000000)
    caps = doc['capacities']
    if not isinstance(caps, dict) or not 1 <= len(caps) <= 8:
        raise ValueError('resource limit')
    for r, cal in caps.items():
        identifier(r)
        if not isinstance(cal, list) or len(cal) != h:
            raise ValueError('invalid calendar')
        for v in cal:
            integer(v, 0, 100)
    rows = doc['tasks']
    if not isinstance(rows, list) or len(rows) > 1000:
        raise ValueError('task limit')
    tasks = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != {'id','duration','demands','cost','deadline','depends_on','margin_offset'}:
            raise ValueError('invalid task')
        k = identifier(row['id'])
        deps = row['depends_on']
        demands = row['demands']
        if k in tasks or not isinstance(deps, list) or len(deps) > 1000 or not isinstance(demands, dict) or set(demands) != set(caps):
            raise ValueError('invalid task fields')
        ds = tuple(sorted(identifier(d) for d in deps))
        if len(set(ds)) != len(ds):
            raise ValueError('duplicate dependency')
        tasks[k] = (integer(row['duration'],1,h), {r:integer(v,0,100) for r,v in demands.items()},
                    integer(row['cost'],0,1000000),integer(row['deadline'],1,h),ds,
                    integer(row['margin_offset'],-1200,1200))
    if sum(len(t[4]) for t in tasks.values()) > 20000:
        raise ValueError('edge limit')
    children = {k:[] for k in tasks}
    remaining = {k:len(t[4]) for k,t in tasks.items()}
    for k,t in tasks.items():
        for d in t[4]:
            if d not in tasks:
                raise ValueError('missing dependency')
            children[d].append(k)
    # Validate DAG independently of heuristic success or budget.
    queue = [k for k,n in remaining.items() if n == 0]
    counts = dict(remaining)
    order = []
    while queue:
        k = queue.pop(); order.append(k)
        for c in children[k]:
            counts[c] -= 1
            if counts[c] == 0: queue.append(c)
    if len(order) != len(tasks):
        raise ValueError('cyclic dependency')
    cost = sum(t[2] for t in tasks.values())
    out = dict(tenant=tenant, fixed_cost=cost, schedule=None, objective=None,
               optimality_verified=False, migration_ready=False, assurance='synthetic-fixed-action-only')
    if cost > budget:
        return dict(out,status='infeasible',reason='fixed-cost-exceeds-budget')
    # Latest starts under precedence alone, as a priority (not a capacity proof).
    latest = {}
    for k in reversed(order):
        t=tasks[k]
        latest[k]=min([t[3]]+[latest[c] for c in children[k]])-t[0]
    if any(v < 0 for v in latest.values()):
        return dict(out,status='infeasible',reason='precedence-deadline-bound')
    def priority(k):
        t = tasks[k]
        if rule == 'exposure':
            return (-t[5], latest[k], k)
        if rule == 'longest':
            return (-t[0], latest[k], k)
        if rule == 'resource':
            return (-t[0] * sum(t[1].values()), latest[k], k)
        if rule == 'deadline':
            return (t[3], -t[0], k)
        return (latest[k], -t[5], k)
    ready=[priority(k) for k,n in remaining.items() if n==0]
    heapq.heapify(ready)
    usage={r:[0]*h for r in caps}
    placed={}
    while ready:
        _,_,k=heapq.heappop(ready)
        duration,demands,_,deadline,ds,offset=tasks[k]
        earliest=max((placed[d][1] for d in ds),default=0)
        for s in range(earliest,latest[k]+1):
            e=s+duration
            if all(usage[r][t]+v <= caps[r][t] for r,v in demands.items() for t in range(s,e)):
                break
        else:
            return dict(out,status='heuristic-blocked',reason='no-placement-found',blocked_task=k)
        placed[k]=(s,e)
        for r,v in demands.items():
            for t in range(s,e): usage[r][t]+=v
        for c in children[k]:
            remaining[c]-=1
            if remaining[c]==0: heapq.heappush(ready,priority(c))
    result=[dict(id=k,start=placed[k][0],finish=placed[k][1]) for k in sorted(placed)]
    score=[max([0]+[e+tasks[k][5] for k,(s,e) in placed.items()]),max([0]+[e for s,e in placed.values()])]
    return dict(out,status='feasible',reason=None,schedule=result,objective=score)
