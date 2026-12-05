"""Bounded compatibility-aware construction; no production assurance."""
import heapq
from .core import integer
from .scheduler_scale_policy import prepare, check
from .scheduler_scale_compat import matrix_for, violations, plan_scale_compatible


def search_scale_compatible(doc, policy, matrix, *, expected_version, exact_nodes=100000, placement_limit=100000):
    integer(placement_limit, 1, 1000000)
    base = plan_scale_compatible(doc, policy, matrix, expected_version=expected_version, exact_nodes=exact_nodes)
    out = dict(base, placement_attempts=0, construction_passes=0)
    if base['schedule'] is not None or base['status'] not in ('heuristic-blocked', 'compatibility-search-blocked', 'search-limit'):
        return out
    d, _ = prepare(doc, policy, expected_version)
    links, _ = matrix_for(doc, policy, matrix)
    rows = {r['id']: r for r in d['tasks']}
    neighbors = {k: [] for k in rows}
    for (a,b), allowed in links.items():
        neighbors[a].append((b, allowed))
        neighbors[b].append((a, {(y,x) for x,y in allowed}))
    children = {k: [] for k in rows}
    indegree = {k: len(r['depends_on']) for k,r in rows.items()}
    for k,r in rows.items():
        for dep in r['depends_on']:
            children[dep].append(k)
    minimum = {k: min(a['cost'] for a in r['alternatives']) for k,r in rows.items()}
    h = d['horizon']

    def state(p,t):
        s,e,a = p
        return 'initial' if t < s else ('during:' if t < e else 'after:') + a

    def pair_ok(p,q,allowed):
        return all((state(p,t),state(q,t)) in allowed for t in {-1,h,p[0],p[1],q[0],q[1]})

    for rule in ('fast','cheap'):
        out['construction_passes'] += 1
        pending = dict(indegree)
        ready = [(rows[k]['deadline'],k) for k,n in pending.items() if n == 0]
        heapq.heapify(ready)
        usage = {r: [0]*h for r in d['capacities']}
        placed = {}; cost = 0; reserve = sum(minimum.values())
        while ready:
            _,k = heapq.heappop(ready)
            row = rows[k]; reserve -= minimum[k]
            earliest = max((placed[x][1] for x in row['depends_on']), default=0)
            def rank(a):
                return (a['duration'],a['cost'],a['id']) if rule == 'fast' else (a['cost'],a['duration'],a['id'])
            chosen = None
            for a in sorted(row['alternatives'], key=rank):
                if cost + a['cost'] + reserve > d['budget']:
                    continue
                for s in range(earliest,row['deadline']-a['duration']+1):
                    if out['placement_attempts'] == placement_limit:
                        return dict(out,status='compatibility-search-limit')
                    out['placement_attempts'] += 1
                    e = s+a['duration']; p = (s,e,a['id'])
                    if any(usage[r][t]+v > d['capacities'][r][t] for r,v in a['demands'].items() for t in range(s,e)):
                        continue
                    if any(not pair_ok(p,placed[b],allowed) for b,allowed in neighbors[k] if b in placed):
                        continue
                    chosen = (p,a); break
                if chosen is not None: break
            if chosen is None: break
            p,a = chosen; placed[k] = p; cost += a['cost']
            for r,v in a['demands'].items():
                for t in range(p[0],p[1]): usage[r][t] += v
            for c in children[k]:
                pending[c] -= 1
                if pending[c] == 0: heapq.heappush(ready,(rows[c]['deadline'],c))
        if len(placed) == len(rows):
            schedule = [dict(id=k,start=p[0],finish=p[1],alternative=p[2]) for k,p in sorted(placed.items())]
            offsets = {k: next(a['margin_offset'] for a in rows[k]['alternatives'] if a['id']==p[2]) for k,p in placed.items()}
            objective = [max([0]+[p[1]+offsets[k] for k,p in placed.items()]),max([0]+[p[1] for p in placed.values()]),cost]
            check(d,schedule,objective)
            if violations(schedule,links,h): raise RuntimeError('construction compatibility mismatch')
            return dict(out,status='feasible',schedule=schedule,objective=objective,violations=[],declared_compatibility_checked=True,model_optimal=False)
    return dict(out,status='compatibility-search-blocked')
