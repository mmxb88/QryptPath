"""Synthetic temporal compatibility oracle; explicit links, default deny."""
from .core import identifier, integer
from .scheduler_alternatives import schedule_alternatives


def schedule_compatible(doc, *, node_limit=100000):
    """Check declared linked pairs before, during and after integer-period tasks."""
    integer(node_limit, 1, 1000000)
    if not isinstance(doc, dict) or set(doc) != {'tenant', 'capacities', 'budget', 'horizon', 'tasks', 'links'}:
        raise ValueError('invalid compatibility model')
    base = {k: v for k, v in doc.items() if k != 'links'}
    # Reuse R3.3's full schema/DAG validation with a one-unit search bound.
    schedule_alternatives(base, node_limit=1)
    h = base['horizon']
    tasks = {r['id']: r for r in base['tasks']}
    states = {k: {'initial'} | {f'{phase}:{a["id"]}' for a in r['alternatives']
                                for phase in ('during', 'after')} for k, r in tasks.items()}
    raw = doc['links']
    if not isinstance(raw, list) or len(raw) > 28:
        raise ValueError('link limit')
    links = {}
    for link in raw:
        if not isinstance(link, dict) or set(link) != {'left', 'right', 'allowed'}:
            raise ValueError('invalid link')
        l, r = identifier(link['left']), identifier(link['right'])
        if l == r or l not in tasks or r not in tasks:
            raise ValueError('invalid link endpoints')
        key = tuple(sorted((l, r)))
        if key in links:
            raise ValueError('duplicate link')
        pairs = link['allowed']
        if not isinstance(pairs, list) or len(pairs) > 81:
            raise ValueError('pair limit')
        allowed = set()
        for p in pairs:
            if not isinstance(p, list) or len(p) != 2 or any(not isinstance(x, str) for x in p):
                raise ValueError('invalid pair')
            if p[0] not in states[l] or p[1] not in states[r]:
                raise ValueError('unknown state')
            pair = tuple(p if l == key[0] else reversed(p))
            if pair in allowed:
                raise ValueError('duplicate state pair')
            allowed.add(pair)
        links[key] = allowed
    order, pending = [], set(tasks)
    while pending:
        ready = sorted(k for k in pending if not pending.intersection(tasks[k]['depends_on']))
        order.extend(ready)
        pending.difference_update(ready)
    caps = base['capacities']
    usage = {r: [0] * h for r in caps}
    placed = {}
    best = result = None
    work = 0
    truncated = False

    def tick():
        nonlocal work, truncated
        if work == node_limit:
            truncated = True
            return False
        work += 1
        return True

    def state(p, t):
        s, e, a = p
        return 'initial' if t < s else ('during:' if t < e else 'after:') + a

    def compatible(k):
        for (l, r), allowed in links.items():
            if k not in (l, r) or l not in placed or r not in placed:
                continue
            # Include the initial state and the final state at the horizon.
            if any((state(placed[l], t), state(placed[r], t)) not in allowed
                   for t in range(-1, h + 1)):
                return False
        return True

    def visit(i, margin, makespan, cost):
        nonlocal best, result
        if best is not None and (margin, makespan, cost) > best[:3]:
            return
        if i == len(order):
            ids = sorted(placed)
            score = (margin, makespan, cost, tuple(placed[k][2] for k in ids),
                     tuple(placed[k][0] for k in ids))
            if best is None or score < best:
                best = score
                result = [dict(id=k, start=placed[k][0], finish=placed[k][1], alternative=placed[k][2]) for k in ids]
            return
        k = order[i]
        row = tasks[k]
        earliest = max((placed[d][1] for d in row['depends_on']), default=0)
        for a in sorted(row['alternatives'], key=lambda x: x['id']):
            if not tick():
                return
            new_cost = cost + a['cost']
            if new_cost > base['budget']:
                continue
            for s in range(earliest, row['deadline'] - a['duration'] + 1):
                if not tick():
                    return
                e = s + a['duration']
                if any(usage[r][t] + d > caps[r][t] for r, d in a['demands'].items() for t in range(s, e)):
                    continue
                placed[k] = (s, e, a['id'])
                if compatible(k):
                    for r, d in a['demands'].items():
                        for t in range(s, e):
                            usage[r][t] += d
                    visit(i + 1, max(margin, e + a['margin_offset'], 0), max(makespan, e), new_cost)
                    for r, d in a['demands'].items():
                        for t in range(s, e):
                            usage[r][t] -= d
                del placed[k]
                if truncated:
                    return

    initial_allowed = all(('initial', 'initial') in allowed for allowed in links.values())
    if initial_allowed and tick():
        visit(0, 0, 0, 0)
    return dict(tenant=base['tenant'], status='search-limit' if truncated else 'optimal' if best is not None else 'infeasible',
                work_units=work, objective=list(best[:3]) if best is not None else None,
                schedule=result, declared_links=len(links), initial_allowed=initial_allowed,
                migration_ready=False, assurance='synthetic-model-only')
