"""Bounded exact fallback and capacity certificates for fixed-action planning."""
from .core import integer
from .scheduler_multi import schedule_multi
from .scheduler_portfolio import schedule_portfolio


def _prefix_certificate(doc):
    # Every task due by t consumes its entire resource workload before t.
    for resource, calendar in sorted(doc['capacities'].items()):
        due = [0] * (doc['horizon'] + 1)
        for task in doc['tasks']:
            due[task['deadline']] += task['duration'] * task['demands'][resource]
        required = available = 0
        for t, capacity in enumerate(calendar, 1):
            required += due[t]
            available += capacity
            if required > available:
                return dict(resource=resource, deadline=t, required=required, available=available)
    return None


def schedule_hybrid(doc, *, passes=5, exact_nodes=100000):
    """Retain a feasible portfolio incumbent even if exact search is interrupted."""
    integer(exact_nodes, 0, 1000000)
    base = schedule_portfolio(doc, passes=passes)  # validates all input
    out = dict(base, portfolio_status=base['status'], exact_status='not-run',
               exact_nodes=0, capacity_certificate=None, selected_solver='portfolio',
               model_optimal=False)
    if base['status'] == 'infeasible':
        return out
    if base['schedule'] is None:
        certificate = _prefix_certificate(doc)
        if certificate is not None:
            out.pop('blocked_task', None)
            return dict(out, status='infeasible', reason='deadline-capacity-bound',
                        capacity_certificate=certificate, selected_solver='capacity-bound')
    if not exact_nodes or len(doc['tasks']) > 8 or doc['horizon'] > 24:
        return out
    exact = schedule_multi(doc, node_limit=exact_nodes)
    out.update(exact_status=exact['status'], exact_nodes=exact['nodes'])
    if exact['status'] == 'infeasible':
        if base['schedule'] is not None:
            raise RuntimeError('exact and feasible incumbent disagree')
        out.pop('blocked_task', None)
        return dict(out, status='infeasible', reason='exact-exhausted', selected_solver='exact')
    if exact['schedule'] is not None:
        def score(r):
            return (tuple(r['objective']), tuple(p['start'] for p in r['schedule']))
        if base['schedule'] is None or score(exact) <= score(base):
            out.pop('blocked_task', None)
            out.update(status='feasible', reason=None, schedule=exact['schedule'],
                       objective=exact['objective'], selected_solver='exact', selected_rule=None)
        elif exact['status'] == 'optimal':
            raise RuntimeError('exact optimum worse than feasible incumbent')
    if exact['status'] == 'optimal':
        out.update(status='optimal', model_optimal=True)
    # A bounded search with no incumbent never invalidates a feasible portfolio result.
    return out
