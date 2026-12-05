"""Deterministic fixed-action portfolio; retains the baseline incumbent."""
from .core import integer
from .scheduler_greedy import _schedule_greedy

RULES = ('baseline', 'exposure', 'longest', 'resource', 'deadline')


def schedule_portfolio(doc, *, passes=5):
    """At most five full greedy passes; no time or optimality guarantee."""
    integer(passes, 1, len(RULES))
    best = None
    attempts = []
    for rule in RULES[:passes]:
        result = _schedule_greedy(doc, rule)
        attempts.append(dict(rule=rule, status=result['status'], objective=result['objective']))
        if result['status'] == 'infeasible':
            # Only the priority-independent fixed-cost/precedence bounds prove this.
            return dict(result, selected_rule=None, attempts=attempts)
        if result['status'] == 'feasible':
            score = (tuple(result['objective']), tuple(p['start'] for p in result['schedule']))
            if best is None or score < best[0]:
                best = (score, rule, result)
    if best is None:
        return dict(result, selected_rule=None, attempts=attempts)
    _, rule, result = best
    return dict(result, selected_rule=rule, attempts=attempts)
