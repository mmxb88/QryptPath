"""Explicit scenario costing in integer minor currency units; not a quote.

Team rates apply to occupied slot-months, not elapsed calendar months.
Fixed asset costs are charged once, including milestones. Unknowns are
never silently treated as zero. No exchange rates, tax or procurement.
"""
from .core import integer
from .offline_resource_plan import resource_plan

MAX_MONEY=10**12
CURRENCIES=("CAD","USD","EUR","GBP")

def budget_plan(report,capacities,assignments,config):
    if type(config) is not dict or set(config)!={"currency","budget_minor","slot_month_rates_minor","asset_fixed_costs_minor"}:
        raise ValueError("invalid budget configuration")
    currency=config["currency"]
    if type(currency) is not str or currency not in CURRENCIES:
        raise ValueError("unsupported currency")
    def amount(v):
        return None if v is None else integer(v,0,MAX_MONEY)
    budget=amount(config["budget_minor"])
    schedule=resource_plan(report,capacities,assignments)
    rates=config["slot_month_rates_minor"];fixed=config["asset_fixed_costs_minor"]
    ids={r["id"] for r in schedule["rows"]}
    if type(rates) is not dict or set(rates)!=set(schedule["capacities"]):
        raise ValueError("explicit rate or null for every team required")
    if type(fixed) is not dict or set(fixed)!=ids:
        raise ValueError("explicit fixed cost or null for every asset required")
    rates={k:amount(v) for k,v in rates.items()}
    fixed={k:amount(v) for k,v in fixed.items()}
    summaries={k:dict(team=k,known_subtotal_minor=0,unknown_assets=0) for k in rates}
    rows=[]
    for r in schedule["rows"]:
        k=r["id"];team=r["team"];duration=r["duration_months"]
        rate=rates[team]
        labor=0 if duration==0 else None if rate is None else rate*duration
        charge=fixed[k]
        known=(labor if labor is not None else 0)+(charge if charge is not None else 0)
        complete=labor is not None and charge is not None
        s=summaries[team];s["known_subtotal_minor"]+=known;s["unknown_assets"]+=int(not complete)
        rows.append(dict(id=k,team=team,labor_minor=labor,fixed_minor=charge,known_subtotal_minor=known,
                         total_minor=known if complete else None,complete=complete))
    known=sum(r["known_subtotal_minor"] for r in rows)
    unknown=sum(not r["complete"] for r in rows)
    total=known if unknown==0 else None
    status=("budget-not-specified" if budget is None else
            "over-budget" if known>budget else
            "undetermined" if total is None else "within-budget")
    teams=[]
    for k in sorted(summaries):
        s=summaries[k];s["total_minor"]=s["known_subtotal_minor"] if not s["unknown_assets"] else None
        teams.append(s)
    return dict(schema="qryptpath-budget-plan-1",currency=currency,minor_units_per_major=100,
                budget_minor=budget,known_subtotal_minor=known,total_minor=total,unknown_assets=unknown,
                budget_status=status,remaining_minor=None if total is None or budget is None else budget-total,
                minimum_overrun_minor=None if budget is None else max(0,known-budget),
                assumptions=dict(slot_month_rates_minor=dict(sorted(rates.items())),asset_fixed_costs_minor=dict(sorted(fixed.items()))),
                teams=teams,rows=rows,schedule=schedule,evidence_verified=False,migration_authorized=False,
                model="occupied slot-month cost plus one-time fixed asset cost; no tax, overhead or exchange-rate inference")
