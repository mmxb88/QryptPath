"""Deterministic hypothetical migration scheduling with named team capacity.

Each positive-duration task occupies one slot of one explicitly assigned team
for its entire duration. No preemption, calendar, cost or staffing inference.
Zero-duration tasks are milestones and consume no slots. No deployment.
"""
import heapq
from .core import identifier,integer
from .msp_dashboard import dashboard

MAX_TEAMS=100
MAX_SLOTS=100

def resource_plan(report,capacities,assignments):
    d=dashboard(report,report["analysis"]["tenant"])
    by={r["id"]:r for r in report["analysis"]["assets"]}
    if not by:raise ValueError("nonempty inventory required")
    if type(capacities) is not dict or not 1<=len(capacities)<=MAX_TEAMS:
        raise ValueError("invalid team capacities")
    caps={identifier(k):integer(v,1,MAX_SLOTS) for k,v in capacities.items()}
    if type(assignments) is not dict or set(assignments)!=set(by):
        raise ValueError("explicit assignment for every asset required")
    teams={k:identifier(v) for k,v in assignments.items()}
    if any(v not in caps for v in teams.values()):raise ValueError("unknown team")
    # Reuse validated review order as a scheduling heuristic among ready jobs.
    rank={k:i for i,k in enumerate(report["review_order"])}
    children={k:[] for k in by}
    remaining={k:len(r["depends_on"]) for k,r in by.items()}
    for k,r in by.items():
        for dep in r["depends_on"]:children[dep].append(k)
    queues={k:[] for k in caps}
    free=dict(caps)
    active=[];active_set=set();zero=[];running=[];starts={};ends={}
    now=0
    def activate(team):
        if free[team] and queues[team] and team not in active_set:
            heapq.heappush(active,team);active_set.add(team)
    def ready(k):
        if by[k]["duration_months"]==0:heapq.heappush(zero,(rank[k],k))
        else:
            team=teams[k]
            heapq.heappush(queues[team],(rank[k],k));activate(team)
    def complete(k):
        ends[k]=now
        for child in children[k]:
            remaining[child]-=1
            if remaining[child]==0:ready(child)
    for k,n in remaining.items():
        if n==0:ready(k)
    while len(ends)<len(by):
        # Release all completions at this instant before choosing any work.
        while running and running[0][0]==now:
            _,k=heapq.heappop(running)
            team=teams[k];free[team]+=1
            complete(k);activate(team)
        while zero or active:
            if zero:
                _,k=heapq.heappop(zero)
                starts[k]=now;complete(k)
                continue
            team=heapq.heappop(active);active_set.remove(team)
            if not free[team] or not queues[team]:continue
            _,k=heapq.heappop(queues[team])
            starts[k]=now;free[team]-=1
            heapq.heappush(running,(now+by[k]["duration_months"],k))
            activate(team)
        if len(ends)==len(by):break
        if not running:raise ValueError("incomplete resource schedule")
        now=running[0][0]
    rows=[]
    for k in sorted(by,key=lambda k:(starts[k],ends[k],rank[k],k)):
        r=by[k];delay=ends[k]-r["earliest_finish_months"]
        if delay<0 or any(ends[x]>starts[k] for x in r["depends_on"]):
            raise ValueError("invalid dependency schedule")
        margin=r["margin_months"]
        rows.append(dict(id=k,team=teams[k],start_month=starts[k],finish_month=ends[k],
                         duration_months=r["duration_months"],dependency_only_finish=r["earliest_finish_months"],
                         capacity_delay_months=delay,classification=r["classification"],
                         scenario_margin_months=None if margin is None else [x+delay for x in margin],
                         depends_on=list(r["depends_on"])))
    finish=max(ends.values())
    workload={k:0 for k in caps};events={k:[] for k in caps}
    for r in rows:
        team=r["team"];workload[team]+=r["duration_months"]
        if r["duration_months"]:
            events[team].extend(((r["start_month"],1),(r["finish_month"],-1)))
    peak={}
    for team,ev in events.items():
        used=maximum=0
        for _,delta in sorted(ev):
            used+=delta;maximum=max(maximum,used)
            if not 0<=used<=caps[team]:raise ValueError("capacity violation")
        if used:raise ValueError("unclosed task")
        peak[team]=maximum
    return dict(schema="qryptpath-resource-plan-1",tenant=d["tenant"],
                source_sha256=report["source_sha256"],horizon_months=list(d["horizon"]),
                capacities=dict(sorted(caps.items())),dependency_only_months=d["critical_path"],
                scheduled_months=finish,additional_months=finish-d["critical_path"],
                teams=[dict(team=k,capacity=caps[k],peak_slots=peak[k],task_months=workload[k]) for k in sorted(caps)],
                rows=rows,evidence_verified=False,migration_authorized=False,optimality_proven=False,
                model="nonpreemptive one-slot-per-task heuristic; constant capacity; no calendar or cost")


def main(argv=None):
    """Explicitly authorized offline calculation; export only to a new file."""
    import argparse,json
    from pathlib import Path
    from .__main__ import unique_pairs
    from .offline_planner import read_selected_file,csv_separator
    from .msp_pilot import assess
    from .msp_report_publish import publish_report
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("inventory",type=Path)
    p.add_argument("--tenant")
    p.add_argument("--horizon",type=int,nargs=2,required=True)
    p.add_argument("--resources",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--authorized",action="store_true")
    p.add_argument("--plaintext-confirmed",action="store_true")
    a=p.parse_args(argv)
    try:
        if not a.authorized or not a.plaintext_confirmed:raise PermissionError("explicit authorization required")
        if a.output.suffix.lower()!=".json":raise ValueError("JSON output required")
        raw=read_selected_file(a.inventory)
        fmt=a.inventory.suffix.lower().lstrip(".")
        if fmt not in ("json","csv"):raise ValueError("invalid inventory format")
        config=json.loads(read_selected_file(a.resources,limit=2_000_000).decode("utf-8-sig"),object_pairs_hook=unique_pairs)
        if type(config) is not dict or set(config)!={"capacities","assignments"}:raise ValueError("invalid resource configuration")
        r=assess(raw,fmt,a.horizon,a.tenant,csv_delimiter=csv_separator(raw) if fmt=="csv" else ",")
        result=resource_plan(r,config["capacities"],config["assignments"])
        publish_report(a.output,(json.dumps(result,indent=2,sort_keys=True)+"\n").encode("utf-8"))
    except (OSError,ValueError,TypeError,RecursionError):
        print("Resource schedule refused: verify consent, inventory, capacity, assignments and new output.")
        return 2
    print("Hypothetical resource schedule generated; no deployment authorized.")
    return 0

if __name__=="__main__":raise SystemExit(main())
