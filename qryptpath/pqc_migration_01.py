"""Read-only migration triage over an authorized inventory and scoped reviews."""
from collections import defaultdict
from datetime import datetime, timezone
from hashlib import sha256
import time
import json
import re

from .msp_pilot import review_sort_key
from .ssh_evidence_v1 import identifier, timestamp

SCHEMA = "qryptpath-pqc-migration-review-01"
COMPATIBILITY = ("unknown", "reported-compatible", "known-incompatible")
ESTIMATE_FIELDS = {"target", "compatibility", "deadline_utc", "effort_hours", "cost_minor", "currency"}


def _digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                             allow_nan=False).encode("ascii")).hexdigest()


def _estimates(report, assumptions, assets):
    if (type(assumptions) is not dict
            or set(assumptions) != {"tenant", "inventory_sha256", "estimates"}
            or assumptions["tenant"] != report["analysis"]["tenant"]
            or assumptions["inventory_sha256"] != report["source_sha256"]):
        raise ValueError("migration assumption scope mismatch")
    estimates = assumptions["estimates"]
    if type(estimates) is not dict or len(estimates) > len(assets):
        raise ValueError("invalid migration estimates")
    for asset, row in estimates.items():
        if asset not in assets or type(row) is not dict or set(row) != ESTIMATE_FIELDS:
            raise ValueError("invalid migration estimate")
        if row["target"] is not None:
            identifier(row["target"])
        if (row["compatibility"] not in COMPATIBILITY
                or (row["target"] is None and row["compatibility"] != "unknown")):
            raise ValueError("invalid compatibility or missing target")
        if row["deadline_utc"] is not None:
            timestamp(row["deadline_utc"])
        for name, max_value in (("cost_minor", 10**12), ("effort_hours", 10**6)):
            value = row[name]
            if value is not None and (type(value) is not int or not 0 <= value <= max_value):
                raise ValueError("invalid migration cost or effort")
        currency = row["currency"]
        if ((currency is None) != (row["cost_minor"] is None)
                or (currency is not None and
                    (type(currency) is not str or not re.fullmatch("[A-Z]{3}", currency)))):
            raise ValueError("cost requires a declared currency")
    return estimates


def session_review(session, assumptions, *, as_of, tls=(), ssh=(), pki=None, adcs=None,
                   max_age_seconds=86400, authorized=False):
    """Validate raw evidence through the existing session review entry points."""
    return _scenario_reviews(session, (assumptions,), as_of=as_of, tls=tls, ssh=ssh,
                             pki=pki, adcs=adcs, max_age_seconds=max_age_seconds,
                             authorized=authorized)[0]


def _scenario_reviews(session, scenarios, *, as_of, tls=(), ssh=(), pki=None, adcs=None,
                      max_age_seconds=86400, authorized=False):
    if authorized is not True:
        raise PermissionError("explicit migration review consent required")
    if session._report is None:
        raise ValueError("fresh analysis required")
    report = session._report
    assets = {r["id"]: r for r in report["analysis"]["assets"]}
    validated = [(_estimates(report, assumptions, assets), _digest(assumptions))
                 for assumptions in scenarios]
    now = timestamp(as_of)
    scoped = defaultdict(list)
    coverage = {}

    def add(asset, kind, source_digest, status):
        if asset in assets:
            scoped[asset].append({"source": kind, "sha256": source_digest, "status": status})

    common = dict(as_of=as_of, max_age_seconds=max_age_seconds, authorized=True)
    t = session.review_tls(tls, **common)
    s = session.review_ssh(ssh, **common)
    for kind, review in (("tls", t), ("ssh", s)):
        coverage[kind] = {"linked_contexts": len(review["linked_contexts"]),
                          "unlinked_contexts": len(review["unlinked_contexts"])}
        for ctx in review["linked_contexts"]:
            parts = ctx["fields"] if kind == "tls" else (ctx,)
            for row in parts:
                for digest in row["evidence"]:
                    role = "tls-" + row["field"] if kind == "tls" else "ssh-kex"
                    add(ctx["asset"], role, digest, row["status"])

    if pki is not None:
        if type(pki) not in (tuple, list) or len(pki) != 2:
            raise ValueError("expected PKI snapshot and mapping")
        p = session.review_pki(*pki, as_of=as_of, authorized=True)
        coverage["pki"] = {"bindings": len(p["rows"]), "freshness": p["snapshot_freshness"]}
        for row in p["rows"]:
            add(row["asset"], "pki-metadata", p["snapshot_sha256"], row["date_status"])
    else:
        coverage["pki"] = None
    if adcs is not None:
        if type(adcs) not in (tuple, list) or len(adcs) != 3:
            raise ValueError("expected AD CS publications, policies and scope")
        a = session.review_adcs(*adcs, **common)
        coverage["adcs"] = {"publications": len(a["publications"]), "freshness": a["freshness"],
                            "unresolved_templates": len(a["unresolved_templates"])}
        for row in a["authority_rows"] + a["template_rows"]:
            add(row["inventory_asset"], "adcs-publications", a["publications_sha256"], a["freshness"])
            if a["policies_sha256"] and row.get("declared_policy") is not None:
                add(row["inventory_asset"], "adcs-policy", a["policies_sha256"], a["freshness"])
        for relation in a["publications"]:
            if (relation["inventory_relation"] == "not-declared-in-approved-inventory"
                    or not relation["template_present"]):
                add(relation["authority_asset"], "adcs-publications", a["publications_sha256"],
                    "review-required")
                add(relation["template_asset"], "adcs-publications", a["publications_sha256"],
                    "review-required")
    else:
        coverage["adcs"] = None
    # A verified loopback or lab chain describes only its bounded test. It is not
    # production compatibility, external coverage, or a replacement for declared edges.
    mono_now = time.monotonic()
    for kind, state in (("tls-lab", session._tls_lab), ("pki-lab", session._pki_lab)):
        if state is None or state[0] is not report or mono_now > state[2]:
            coverage[kind] = "not-current-in-session"
            continue
        proof = state[1]
        observed = (timestamp(proof["observed_at"]) if kind == "tls-lab" else
                    datetime.fromisoformat(proof["native_verification"]["verified_at"]).astimezone(timezone.utc))
        if observed > now or (now - observed).total_seconds() > max_age_seconds:
            coverage[kind] = "outside-review-time-window"
            continue
        ids = [proof["asset"]] if kind == "tls-lab" else [r["asset"] for r in proof["declared_asset_bindings"]]
        coverage[kind] = "local-lab-only"
        for asset in ids:
            add(asset, kind, _digest(proof), "local-lab-only")

    if session._report is not report:
        raise ValueError("inventory analysis changed during migration review")
    return [_build_review(report, assets, estimates, digest, scoped, coverage, as_of, now)
            for estimates, digest in validated]


def _build_review(report, assets, estimates, assumptions_digest, scoped, coverage, as_of, now):
    # The inventory parser provides topological order and rejects cycles. Only
    # approved inventory dependencies determine precedence; evidence adds no edges.
    rows, waves, deadlines = {}, defaultdict(list), {}
    for key in reversed(list(assets)):
        row = assets[key]
        own = estimates.get(key, {}).get("deadline_utc")
        deadline = min(filter(None, (own, deadlines.get(key))), default=None)
        deadlines[key] = deadline
        if deadline is not None:
            for dependency in row["depends_on"]:
                deadlines[dependency] = min(deadlines.get(dependency, deadline), deadline)

    for key, row in assets.items():
        deps = row["depends_on"]
        estimate = estimates.get(key, {})
        records = scoped.get(key, [])
        unique = {(i["source"], i["sha256"], i["status"]): i for i in records}
        statuses = {i["status"] for i in records}
        reasons = []
        if not records:
            reasons.append("collect-scoped-evidence")
        if statuses & {"review-required", "contradictory", "insufficient", "reported-stale", "unknown"}:
            reasons.append("resolve-incomplete-or-conflicting-evidence")
        if statuses & {"expired", "not-yet-valid", "expiring"}:
            reasons.append("inspect-certificate-validity")
        compatibility = estimate.get("compatibility", "unknown")
        if compatibility == "known-incompatible":
            reasons.append("resolve-reported-incompatibility")
        if compatibility != "reported-compatible":
            reasons.append("verify-peer-and-provider-compatibility")
        if any(estimate.get(k) is None for k in ("cost_minor", "effort_hours")):
            reasons.append("obtain-cost-and-effort-estimates")
        dependency_blockers = [d for d in deps if rows[d]["decision"] != "lab-evaluation-only"]
        if dependency_blockers:
            reasons.append("resolve-dependency-review")
        deadline = deadlines[key]
        due = ("unknown" if deadline is None else "past" if timestamp(deadline) < now
               else "due" if timestamp(deadline) == now else "future")
        if due in ("past", "due"):
            reasons.append("escalate-deadline-to-operator")
        wave = 1 + max((rows[d]["review_wave"] for d in deps), default=-1)
        rows[key] = {"asset": key, "depends_on": list(deps), "review_wave": wave,
                     "classification": row["classification"], "target": estimate.get("target"),
                     "decision": "held-for-review" if reasons else "lab-evaluation-only",
                     "dependency_blockers": dependency_blockers, "next_checks": reasons,
                     "compatibility": compatibility, "compatibility_verified": False,
                     "deadline_utc": estimate.get("deadline_utc"),
                     "earliest_own_or_dependent_deadline_utc": deadline, "deadline_status": due,
                     "effort_hours": estimate.get("effort_hours"), "cost_minor": estimate.get("cost_minor"),
                     "currency": estimate.get("currency"),
                     "dependency_only_finish_months": row["earliest_finish_months"],
                     "scenario_margin_months": row["margin_months"],
                     "provenance": [unique[k] for k in sorted(unique)],
                     "residual_risks": ["production-interop-not-verified",
                                        "evidence-does-not-establish-pqc-readiness"]}
        waves[wave].append(key)

    def priority(key):
        deadline = deadlines[key]
        return (deadline is None, deadline or "", review_sort_key(assets[key]))

    return {"schema": SCHEMA, "tenant": report["analysis"]["tenant"],
            "inventory_sha256": report["source_sha256"], "assumptions_sha256": assumptions_digest,
            "as_of": as_of, "coverage": coverage,
            "waves": [[rows[k] for k in sorted(waves[n], key=priority)] for n in sorted(waves)],
            "assurance": "offline-advisory-only", "migration_authorized": False,
            "budget_or_capacity_assessed": False, "automatic_actions": []}
