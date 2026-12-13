"""Read-only, directional comparison of two migration planning scenarios."""
from hashlib import sha256
import json

from .pqc_migration_01 import _scenario_reviews
from .ssh_evidence_v1 import timestamp

SCHEMA = "qryptpath-pqc-migration-comparison-01"
_FIELDS = ("target", "compatibility", "decision", "dependency_blockers", "next_checks",
           "deadline_status", "deadline_utc", "earliest_own_or_dependent_deadline_utc",
           "effort_hours", "cost_minor", "currency")
_DEADLINE = "earliest_own_or_dependent_deadline_utc"


def _canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("ascii")


def _rows(review):
    return {row["asset"]: (priority, row)
            for wave in review["waves"] for priority, row in enumerate(wave, 1)}


def _delta(baseline, candidate):
    return None if baseline is None or candidate is None else candidate - baseline


def compare(session, baseline, candidate, **options):
    """Return JSON-ready advisory data; never update inventory or authorize migration."""
    before, after = _scenario_reviews(session, (baseline, candidate), **options)
    previous, proposed = _rows(before), _rows(after)
    evidence = {
        "tenant": before["tenant"], "inventory_sha256": before["inventory_sha256"],
        "as_of": before["as_of"], "coverage": before["coverage"],
        "max_age_seconds": options.get("max_age_seconds", 86400),
        "provenance_by_asset": {key: row["provenance"] for key, (_, row) in previous.items()},
    }
    changed = []
    for asset, (new_rank, new) in proposed.items():
        old_rank, old = previous[asset]
        fields = {name: {"baseline": old[name], "candidate": new[name]}
                  for name in _FIELDS if old[name] != new[name]}
        if old_rank != new_rank:
            fields["priority_in_wave"] = {"baseline": old_rank, "candidate": new_rank}
        if not fields:
            continue
        old_deadline, new_deadline = old[_DEADLINE], new[_DEADLINE]
        if old_deadline is None or new_deadline is None:
            deadline_delta = None
        else:
            deadline_delta = int((timestamp(new_deadline) - timestamp(old_deadline)).total_seconds())
        same_currency = old["currency"] is not None and old["currency"] == new["currency"]
        changed.append({
            "asset": asset, "review_wave": new["review_wave"], "changes": fields,
            "depends_on": new["depends_on"],
            "candidate_minus_baseline": {
                "declared_cost_minor": _delta(old["cost_minor"], new["cost_minor"]) if same_currency else None,
                "currency": new["currency"] if same_currency else None,
                "declared_effort_hours": _delta(old["effort_hours"], new["effort_hours"]),
                "effective_deadline_seconds": deadline_delta,
            },
            "residual_risks": new["residual_risks"],
        })
    return {
        "schema": SCHEMA, "evidence": evidence, "evidence_context_sha256": sha256(_canonical(evidence)).hexdigest(),
        "baseline_assumptions_sha256": before["assumptions_sha256"],
        "candidate_assumptions_sha256": after["assumptions_sha256"],
        "assets_reviewed": len(previous), "changed_assets": changed,
        "assurance": "offline-advisory-only", "migration_authorized": False,
        "budget_or_capacity_assessed": False, "automatic_actions": [],
    }


def export_comparison(session, baseline, candidate, **options):
    """Build reproducible JSON bytes from approved inputs; the caller controls storage."""
    return _canonical(compare(session, baseline, candidate, **options))
