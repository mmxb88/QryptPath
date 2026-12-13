"""Two in-dialog TLS observations; aggregation is side by side, never assurance."""
import copy
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

from .offline_cbom import build_cbom, prop
from .offline_observation_register import ObservationRegister
from .msp_report_publish import publish_report


class ComparisonSlots:
    MAX_AGE = 300

    def __init__(self, tenant, assets, inventory_sha256):
        self.tenant, self.assets, self.inventory_sha256 = tenant, tuple(assets), inventory_sha256
        self._slots = {}

    def _record(self, slot, report):
        # Only called with a report returned by the current application's
        # successful live observer. There is no file/clipboard import path.
        if (slot not in ("A", "B") or report.get("tenant") != self.tenant
                or report.get("asset") not in self.assets or report.get("protocol") != "TLSv1.3"
                or report.get("source") not in ("local-tls-runtime", "same-connection-openssl-handshake")):
            raise ValueError("TLS comparison scope mismatch")
        self._slots[slot] = (uuid4().hex, time.monotonic(), copy.deepcopy(report))

    def clear_slot(self, slot):
        self._slots.pop(slot, None)

    def report(self):
        refs = []
        now, monotone = datetime.now(timezone.utc), time.monotonic()
        for slot in ("A", "B"):
            if slot not in self._slots:
                continue
            ident, stamp, observation = self._slots[slot]
            seen = datetime.fromisoformat(observation["observed_at"].replace("Z", "+00:00"))
            current = (0 <= monotone-stamp <= self.MAX_AGE
                       and seen <= now <= seen + timedelta(seconds=self.MAX_AGE))
            refs.append({"slot": slot, "observation_reference": ident,
                         "freshness": "current-by-policy" if current else "stale",
                         "native_observation": copy.deepcopy(observation)})
        ready = len(refs) == 2 and all(row["freshness"] == "current-by-policy" for row in refs)
        return {"schema": "qryptpath-desktop-tls-comparison-01", "tenant": self.tenant,
                "inventory_sha256": self.inventory_sha256, "rows": refs, "ready_for_export": ready,
                "sessions_independent": True, "combined_assurance": False,
                "migration_authorized": False}

    def export(self, path, *, plaintext_confirmed=False):
        if plaintext_confirmed is not True:
            raise PermissionError("explicit plaintext export confirmation required")
        report = self.report()
        if not report["ready_for_export"]:
            raise ValueError("two current independent TLS observations required")
        path = Path(path)
        if path.suffix.lower() != ".json":
            raise ValueError("JSON output required")
        bom = build_cbom(ObservationRegister(self.tenant))
        bom["metadata"]["properties"].append(prop("tls-desktop-comparison-01", report))
        publish_report(path, (json.dumps(bom, ensure_ascii=True, sort_keys=True, indent=2)+"\n").encode())


def describe(row):
    native = row["native_observation"]
    endpoint = native["endpoint"]
    state = "courante" if row["freshness"] == "current-by-policy" else "périmée"
    return ("{} · {} / {} · {}:{} · {} · {} · {} · groupe {} · signature TLS {}"
            .format(row["slot"], native["asset"], native["context"], endpoint["host"],
                    endpoint["port"], native["observed_at"], state, native["source"],
                    native["group"] or "non observé", native["handshake_signature"] or "non observée"))
