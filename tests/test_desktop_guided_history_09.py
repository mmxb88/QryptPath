"""History view consent/data minimization; actual SQLCipher is covered separately."""
import os
import time
import unittest
from unittest.mock import patch

from qryptpath.desktop_guided_local_07 import LABEL, STATES, _history_payload, _history_view
from qryptpath.desktop_review_04 import Grant

SCHEMA = "qryptpath-local-crypto-inventory-ux02"
WHEN = "2026-12-13T22:17:00Z"


def aggregate(size):
    return [
        {"kind": "certificate", "scope": "current_user_ca", "status": "observed", "count": size},
        {"kind": "certificate", "scope": "local_machine_root", "status": "unknown", "count": 97},
        {"kind": "library", "scope": "windows_system_files", "status": "observed", "count": 7},
    ]


def scan(size):
    return {"schema": SCHEMA, "coverage": aggregate(size),
            "summary": dict.fromkeys(STATES, 1),
            "observations": [{"label": "fixture-secret-never-copied"}]}


class HistoryPresentation09(unittest.TestCase):
    def test_projections_do_not_retain_observations_or_partial_totals(self):
        kept = _history_payload(scan(42))
        self.assertEqual(set(kept), {"schema", "coverage"})
        self.assertEqual(kept["coverage"][0]["count"], 42)
        self.assertIsNone(kept["coverage"][1]["count"])
        self.assertNotIn("fixture-secret", str(kept))
        unknown = {"kind": "certificate", "scope": "local_machine_root", "status": "unknown",
                   "before": None, "after": None}
        changes = [
            {"kind": "certificate", "scope": "current_user_ca", "status": "increased",
             "before": 10, "after": 42},
            unknown,
        ]
        a, b = [dict(sequence=i, created_utc=WHEN, coverage=_history_payload(scan(n))["coverage"])
                for i, n in ((2, 42), (1, 10))]
        data = {"snapshots": [a, b], "changes": changes}
        fr = _history_view(data, LABEL["fr"].__getitem__)
        en = _history_view(data, LABEL["en"].__getitem__)
        self.assertIn("Hausse (10 → 42)", fr)
        self.assertIn("Comparaison non établie", fr)
        self.assertIn("Increase (10 → 42)", en)
        self.assertNotIn("97", en)
        self.assertIn("No saved summaries", _history_view({"snapshots": [], "changes": []}, LABEL["en"].__getitem__))
        self.assertIn("no comparison yet", _history_view({"snapshots": [a], "changes": []}, LABEL["en"].__getitem__))
        with self.assertRaises(ValueError):
            _history_payload({"schema": SCHEMA, "coverage": aggregate(42)[:-1]})


@unittest.skipUnless(os.name == "nt" or os.environ.get("DISPLAY"), "requires Tk display")
class HistoryConsent09(unittest.TestCase):
    def test_decline_confirm_and_revoke(self):
        import tkinter as tk
        from qryptpath.desktop_guided_local_07 import attach_guided_windows_local

        scope = [Grant("alpha", "admin", "epoch")]
        calls, items = [], []

        class Backend:
            def __init__(self, index, current_grant):
                self.scope = current_grant

            def close(self):
                calls.append("close")

            def initialize_scan_history(self, grant, *, consent):
                self._check(grant, consent)
                calls.append("initialize")

            def _check(self, grant, consent=True):
                if self.scope() != grant or not consent:
                    raise PermissionError

            def save_scan_summary(self, grant, doc, *, consent):
                self._check(grant, consent)
                calls.append("save")
                assert set(doc) == {"schema", "coverage"}
                assert "fixture-secret" not in str(doc)
                items.insert(0, {"sequence": len(items) + 1, "created_utc": WHEN,
                                 "coverage": doc["coverage"]})
                return self.scan_summary_history(grant)

            def scan_summary_history(self, grant):
                self._check(grant)
                return {"snapshots": items[:2], "changes": []}

        def settle(root, pred):
            start = time.monotonic()
            while time.monotonic() - start < 3:
                root.update()
                if pred():
                    return
                time.sleep(.01)
            self.fail("expired waiting for guided history state")

        with (
            patch("qryptpath.desktop_guided_local_07.WindowsRevocableReview", Backend),
            patch("qryptpath.local_crypto_inventory_ux02.collect_local", lambda **kw: scan(42)),
        ):
            root = tk.Tk()
            try:
                frame = attach_guided_windows_local(root, object(), lambda: scope[0], language="en")
                frame.pack(expand=True, fill="both")
                root.update()
                w = frame.nametowidget
                self.assertTrue(w("save").instate(["disabled"]))
                w("authorize").invoke()
                w("history").invoke()
                self.assertIn("No saved summaries", w("result").get("1.0", "end"))
                self.assertEqual(calls, [])
                w("analyze").invoke()
                settle(root, lambda: not w("save").instate(["disabled"]))
                w("report").invoke()
                self.assertEqual(calls, [])
                w("save").invoke()
                self.assertFalse(w("confirm_save").instate(["disabled"]))
                self.assertEqual(calls, [])
                w("discard_save").invoke()
                self.assertEqual(calls, [])
                w("save").invoke()
                w("confirm_save").invoke()
                self.assertEqual(calls, ["initialize", "save"])
                self.assertIn("no comparison yet", w("result").get("1.0", "end"))
                self.assertTrue(w("save").instate(["disabled"]))
                scope[0] = Grant("beta", "reviewer", "other-epoch")
                settle(root, lambda: "close" in calls)
                self.assertTrue(w("history").instate(["disabled"]))
                self.assertEqual(w("result").get("1.0", "end"), "\n")
            finally:
                root.destroy()
