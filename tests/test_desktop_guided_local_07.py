"""Deterministic UI cancellation/late-result negatives, not native collection evidence."""
import os
import threading
import time
import unittest
from unittest.mock import patch

from qryptpath.desktop_guided_local_07 import (
    LABEL, STATES, _examples, _scopes, _summary, attach_guided_local,
)
from qryptpath.desktop_review_04 import Grant


class GuidedResultBoundary(unittest.TestCase):
    def test_allowlisted_bounded_summary(self):
        doc = {"summary": dict.fromkeys(STATES, 1),
               "coverage": [{"scope": "current_user_ca", "status": "observed"}] * 30 +
                           [{"scope": "windows_system_files", "status": "missing"}] * 100_000}
        self.assertEqual(sum(_summary(doc).values()), 5)
        self.assertEqual(_scopes(doc), (("current_user_ca", "observed"),))
        self.assertEqual(set(LABEL["fr"]), set(LABEL["en"]))
        self.assertEqual(_examples({"observations": [
            {"kind": "library", "label": "bcrypt.dll", "version": "1.2.3.4"},
            {"kind": "library", "label": "raw-identifier"},
            {"kind": "certificate", "label": "RSA / RSA-SHA256"},
        ]}), ("bcrypt.dll 1.2.3.4", "RSA / RSA-SHA256"))
        with self.assertRaises(ValueError):
            _summary({"summary": dict.fromkeys(STATES, True)})


@unittest.skipUnless(os.name == "nt" or os.environ.get("DISPLAY"), "needs graphic display")
class GuidedCancellation(unittest.TestCase):
    def _drive(self, revoked):
        import tkinter as tk

        initial = Grant("alpha", "reviewer", "one")
        scope = [initial]
        started, released, completed = threading.Event(), threading.Event(), threading.Event()
        captured = []

        def collector(*, authorized, extended, cancel, progress):
            assert extended is True
            captured.append((authorized, cancel))
            started.set()
            progress("certificates")
            try:
                if not released.wait(4):
                    raise RuntimeError("test deadline")
                # Model a late success arriving even though the native call has finished.
                return {"schema": "qryptpath-local-crypto-inventory-ux02", "summary": dict.fromkeys(STATES, 7),
                        "coverage": [], "observations": []}
            finally:
                completed.set()

        def poll(root, predicate):
            end = time.monotonic() + 3
            while time.monotonic() < end:
                root.update()
                if predicate():
                    return
                time.sleep(.01)
            self.fail("timed out waiting for GUI state")

        with patch("qryptpath.local_crypto_inventory_ux02.collect_local", collector):
            root = tk.Tk()
            try:
                frame = attach_guided_local(root, current_grant=lambda: scope[0], language="en")
                frame.pack(fill="both", expand=True)
                root.update()
                w = frame.nametowidget
                self.assertTrue(w("analyze").instate(["disabled"]))
                self.assertEqual(captured, [])
                w("authorize").invoke()
                w("analyze").invoke()
                poll(root, started.is_set)
                self.assertTrue(captured[0][0])
                if revoked:
                    scope[0] = Grant("beta", "reviewer", "two")
                else:
                    w("cancel").invoke()
                poll(root, captured[0][1].is_set)
                self.assertTrue(w("analyze").instate(["disabled"]))
                self.assertTrue(w("report").instate(["disabled"]))
                self.assertEqual(w("result").get("1.0", "end"), "\n")
                released.set()
                poll(root, completed.is_set)
                # Observe at least two Tk polls after the late reply.
                last = time.monotonic() + .22
                poll(root, lambda: time.monotonic() > last)
                self.assertTrue(w("report").instate(["disabled"]))
                self.assertEqual(w("result").get("1.0", "end"), "\n")
                self.assertEqual(w("analyze").instate(["disabled"]), revoked)
            finally:
                released.set()
                root.destroy()

    def test_cancellation_discards_late_reply(self):
        self._drive(False)

    def test_revocation_cancels_worker_and_discards_late_reply(self):
        self._drive(True)
