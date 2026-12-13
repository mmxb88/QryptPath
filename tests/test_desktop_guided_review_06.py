"""Drive the Tk integration entry point with real Windows SQLCipher/NTFS/DPAPI."""
import os
from pathlib import Path
import secrets
import tempfile
import time
import unittest

from qryptpath.desktop_guided_review_06 import attach_guided_windows
from qryptpath.desktop_review_04 import Grant
from qryptpath.offline_observation_register import encode
from qryptpath.quality_cipher_index_04 import wrap_dpapi
from qryptpath.quality_windows_index_05 import create_windows_private_root, WindowsEncryptedQualityIndex


@unittest.skipUnless(os.name == "nt", "Windows graphical SQLCipher lab qualification")
class GuidedDesktop06(unittest.TestCase):
    def test_consent_first_inventory_one_click_report_language_and_revocation(self):
        from test_windows_quality_index05 import set_runner_private_token_owner
        import tkinter as tk

        set_runner_private_token_owner()
        tenant, fingerprint = "org-a", "a"*64
        raw = encode(dict(schema="qryptpath-public-certificates-1", total=1, rows=[dict(
            sha256=fingerprint, public_key_oid="1.2.840.113549.1.1.1",
            signature_oid="1.2.840.113549.1.1.11")]))
        session = [Grant(tenant, "reviewer", "one")]
        with tempfile.TemporaryDirectory() as td:
            home = create_windows_private_root(Path(td)/"private", authorized=True)
            sealed = wrap_dpapi(secrets.token_bytes(32), tenant, authorized=True)
            with WindowsEncryptedQualityIndex(home/"evidence.qpi", tenant, wrapped_key=sealed,
                                              create=True, authorized=True) as ix:
                ix.add_source("fixture", "machine", raw, tenant=tenant, authorized=True)
                root = tk.Tk()
                try:
                    root.geometry("1024x768")
                    frame = attach_guided_windows(root, ix, lambda: session[0],
                                                 clock=lambda: "2026-12-13T20:00:00Z")
                    frame.pack(fill="both", expand=True)
                    root.update()
                    w = frame.nametowidget
                    analyze, report, out = w("steps.analyze"), w("steps.report"), w("result")
                    self.assertTrue(analyze.instate(["disabled"]))
                    self.assertTrue(report.instate(["disabled"]))
                    self.assertTrue(w("identifier").instate(["disabled"]))
                    self.assertFalse(w("matches").size())
                    self.assertIn("Organisation autorisée : org-a", w("scope_info").cget("text"))
                    w("authorize").invoke()
                    self.assertFalse(analyze.instate(["disabled"]))
                    analyze.invoke()  # No hash or identifier has to be typed.
                    root.update()
                    self.assertEqual(w("matches").size(), 1)
                    self.assertIn(fingerprint, out.get("1.0", "end"))
                    self.assertIn("Problème", out.get("1.0", "end"))
                    report.invoke()
                    self.assertIn("Rapport local, sans export.", out.get("1.0", "end"))
                    self.assertNotIn("SHA-256 ", out.get("1.0", "end"))
                    w("language").invoke()
                    self.assertEqual(report.cget("text"), "Report")
                    self.assertIn("Authorized organization : org-a", w("scope_info").cget("text"))
                    self.assertIn("Local report, no export.", out.get("1.0", "end"))
                    self.assertEqual(w("steps.plan").cget("text"), "Plan")
                    w("steps.expert").invoke()
                    self.assertIn("SHA-256 ", out.get("1.0", "end"))
                    report.invoke()
                    self.assertIn(fingerprint, out.get("1.0", "end"))
                    root.geometry("900x640")
                    root.update()
                    for key in ("authorize", "identifier", "steps.report", "matches", "result"):
                        self.assertTrue(w(key).winfo_viewable(), key)
                    session[0] = Grant("org-b", "reviewer", "two")
                    deadline = time.monotonic() + 2
                    while ix.db is not None and time.monotonic() < deadline:
                        root.update()
                        time.sleep(0.02)
                    self.assertIsNone(ix.db)
                    self.assertNotIn("org-a", w("scope_info").cget("text"))
                    self.assertNotIn("org-b", w("scope_info").cget("text"))
                    self.assertFalse(w("matches").size())
                    self.assertEqual(out.get("1.0", "end"), "\n")
                    self.assertTrue(report.instate(["disabled"]))
                    print("Windows/Tk: consent -> existing inventory -> report, live FR/EN switch, resize and revoked report cleared", flush=True)
                finally:
                    root.destroy()
