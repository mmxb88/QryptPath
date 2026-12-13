"""Disposable Windows integration, with real scan, NTFS, DPAPI and SQLCipher."""
import os
from pathlib import Path
import secrets
import tempfile
import time
import unittest

from qryptpath.desktop_guided_local_07 import attach_guided_windows_local
from qryptpath.desktop_review_04 import Grant
from qryptpath.desktop_windows_review_05 import WindowsRevocableReview
from qryptpath.quality_cipher_index_04 import wrap_dpapi
from qryptpath.quality_windows_index_05 import WindowsEncryptedQualityIndex, create_windows_private_root


@unittest.skipUnless(os.name == "nt", "disposable native Windows integration")
class NativeHistoryUX04(unittest.TestCase):
    def test_explicit_ui_save_then_compare_and_reopen(self):
        import tkinter as tk
        from test_windows_quality_index05 import set_runner_private_token_owner

        set_runner_private_token_owner()
        tenant = "ux04-fixture"
        active = [Grant(tenant, "admin", "session-before")]
        with tempfile.TemporaryDirectory() as td:
            root_dir = create_windows_private_root(Path(td)/"Private", authorized=True)
            wrapped = wrap_dpapi(secrets.token_bytes(32), tenant, authorized=True)
            location=root_dir/"history.qpi"
            with WindowsEncryptedQualityIndex(location, tenant, wrapped_key=wrapped,
                                              create=True, authorized=True) as index:
                base_changes = index.db.total_changes
                adapter=WindowsRevocableReview(index,lambda:active[0])
                self.assertFalse(adapter.scan_summary_history(active[0])["snapshots"])
                root=tk.Tk()
                try:
                    root.geometry("1024x768")
                    frame=attach_guided_windows_local(root,index,lambda:active[0],language="fr")
                    frame.pack(fill="both",expand=True)
                    root.update()
                    w=frame.nametowidget

                    def wait(predicate, timeout=75):
                        deadline=time.monotonic()+timeout
                        while not predicate() and time.monotonic()<deadline:
                            root.update()
                            time.sleep(.012)
                        self.assertTrue(predicate())

                    self.assertTrue(w("analyze").instate(["disabled"]))
                    w("authorize").invoke()
                    w("analyze").invoke()
                    wait(lambda: not w("report").instate(["disabled"]))
                    w("report").invoke()
                    self.assertTrue(w("result").get("1.0","end").strip())
                    self.assertEqual(index.db.total_changes,base_changes)
                    w("save").invoke()
                    self.assertEqual(index.db.total_changes,base_changes)
                    w("discard_save").invoke()
                    self.assertFalse(adapter.scan_summary_history(active[0])["snapshots"])
                    w("save").invoke()
                    w("confirm_save").invoke()
                    self.assertEqual(len(adapter.scan_summary_history(active[0])["snapshots"]),1)
                    self.assertFalse(adapter.scan_summary_history(active[0])["changes"])
                    w("analyze").invoke()
                    wait(lambda: not w("save").instate(["disabled"]))
                    w("save").invoke()
                    w("confirm_save").invoke()
                    w("history").invoke()
                    record=adapter.scan_summary_history(active[0])
                    self.assertEqual(len(record["snapshots"]),2)
                    self.assertEqual([q["sequence"] for q in record["snapshots"]],[2,1])
                    self.assertEqual(len(record["changes"]),6)
                    self.assertTrue(w("result").get("1.0","end").strip())
                    self.assertNotIn(b"SQLite format 3",location.read_bytes()[:64])
                    active[0]=Grant(tenant,"admin","session-after")
                    wait(lambda:index.db is None,timeout=4)
                    self.assertFalse(w("result").get("1.0","end").strip())
                    self.assertTrue(w("history").instate(["disabled"]))
                finally:
                    root.destroy()
            reviewer=Grant(tenant,"reviewer","fresh")
            with WindowsEncryptedQualityIndex(location,tenant,wrapped_key=wrapped,
                                              create=False,authorized=True) as reopened:
                adapter=WindowsRevocableReview(reopened,lambda:reviewer)
                self.assertEqual(len(adapter.scan_summary_history(reviewer)["snapshots"]),2)
                with self.assertRaises(PermissionError):
                    adapter.initialize_scan_history(reviewer, consent=True)
                with self.assertRaises(PermissionError):
                    reopened.backup()
                self.assertEqual(len(adapter.scan_summary_history(reviewer)["snapshots"]),2)
            print("UX04_NATIVE two_scans=2 explicit_history=2 missed_consent_writes=0 "
                  "reopen_sqlcipher=ok reviewer_write=denied report_revoked=cleared "
                  "windows_backup=still_blocked",flush=True)
