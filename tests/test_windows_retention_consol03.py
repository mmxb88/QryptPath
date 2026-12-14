"""Real hosted Windows DPAPI, SQLCipher, NTFS and Tk; dialog responses scripted."""
import os
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

from qryptpath.desktop_guided_local_07 import attach_guided_windows_local
from qryptpath.desktop_review_04 import Grant
from qryptpath.desktop_windows_review_05 import WindowsRevocableReview
from qryptpath.quality_cipher_index_04 import wrap_dpapi
from qryptpath.quality_windows_index_05 import WindowsEncryptedQualityIndex,create_windows_private_root
from test_scan_history_ux04 import scan

@unittest.skipUnless(os.name=="nt" and os.environ.get("QRYPTPATH_CONSOL03_EPHEMERAL_WINDOWS")=="yes",
                     "explicit disposable Windows runner only")
class WindowsRetentionConsol03(unittest.TestCase):
    def test_guided_policy_consent_and_native_reopen(self):
        import tkinter as tk
        from test_windows_quality_index05 import set_runner_private_token_owner
        set_runner_private_token_owner()
        tenant="consol03-fixture"
        grant=Grant(tenant,"admin","session1")
        with tempfile.TemporaryDirectory() as tmp:
            p=create_windows_private_root(Path(tmp)/"private",authorized=True)/"history.qpi"
            wrapped=wrap_dpapi(secrets.token_bytes(32),tenant,authorized=True)
            with WindowsEncryptedQualityIndex(p,tenant,wrapped_key=wrapped,create=True,authorized=True) as idx:
                adapter=WindowsRevocableReview(idx,lambda:grant)
                adapter.initialize_scan_history(grant,consent=True)
                root=tk.Tk()
                try:
                    root.geometry("1024x768")
                    f=attach_guided_windows_local(root,idx,lambda:grant,language="fr")
                    f.pack(fill="both",expand=True)
                    root.update()
                    w=f.nametowidget
                    w("authorize").invoke()
                    w("history").invoke()
                    root.update()
                    self.assertTrue(w("history_policy").winfo_ismapped())
                    with patch("tkinter.simpledialog.askinteger",return_value=5),patch("tkinter.messagebox.askyesno",return_value=False):
                        w("history_policy").invoke()
                    self.assertEqual(adapter.scan_history_retention(grant),2)
                    with patch("tkinter.simpledialog.askinteger",return_value=5),patch("tkinter.messagebox.askyesno",return_value=True):
                        w("history_policy").invoke()
                    self.assertEqual(adapter.scan_history_retention(grant),5)
                    for k in range(6):
                        adapter.save_scan_summary(grant,scan(k),consent=True)
                    w("history").invoke()
                    self.assertIn("Bilan antérieur",w("result").get("1.0","end"))
                finally:
                    root.destroy()
            with WindowsEncryptedQualityIndex(p,tenant,wrapped_key=wrapped,authorized=True) as idx:
                adapter=WindowsRevocableReview(idx,lambda:grant)
                self.assertEqual(adapter.scan_history_retention(grant),5)
                self.assertEqual([6,5,4,3,2],[x["sequence"] for x in adapter.scan_summary_history(grant)["snapshots"]])
            self.assertFalse(p.read_bytes().startswith(b"SQLite format 3\0"))
