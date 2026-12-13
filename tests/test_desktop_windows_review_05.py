import tempfile,unittest,secrets
from pathlib import Path
from qryptpath.desktop_review_04 import Grant,attach_review
from qryptpath.desktop_windows_review_05 import review_model
from qryptpath.offline_observation_register import encode
from qryptpath.quality_cipher_index_04 import wrap_dpapi
from qryptpath.quality_windows_index_05 import create_windows_private_root,WindowsEncryptedQualityIndex

class WinNativeReview(unittest.TestCase):
    def test_windows_widget_evidence_report_and_revocation(self):
        from test_windows_quality_index05 import set_runner_private_token_owner
        set_runner_private_token_owner()
        import tkinter as tk
        from tkinter import ttk
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)
            home=create_windows_private_root(p/"Private",authorized=True)
            wrapped=wrap_dpapi(secrets.token_bytes(32),"org-a",authorized=True)
            with WindowsEncryptedQualityIndex(home/"evidence.qpi","org-a",wrapped_key=wrapped,create=True,authorized=True) as ix:
                fp="a"*64
                raw=encode(dict(schema="qryptpath-public-certificates-1",total=1,rows=[
                    dict(sha256=fp,public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11")]))
                ix.add_source("lab","machine",raw,tenant="org-a",authorized=True)
                session=[Grant("org-a","reviewer","one")]
                model=review_model(ix,lambda:session[0])
                root=tk.Tk()
                try:
                    now=lambda:"2026-12-13T20:00:00Z"
                    frame=attach_review(root,model,clock=now)
                    frame.pack()
                    root.update()
                    entry=next(w for w in frame.winfo_children() if isinstance(w,ttk.Entry))
                    entry.insert(0,fp)
                    btn=next(w for w in frame.winfo_children() if isinstance(w,ttk.Button) and w.cget("text")=="Rechercher")
                    btn.invoke();root.update()
                    views=[w for w in frame.winfo_children() if isinstance(w,ttk.Treeview)]
                    r=views[0].get_children()[0]
                    self.assertEqual(views[0].item(r,"values")[1],fp)
                    views[0].selection_set(r);views[0].event_generate("<<TreeviewSelect>>");root.update()
                    decision=views[1].get_children()[0]
                    views[1].selection_set(decision);views[1].event_generate("<<TreeviewSelect>>");root.update()
                    self.assertTrue(views[2].get_children())
                    self.assertIn(fp,model.backend.report_preview(session[0],fp,now(),language="fr"))
                    self.assertIn(fp,model.backend.report_preview(session[0],fp,now(),language="en"))
                    old=session[0]
                    session[0]=Grant("org-a","reviewer","revoked")
                    btn.invoke();root.update()
                    self.assertFalse(views[0].get_children())
                    self.assertFalse(views[2].get_children())
                    self.assertIsNone(ix.db)
                    with self.assertRaises(PermissionError):
                        model.backend.report_preview(old,fp,now(),language="fr")
                    print("Windows native inventory -> decision -> evidence -> report preview; index closed after scope change",flush=True)
                finally:
                    root.destroy()
