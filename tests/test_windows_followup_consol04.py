"""Run real Tk with disposable Windows NTFS/DPAPI/SQLCipher; screen reader not covered."""
import os
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch
from qryptpath.desktop_review_04 import Grant,ReviewModel,attach_review
from qryptpath.desktop_windows_review_05 import WindowsRevocableReview
from qryptpath.quality_cipher_index_04 import wrap_dpapi
from qryptpath.quality_windows_index_05 import WindowsEncryptedQualityIndex,create_windows_private_root

@unittest.skipUnless(os.name=="nt" and os.environ.get("QRYPTPATH_CONSOL04_EPHEMERAL_WINDOWS")=="yes",
                     "requires explicitly disposable native Windows")
class FollowupWindows(unittest.TestCase):
    def test_first_edit_declaration_and_reopen_from_resume_button(self):
        import tkinter as tk
        from tkinter import ttk
        from test_windows_quality_index05 import set_runner_private_token_owner
        set_runner_private_token_owner()
        org="consol04-action-fixture"
        factor=wrap_dpapi(secrets.token_bytes(32),org,authorized=True)
        args=dict(tenant=org,wrapped_key=factor,authorized=True)
        now=lambda:"2026-12-14T03:00:00Z"
        def button(widget,label):
            matches=[w for w in widget.winfo_children() if isinstance(w,ttk.Button) and w.cget("text")==label]
            self.assertEqual(1,len(matches),label)
            return matches[0]
        def panel(root,index,revision,locale):
            scope=Grant(org,"admin",revision)
            backend=WindowsRevocableReview(index,lambda:scope)
            x=attach_review(root,ReviewModel(backend,backend.scope),clock=now,language=locale)
            x.pack(fill="both",expand=True);root.update()
            return x
        def edit_window(view):
            root=view.winfo_toplevel()
            def all_children(w):
                return [kid for child in w.winfo_children() for kid in [child,*all_children(child)]]
            win=[w for w in all_children(root) if isinstance(w,tk.Toplevel)]
            self.assertEqual(1,len(win))
            return win[0],win[0].winfo_children()[0]
        with tempfile.TemporaryDirectory() as tmp:
            p=create_windows_private_root(Path(tmp)/"Private",authorized=True)/"actions.qpi"
            with WindowsEncryptedQualityIndex(p,create=True,**args) as index:
                index._ingest("lab","node1",b"source-fixture",[dict(kind="mapping",identity="daemon:ssl",detail={})])
                index.db.commit()
                root=tk.Tk()
                try:
                    view=panel(root,index,"first","fr")
                    entry=next(w for w in view.winfo_children() if type(w) is ttk.Entry)
                    entry.insert(0,"daemon:ssl")
                    button(view,"Rechercher").invoke()
                    facts=next(w for w in view.winfo_children() if type(w) is ttk.Treeview)
                    self.assertEqual(1,len(facts.get_children()))
                    facts.selection_set(facts.get_children()[0])
                    button(view,"Suivre cette observation").invoke();root.update()
                    window,editor=edit_window(view)
                    owner=next(w for w in editor.winfo_children() if type(w) is ttk.Entry)
                    owner.insert(0,"Lab Operator")
                    # Deterministic consent for a fixture, not a human usability qualification.
                    with patch("tkinter.messagebox.askyesno",return_value=True):
                        button(editor,"Appliquer").invoke()
                        button(editor,"Déclarer terminée").invoke()
                    self.assertEqual(owner.get(),"Lab Operator")
                finally:root.destroy()
            with WindowsEncryptedQualityIndex(p,**args) as index:
                root=tk.Tk()
                try:
                    view=panel(root,index,"reopened","en")
                    button(view,"Resume plan").invoke();root.update()
                    window,editor=edit_window(view)
                    values=[w.get() for w in editor.winfo_children() if type(w) is ttk.Entry]
                    self.assertIn("Lab Operator",values)
                    states=[]
                    for w in editor.winfo_children():
                        if type(w) is ttk.Label and w.cget("textvariable"):
                            states.append(str(w.getvar(w.cget("textvariable"))))
                    self.assertIn("Declared complete, not verified",states)
                finally:root.destroy()
            self.assertNotIn(b"Lab Operator",p.read_bytes())
