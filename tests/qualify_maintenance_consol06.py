"""Native supplementary assertions: embed at the end of the C05 packaged UI fixture."""
from hashlib import sha256
import time
from unittest.mock import patch


def exercise_maintenance(case, root, panel, workspace):
    """Workspace is the already-admitted, disposable profile from the C05 fixture."""
    from qryptpath.main import LocalProfiles
    from qryptpath.desktop_review_04 import Grant
    from qryptpath.desktop_windows_review_05 import WindowsRevocableReview
    from qryptpath.desktop_maintenance_consol06 import Maintenance
    from qryptpath.continuity_consol03 import _rows_hash

    panel.nametowidget("maintenance").invoke()
    root.update()
    dialog = panel.nametowidget("maintenance_view")
    from tkinter import ttk
    notebook = next(w for w in dialog.winfo_children() if isinstance(w, ttk.Notebook))
    pages = [dialog.nametowidget(tab) for tab in notebook.tabs()]
    case.assertEqual(len(pages),2)
    controls = pages[1].nametowidget
    expected = workspace / "desktop-backup-06.qpi"
    def source_identity():
        p = workspace/"active.qpi"
        return p.stat().st_ino, sha256(p.read_bytes()).hexdigest()
    def wait_idle(tab):
        deadline = time.monotonic() + 20
        while str(tab.nametowidget("cancel").cget("state")) == "normal" and time.monotonic() < deadline:
            root.update()
            time.sleep(.015)
        case.assertFalse(tab.nametowidget("cancel").instate(["!disabled"]))
    before_rotation = source_identity()
    with patch("tkinter.messagebox.askyesno", return_value=False):
        controls("backup").invoke()
    case.assertFalse(expected.exists())
    with patch("tkinter.messagebox.askyesno", return_value=True):
        controls("backup").invoke()
        wait_idle(pages[1])
        case.assertTrue(expected.is_file())
        controls("rotate").invoke()
        wait_idle(pages[1])
        case.assertTrue((workspace/"candidate-g2"/"payload.qpi").is_file())
        case.assertEqual(source_identity(), before_rotation)
    panel.nametowidget("lock").invoke()
    profiles = LocalProfiles(workspace.parent)
    resources,index,_ = profiles.open(workspace.name)
    with resources:
        before = index.db.execute("PRAGMA user_version").fetchone()
        before_rows = _rows_hash(index.db)
    before_restore = source_identity()
    chooser = root.nametowidget("profiles")
    chooser.nametowidget("organization").set(workspace.name)
    chooser.nametowidget("open").invoke()
    reopened = root.nametowidget("desktop")
    reopened.nametowidget("maintenance").invoke()
    root.update()
    view = reopened.nametowidget("maintenance_view")
    book = next(w for w in view.winfo_children() if isinstance(w, ttk.Notebook))
    tools = view.nametowidget(book.tabs()[1])
    with patch("tkinter.messagebox.askyesno", return_value=True):
        tools.nametowidget("restore").invoke()
    wait_idle(tools)
    candidates = list(workspace.glob("restored-*.qpi"))
    case.assertEqual(len(candidates),1)
    reopened.nametowidget("lock").invoke()
    resources,index,_ = profiles.open(workspace.name)
    with resources:
        grant = Grant(workspace.name,"admin","maintenance-fixture")
        scope = WindowsRevocableReview(index,lambda:grant)
        service = Maintenance(scope)
        case.assertEqual(index.db.execute("PRAGMA user_version").fetchone(),before)
        case.assertTrue(index.verify_integrity())
        case.assertEqual(_rows_hash(index.db),before_rows)
        case.assertEqual(source_identity(),before_restore)
        with case.assertRaises(FileExistsError):
            service.backup(grant,consent=True)
    from qryptpath.quality_windows_index_05 import WindowsEncryptedQualityIndex
    restored_file = candidates[0]
    with WindowsEncryptedQualityIndex(restored_file,workspace.name,
            wrapped_key=restored_file.with_suffix(".dpapi").read_bytes(), authorized=True) as restored:
        case.assertTrue(restored.verify_integrity())
        case.assertEqual(_rows_hash(restored.db),before_rows)
    print("C07 asynchronous maintenance UI: backup, same-account restore, stage-only rotation; active index unchanged")
