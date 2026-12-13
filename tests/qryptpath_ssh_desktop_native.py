"""Native Tk plus real local file I/O; only file/consent dialogs are driven by test."""
import json
from pathlib import Path
import tempfile
import tkinter as tk
import unittest
from unittest.mock import patch

from qryptpath.offline_planner import TEMPLATE, build_desktop
from test_ssh_evidence_v1 import HY, records


class SSHDesktopNative(unittest.TestCase):
    def test_import_export_and_revoke(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        root.withdraw()
        app = build_desktop(root)
        with tempfile.TemporaryDirectory(prefix="qrypt-ssh-desktop-") as work:
            tmp = Path(work)
            inv = tmp/"inventory.csv"
            inv.write_text(TEMPLATE, encoding="utf-8")
            inp = tmp/"ssh.json"
            inp.write_text(json.dumps(records()), encoding="utf-8")
            out = tmp/"cbom.json"
            app.file.set(str(inv))
            app.tenant.set("lab")
            app.authorized.set(True)
            app.analyze()
            i = next(i for i in range(app.menu.index("end")+1) if app.menu.type(i)=="command" and "Preuves SSH" in app.menu.entrycget(i,"label"))
            app.menu.invoke(i)
            win = app.ssh_review_window
            form = win.winfo_children()[0]
            get = form.nametowidget
            get("asset").set("gateway")
            with patch("tkinter.filedialog.askopenfilename",return_value=str(inp)):
                get("choose").invoke()
            get("inspect").invoke()
            self.assertTrue(get("export").instate(["disabled"]))
            with patch("qryptpath.ssh_desktop_01._now",return_value="2026-12-15T07:00:00Z"):
                get("consent").invoke()
                get("inspect").invoke()
            self.assertTrue(get("export").instate(["disabled"]))
            with patch("qryptpath.ssh_desktop_01._now",return_value="2026-12-13T07:01:00Z"):
                get("consent").invoke()
                get("inspect").invoke()
                self.assertEqual(len(get("evidence").get_children()),3)
                row = get("review").item(get("review").get_children()[0],"values")
                self.assertEqual(row[2], HY)
                with patch("tkinter.messagebox.askyesno",return_value=False):
                    get("export").invoke()
                self.assertFalse(out.exists())
                with patch("tkinter.messagebox.askyesno",return_value=True), patch("tkinter.filedialog.asksaveasfilename",return_value=str(out)):
                    get("export").invoke()
            value=out.read_text(encoding="utf-8")
            self.assertIn("caller-supplied-unverified", value)
            self.assertIn("ssh-input-file-sha256", value)
            self.assertNotIn("debug1:", value)
            self.assertEqual(json.loads(value)["specVersion"],"1.6")
            app.authorized.set(False)
            self.assertFalse(win.winfo_exists())
