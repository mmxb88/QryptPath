"""Windows actual Tk workflow with a real TLS 1.3 loopback fixture."""
import json
from pathlib import Path
import sys
import tkinter as tk
from tkinter import ttk
import unittest
from unittest.mock import patch

from qryptpath.offline_planner import TEMPLATE, build_desktop
from test_tls_loopback_03 import NativeLoopback as _Fixture, listener


class DesktopWorkflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Reuse TLS03 ephemeral certificate generation only, not its test cases.
        base = type("DesktopFixture", (_Fixture,), {})
        base.setUpClass()
        cls.addClassCleanup(base.doClassCleanups)
        cls.where, cls.pem, cls.fingerprint = base.where, base.pem, base.fingerprint

    def test_full_real_desktop_scope_to_cbom(self):
        source = self.where / "desktop-fixture.csv"
        source.write_text(TEMPLATE, encoding="utf-8")
        output = self.where / "desktop-tls.json"
        root = tk.Tk()
        root.withdraw()
        self.addCleanup(root.destroy)
        app = build_desktop(root)
        app.file.set(str(source))
        app.tenant.set("lab")
        app.authorized.set(True)
        app.analyze()
        self.assertEqual(app.session.tls_lab_scope()[0], "lab")
        app.menu.invoke(app.menu.index("end"))
        w = app.tls_lab_window
        frame = w.winfo_children()[0]
        has = {(int(x.grid_info()["row"]), int(x.grid_info()["column"]), type(x)): x
               for x in frame.winfo_children()}
        asset = has[1, 1, ttk.Combobox]
        def entry(row, value):
            field = has[row, 1, ttk.Entry]
            field.delete(0, tk.END)
            field.insert(0, str(value))
        asset.set("gateway")
        entry(2, "desktop-lab")
        entry(5, self.where / "root.pem")
        entry(6, self.fingerprint)
        submit = has[9, 0, ttk.Button]
        export = has[9, 1, ttk.Button]
        consent = has[8, 0, ttk.Checkbutton]
        self.assertTrue(export.instate(["disabled"]))
        with patch("socket.socket", side_effect=AssertionError("no consent")):
            submit.invoke()
        self.assertTrue(export.instate(["disabled"]))
        with listener(self.where, "ok") as (port, server_observation):
            entry(4, port)
            consent.invoke()
            submit.invoke()
        self.assertTrue(export.instate(["!disabled"]))
        self.assertFalse(consent.instate(["selected"]))
        status = has[10, 0, ttk.Label].cget("textvariable")
        shown = root.getvar(status)
        self.assertIn("TLS 1.3 validé", shown)
        self.assertIn(server_observation[0][1], shown)
        self.assertEqual(server_observation[0][2], b"")
        with patch("tkinter.messagebox.askyesno", return_value=False):
            export.invoke()
        self.assertFalse(output.exists())
        with patch("tkinter.messagebox.askyesno", return_value=True), patch(
                "tkinter.filedialog.asksaveasfilename", return_value=str(output)):
            export.invoke()
        self.assertTrue(output.is_file())
        archive = json.loads(output.read_bytes())
        props = {p["name"]: json.loads(p["value"]) for p in archive["metadata"]["properties"]
                 if p["name"] in ("qryptpath:tls-local-runtime-observation-03", "qryptpath:tls-inventory-review-03")}
        report = props["qryptpath:tls-local-runtime-observation-03"]
        self.assertEqual((report["tenant"], report["asset"], report["context"]),
                         ("lab", "gateway", "desktop-lab"))
        self.assertEqual(report["cipher_suite"], server_observation[0][1])
        self.assertEqual(props["qryptpath:tls-inventory-review-03"]["linked_contexts"][0]["inventory_dependencies"], ["ca"])
        app.invalidate()
        self.assertFalse(w.winfo_exists())
        with self.assertRaises(ValueError):
            app.session.export_tls_lab(self.where / "stale.json", plaintext_confirmed=True)
        self.assertFalse((self.where / "stale.json").exists())
        print("TLS04_TK_OK real_loopback=true graph_cbom=true refusal_without_consent=true stale_export_refused=true")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(DesktopWorkflow)
    sys.exit(not unittest.TextTestRunner(stream=sys.stdout, verbosity=2).run(suite).wasSuccessful())
