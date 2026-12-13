"""Native Windows Desktop integration: actual Tk callbacks and disposable lab inputs."""
import json
from pathlib import Path
import socket
import sys
import tempfile
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from qryptpath.offline_planner import TEMPLATE, build_desktop
from test_pki_path_crl import PathCRLTests as _PKIFixture
from test_tls_loopback_03 import NativeLoopback as _TLSFixture, listener


def open_window(desktop, root, where, menu_label, tenant="desktop-lab"):
    path = where / "desktop-inventory.csv"
    raw = TEMPLATE.replace("ca,signature,RSA,8,,5,,", "ca,signature,RSA,8,,5,root,")
    path.write_text(raw + "root,signature,EC,8,,5,,fixture-root\n", encoding="utf-8")
    desktop.file.set(str(path))
    desktop.tenant.set(tenant)
    desktop.authorized.set(True)
    desktop.analyze()
    item = next(i for i in range(desktop.menu.index("end")+1) if desktop.menu.type(i) == "command"
                and menu_label in desktop.menu.entrycget(i, "label"))
    desktop.menu.invoke(item)
    return item


def save(button, path):
    with patch.object(messagebox, "askyesno", return_value=True), patch.object(
            filedialog, "asksaveasfilename", return_value=str(path)):
        button.invoke()


def set_var(root, widget, value, field="textvariable"):
    root.setvar(str(widget.cget(field)), value)


def prop(path, name):
    payload = json.loads(path.read_bytes())
    return json.loads(next(x["value"] for x in payload["metadata"]["properties"] if x["name"] == name))


class DesktopIntegration(unittest.TestCase):
    def create(self):
        root = tk.Tk()
        root.withdraw()
        self.addCleanup(root.destroy)
        return root, build_desktop(root)

    def test_native_tls_two_independent_consents_and_comparison_export(self):
        fixture = type("OwnedTLSFixture", (_TLSFixture,), {})
        fixture.setUpClass()
        self.addCleanup(fixture.doClassCleanups)
        root, app = self.create()
        open_window(app, root, fixture.where, "TLS loopback")
        window = app.tls_lab_window
        form = window.winfo_children()[0]
        widgets = {(int(x.grid_info()["row"]), int(x.grid_info()["column"]), type(x)): x
                   for x in form.winfo_children()}
        def fill(row, val):
            set_var(root, widgets[row, 1, ttk.Entry], val)
        submit = widgets[9, 0, ttk.Button]
        consent = widgets[8, 0, ttk.Checkbutton]
        select = form.nametowidget("comparison_slot")
        export = form.nametowidget("comparison_export")
        self.assertTrue(export.instate(["disabled"]))
        set_var(root, widgets[1, 1, ttk.Combobox], "gateway")
        fill(5, fixture.where / "root.pem")
        fill(6, fixture.fingerprint)
        result = []
        for slot in ("A", "B"):
            select.set(slot)
            with listener(fixture.where, "ok") as (port, seen):
                fill(2, slot + "-fixture")
                fill(4, port)
                consent.invoke()
                if slot == "B":
                    fill(2, slot + "-fixture-revised")
                    self.assertFalse(consent.instate(["selected"]))
                    with patch("socket.socket", side_effect=AssertionError("edited scope reused consent")):
                        submit.invoke()
                    consent.invoke()
                submit.invoke()
                self.assertFalse(consent.instate(["selected"]))
            self.assertEqual(seen[0][2], b"")
            result.append((port, seen[0][1]))
            self.assertEqual(export.instate(["disabled"]), slot == "A")
        text = root.getvar(str(form.nametowidget("comparison_status").cget("textvariable")))
        self.assertIn("A-fixture", text)
        self.assertIn("B-fixture-revised", text)
        self.assertIn("non observ", text)  # Windows CPython runtime does not establish group/signature
        destination = fixture.where / "comparison.json"
        with patch.object(messagebox, "askyesno", return_value=False), patch.object(
                filedialog, "asksaveasfilename", side_effect=AssertionError("save without consent")):
            export.invoke()
        self.assertFalse(destination.exists())
        save(export, destination)
        proof = prop(destination, "qryptpath:tls-desktop-comparison-01")
        self.assertEqual(len({p["observation_reference"] for p in proof["rows"]}), 2)
        self.assertEqual(proof["tenant"], "desktop-lab")
        self.assertEqual(proof["inventory_sha256"], app.session.tls_lab_inventory_sha256())
        self.assertFalse(proof["combined_assurance"])
        for row, (port, cipher) in zip(proof["rows"], result):
            self.assertEqual(row["native_observation"]["endpoint"]["port"], port)
            self.assertEqual(row["native_observation"]["cipher_suite"], cipher)
            self.assertIsNone(row["native_observation"]["group"])
        with patch("qryptpath.tls_desktop_comparison_01.time",
                   SimpleNamespace(monotonic=lambda: time.monotonic()+301)), patch.object(
                    messagebox, "askyesno", side_effect=AssertionError("stale asked for authorization")):
            export.invoke()
        app.invalidate()
        self.assertFalse(window.winfo_exists())
        print("DESKTOP_INTEGRATION_TLS_OK independent_native_handshakes=2 application_bytes=0 "
              "edited_scope_requires_new_consent=true comparison_cbom=true stale_and_invalidation_refused=true")

    def test_native_pki_two_crls_and_intermediate_revocation_visible(self):
        fixture = type("OwnedPKIFixture", (_PKIFixture,), {})
        fixture.setUpClass()
        self.addCleanup(fixture.doClassCleanups)
        files = fixture.work
        f = fixture()
        (files / "leaf.crl").write_bytes(f.make_crl("leaf", "inter"))
        (files / "inter.crl").write_bytes(f.make_crl("inter", "root", listed=True))
        root, app = self.create()
        open_window(app, root, files, "PKI")
        window = app.pki_lab_window
        form = window.winfo_children()[0]
        verify = form.nametowidget("verify")
        export = form.nametowidget("export")
        consent = form.nametowidget("consent")
        status = form.nametowidget("status")
        for i, (asset, role) in enumerate((("gateway", "leaf"), ("ca", "inter"), ("root", "root"))):
            set_var(root, form.nametowidget(f"asset{i}"), asset)
            with patch.object(filedialog, "askopenfilename", return_value=str(files / f"pki03-{role}.pem")):
                form.nametowidget(f"choose{i}").invoke()
        set_var(root, form.nametowidget("hostname"), "service.test")
        set_var(root, form.nametowidget("fingerprint"), fixture.digests[-1])
        with patch.object(filedialog, "askopenfilename", return_value=str(files / "leaf.crl")):
            form.nametowidget("crl_actions.choose_crl").invoke()
        with patch("qryptpath.offline_planner.read_selected_file", side_effect=AssertionError("read without consent")):
            verify.invoke()
        self.assertTrue(export.instate(["disabled"]))
        consent.invoke()
        verify.invoke()
        first = root.getvar(str(status.cget("textvariable")))
        self.assertIn("1/2", first)
        self.assertIn("indéterminé", first)
        with patch.object(filedialog, "askopenfilename", return_value=str(files / "inter.crl")):
            form.nametowidget("intermediate_crl_actions.choose_crl").invoke()
        self.assertTrue(export.instate(["disabled"]))
        self.assertFalse(consent.instate(["selected"]))
        consent.invoke()
        verify.invoke()
        second = root.getvar(str(status.cget("textvariable")))
        self.assertIn("2/2", second)
        self.assertIn("Intermédiaire : révoqué", second)
        self.assertIn("racine épinglée non contrôlée", second)
        annex = files / "pki-desktop.json"
        save(export, annex)
        proof = prop(annex, "qryptpath:pki-lab-verified-path-02")["native_verification"]
        self.assertEqual(proof["path_revocation"]["intermediate"]["status"], "revoked-in-verified-lab-crl")
        self.assertEqual(proof["path_revocation"]["status"], "revoked-certificate-present")
        self.assertEqual(proof["revocation_check"]["status"], "not-listed-in-verified-lab-crl")
        self.assertFalse(proof["migration_authorized"])
        app.invalidate()
        self.assertFalse(window.winfo_exists())
        print("DESKTOP_INTEGRATION_PKI_OK leaf_only_coverage=1 both_coverage=2 "
              "intermediate_revoked=true root_not_assessed=true cbom=true")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(DesktopIntegration)
    sys.exit(not unittest.TextTestRunner(stream=sys.stdout, verbosity=2).run(suite).wasSuccessful())
