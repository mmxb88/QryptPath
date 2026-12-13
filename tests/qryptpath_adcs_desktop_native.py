"""Exercise the actual Windows Tk AD CS menu with signed fictional artifacts."""
import hashlib
import json
from pathlib import Path
import tempfile
import tkinter as tk
from tkinter import filedialog, messagebox
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from qryptpath.adcs_signed_import_01 import DOMAIN, SCHEMA
from qryptpath.offline_planner import TEMPLATE, build_desktop

T1, T2 = "1"*64, "2"*64
NOW = "2026-12-13T17:11:00Z"


def raw(value):
    return json.dumps(value, sort_keys=True).encode("ascii")


def digest(value):
    return hashlib.sha256(value).hexdigest()


def create(work, prefix, key, source_hash, *, observed_at, refs=(T1,T2), with_policy=False):
    publications = raw({"schema": "qryptpath-adcs-1", "tenant": "gui-lab", "forest": "lab-forest",
                        "templates": [T1,T2], "authorities": [{"id": "authority", "kind": "enterprise",
                                                              "templates": list(refs)}]})
    policy = raw({"schema": "qryptpath-adcs-templates-1", "total": 1, "rows": [
        {"template_id": T1, "schema_version": 4, "minimum_key_bits": 3072,
         "asymmetric_algorithm": "RSA", "request_hash": "SHA256"}]}) if with_policy else None
    manifest = raw({"schema": SCHEMA, "scope": {"tenant": "gui-lab", "forest": "lab-forest",
        "inventory_sha256": source_hash, "publications_sha256": digest(publications),
        "policies_sha256": digest(policy) if policy is not None else None, "observed_at": observed_at,
        "source": "lab", "authorities": {"authority": "ca"}, "templates": {T1: "gateway"}}})
    artifacts = {"publications": publications, "manifest": manifest, "signature": key.sign(DOMAIN + manifest)}
    if policy is not None:
        artifacts["policies"] = policy
    paths = {}
    for name, data in artifacts.items():
        path = work / (prefix + "-" + name + (".sig" if name == "signature" else ".json"))
        path.write_bytes(data)
        paths[name] = path
    return paths, digest(manifest)


class NativeADCSDesktopTests(unittest.TestCase):
    def test_signed_comparison_and_separate_export(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        root.withdraw()
        app = build_desktop(root)
        idx = next(i for i in range(app.menu.index("end")+1)
                   if app.menu.type(i) == "command" and "AD CS" in app.menu.entrycget(i, "label"))
        app.menu.invoke(idx)
        self.assertIsNone(app.adcs_window)
        temp = tempfile.TemporaryDirectory(prefix="qrypt-adcs-gui-")
        self.addCleanup(temp.cleanup)
        work = Path(temp.name)
        inv = work / "inventory.csv"
        inv.write_text(TEMPLATE, encoding="utf-8")
        app.file.set(str(inv))
        app.tenant.set("gui-lab")
        app.authorized.set(True)
        app.analyze()
        app.menu.invoke(idx)
        win = app.adcs_window
        self.assertTrue(win and win.winfo_exists())
        form = win.winfo_children()[0]
        compare, export = (form.nametowidget(k) for k in ("compare","export"))
        status = str(form.nametowidget("status").cget("textvariable"))
        review = form.nametowidget("priorities")
        self.assertTrue(export.instate(["disabled"]))

        def set_field(name, value):
            widget = form.nametowidget(name)
            option = "variable" if name == "consent" else "textvariable"
            root.setvar(str(widget.cget(option)), value)

        def select(name, path):
            with patch.object(filedialog, "askopenfilename", return_value=str(path)):
                form.nametowidget(name+"_actions.choose").invoke()

        def select_set(prefix, paths):
            for name, path in paths.items():
                select(prefix+"_"+name, path)
            if "policies" not in paths:
                form.nametowidget(prefix+"_policies_actions.clear").invoke()

        signer = Ed25519PrivateKey.generate()
        pub = signer.public_key().public_bytes_raw()
        public_key = work/"signer.pub"
        public_key.write_bytes(pub)
        before, pin = create(work, "before", signer, app.session._report["source_sha256"],
                             observed_at="2026-12-13T17:00:00Z", with_policy=True)
        after, _ = create(work, "after", signer, app.session._report["source_sha256"],
                          observed_at="2026-12-13T17:10:00Z", refs=(T1,))
        stale, _ = create(work, "stale", signer, app.session._report["source_sha256"],
                          observed_at="2026-12-10T17:10:00Z", refs=(T1,))
        old, old_pin = create(work, "old", signer, app.session._report["source_sha256"],
                              observed_at="2026-12-10T17:00:00Z")
        select_set("baseline", before)
        select_set("candidate", after)
        select("public_key", public_key)
        set_field("key_pin", digest(pub))
        set_field("baseline_pin", pin)
        with patch("qryptpath.adcs_desktop_01._now", return_value=NOW):
            with patch("qryptpath.offline_planner.read_selected_file") as read:
                compare.invoke()
                read.assert_not_called()
            self.assertTrue(export.instate(["disabled"]))
            set_field("baseline_pin", "0"*64)
            set_field("consent", True)
            compare.invoke()
            self.assertTrue(export.instate(["disabled"]))
            self.assertIn("refus", root.getvar(status))
            set_field("baseline_pin", pin)
            set_field("consent", True)
            compare.invoke()
            self.assertTrue(export.instate(["!disabled"]), root.getvar(status))
            self.assertIn("Couverture inconnue", root.getvar(status))
            self.assertEqual(len(review.get_children()), 2)
            output = work / "private-report.json"
            with patch.object(messagebox, "askyesno", return_value=False), patch.object(
                    filedialog, "asksaveasfilename") as picker:
                export.invoke()
                picker.assert_not_called()
            self.assertFalse(output.exists())
            with patch.object(messagebox, "askyesno", return_value=True), patch.object(
                    filedialog, "asksaveasfilename", return_value=str(output)):
                export.invoke()
            exported = json.loads(output.read_bytes())
            self.assertEqual(exported["baseline_manifest_sha256"], pin)
            self.assertEqual(exported["drift"]["publications_not_reobserved"], [["authority", T2]])
            self.assertEqual(exported["drift"]["policies_not_comparable"], [T1,T2])
            self.assertFalse(exported["removal_verified"])
            self.assertFalse(exported["migration_authorized"])
            self.assertFalse(exported["directory_attested"])
            self.assertNotIn(str(work), output.read_text())
            original = output.read_bytes()
            with patch.object(messagebox, "askyesno", return_value=True), patch.object(
                    filedialog, "asksaveasfilename", return_value=str(output)):
                export.invoke()
            self.assertEqual(output.read_bytes(), original)
            pathname = str(form.nametowidget("candidate_manifest").cget("textvariable"))
            root.setvar(pathname, str(after["manifest"]))
            self.assertTrue(export.instate(["disabled"]))
            select_set("candidate", before)
            set_field("consent", True)
            compare.invoke()
            self.assertIn("Rejeu", root.getvar(status))
            self.assertTrue(export.instate(["disabled"]))
            select_set("baseline", old)
            set_field("baseline_pin", old_pin)
            select_set("candidate", stale)
            set_field("consent", True)
            compare.invoke()
            self.assertIn("périmé", root.getvar(status))
            self.assertTrue(export.instate(["disabled"]))
            select_set("baseline", before)
            set_field("baseline_pin", pin)
            select_set("candidate", after)
            set_field("consent", True)
            compare.invoke()
            self.assertTrue(export.instate(["!disabled"]), root.getvar(status))
            with patch("qryptpath.adcs_desktop_01._now", return_value="2026-12-14T17:10:01Z"), patch.object(
                    messagebox, "askyesno") as prompt:
                export.invoke()
                prompt.assert_not_called()
            self.assertTrue(export.instate(["disabled"]))
            set_field("consent", True)
            compare.invoke()
            self.assertTrue(export.instate(["!disabled"]), root.getvar(status))
            late = work/"after-reanalysis.json"
            def changed_inventory(**_):
                app.analyze()
                return str(late)
            with patch.object(messagebox, "askyesno", return_value=True), patch.object(
                    filedialog, "asksaveasfilename", side_effect=changed_inventory):
                export.invoke()
            self.assertFalse(late.exists())
            self.assertFalse(win.winfo_exists())
        print("ADCS_DESKTOP_OK live_tk=true local_signed_fixtures=true directory_access=false"
              " consent=true no_replace=true replay_stale_refused=true reanalysis_invalidates=true")


if __name__ == "__main__":
    unittest.main(verbosity=2)
