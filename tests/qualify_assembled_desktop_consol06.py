"""Run with the assembled interpreter from a working directory outside the checkout."""
from pathlib import Path
import ctypes as c
import os
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from qryptpath import main as desktop


def normalize_disposable_owner():
    if os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_OS') != 'Windows':
        raise RuntimeError('hosted test account required')
    from qryptpath.quality_windows_index_05 import _Native, _api, H, B, P, D, UP
    n = _Native()
    # Hosted administrative token only: adjust its default owner to the test
    # user in the disposable child. Application itself never changes it.
    if n.owner != n.user:
        kernel = c.WinDLL("kernel32", use_last_error=True)
        advapi = c.WinDLL("advapi32", use_last_error=True)
        open_token = _api(advapi, "OpenProcessToken", B, H, D, UP(H))
        set_info = _api(advapi, "SetTokenInformation", B, H, D, P, D)
        tok = H()
        n.ok(open_token(n.current_process(), 0x88, c.byref(tok)))
        try:
            buf = n.token_buffer(tok, 1)
            ptr = c.cast(buf, UP(P)).contents
            n.ok(set_info(tok, 4, c.byref(ptr), c.sizeof(ptr)))
        finally:
            n.close(tok)
    assert _Native().owner == _Native().user


class Package(unittest.TestCase):
    def test_dependency_resolution_and_crt_boundary(self):
        import cryptography, sqlcipher3, reportlab, PIL, charset_normalizer
        tk = desktop.runtime_dependencies()
        target = Path(desktop.__file__).resolve().parents[1]
        self.assertFalse((target / ".git").exists())
        for m in (cryptography, sqlcipher3, reportlab, PIL, charset_normalizer):
            self.assertTrue(Path(m.__file__).resolve().is_relative_to(target / "vendor"), m.__name__)
        for bad in ("../tenant", "A", "con", "com0", "societe/other", "x ", "x.", "", "é"):
            with self.assertRaises(ValueError):
                desktop.organization_id(bad)
        root = tk.Tk()
        self.assertTrue(root.winfo_exists())
        print("native Tk patch level:", root.tk.call("info", "patchlevel"))
        root.destroy()

    def test_catalog_boot_screen_is_live(self):
        import tkinter as tk
        class NoWrites:
            def list(self):
                return ["atelier", "studio"]
        root = tk.Tk()
        try:
            quit = desktop.application(root, NoWrites())
            root.update()
            chooser = root.nametowidget("profiles")
            self.assertTrue(chooser.winfo_ismapped())
            self.assertEqual(chooser.nametowidget("organization").get(), "atelier")
            self.assertEqual(root.title(), "QryptPath Desktop")
        finally:
            root.destroy()

    @unittest.skipUnless(os.name == "nt", "native Windows storage required")
    def test_native_full_path(self):
        import tkinter as tk
        normalize_disposable_owner()
        with tempfile.TemporaryDirectory() as tmp:
            location = Path(tmp) / "local"
            profiles = desktop.LocalProfiles(location)
            root = tk.Tk()
            try:
                close = desktop.application(root, profiles)
                root.update()
                selector = root.nametowidget("profiles")
                box = selector.nametowidget("new_id")
                box.insert(0, "atelier")
                with patch("tkinter.messagebox.askyesno", return_value=False):
                    selector.nametowidget("create").invoke()
                self.assertFalse(location.exists())
                with patch("tkinter.messagebox.askyesno", return_value=True):
                    selector.nametowidget("create").invoke()
                self.assertEqual(profiles.list(), ["atelier"])
                with self.assertRaises(OSError):
                    profiles.open("atelier")
                panel = root.nametowidget("desktop")
                guided = next(w for w in panel.winfo_children()
                              if any(c.winfo_name()=="authorize" for c in w.winfo_children()))
                w = guided.nametowidget
                self.assertTrue(w("analyze").instate(["disabled"]))
                w("authorize").invoke()
                w("analyze").invoke()
                until = time.monotonic() + 45
                while w("export_pdf").instate(["disabled"]) and time.monotonic() < until:
                    root.update()
                    time.sleep(.025)
                self.assertFalse(w("export_pdf").instate(["disabled"]),
                                 "native collector or PDF generation failed")
                w("understand").invoke()
                w("plan").invoke()
                w("report").invoke()
                reports = location/"atelier"/"reports"
                self.assertEqual(list(reports.iterdir()), [])
                for kind, suffix in (("export", "html"), ("export_pdf", "pdf")):
                    w(kind).invoke()
                    self.assertEqual(len(list(reports.glob("*."+suffix))), 0)
                    w("confirm_export").invoke()
                    outputs = list(reports.glob("*."+suffix))
                    self.assertEqual(len(outputs), 1)
                    if suffix == "pdf":
                        self.assertTrue(outputs[0].read_bytes().startswith(b"%PDF-"))
                w("save").invoke()
                w("confirm_save").invoke()
                panel.nametowidget("lock").invoke()
                self.assertFalse(any(x.winfo_name()=="desktop" for x in root.winfo_children()))
                with self.assertRaises(FileExistsError):
                    profiles.open("atelier", initialize=True)
                reopened, idx, _ = profiles.open("atelier")
                with reopened:
                    idx.verify_integrity()
                from qryptpath.quality_cipher_index_04 import unwrap_dpapi
                with self.assertRaises((PermissionError, ValueError, OSError)):
                    unwrap_dpapi((location/"atelier"/"key.dpapi").read_bytes(),
                                 "studio", authorized=True)
                # New profile cannot read the previous organization's DPAPI envelope.
                res, _, _ = profiles.open("studio", initialize=True)
                res.close()
                self.assertEqual(profiles.list(), ["atelier", "studio"])
                selector.nametowidget("organization").set("atelier")
                selector.nametowidget("open").invoke()
                import runpy
                f = Path(__file__).with_name("qualify_maintenance_consol06.py")
                runpy.run_path(str(f))["exercise_maintenance"](self, root,
                    root.nametowidget("desktop"), location/"atelier")
                close()
            except BaseException:
                try:
                    close()
                except Exception:
                    pass
                raise
        print("native Desktop: consent, storage, collection, plans, HTML/PDF, switch and reopen")


if __name__ == "__main__":
    unittest.main(verbosity=2)
