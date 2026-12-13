"""Controlled local HTML export: portable publication guard and Windows UI/NTFS."""
import os
from pathlib import Path
import secrets
import tempfile
import time
import unittest
from unittest.mock import patch

from qryptpath.desktop_guided_local_07 import attach_guided_windows_local
from qryptpath.desktop_review_04 import Grant
from qryptpath.desktop_windows_review_05 import WindowsRevocableReview
from qryptpath.msp_report_publish import publish_report
from qryptpath.quality_cipher_index_04 import wrap_dpapi
from qryptpath.quality_windows_index_05 import WindowsEncryptedQualityIndex, create_windows_private_root
from qryptpath.windows_guided_report_export_ux05 import (
    GeneratedReport, prepare_report_path, publish_private_html,
)

HTML = b"<!doctype html><html lang=\"en\"></html>"


def inventory():
    return {"schema": "qryptpath-local-crypto-inventory-ux02",
            "summary": dict.fromkeys(("observed", "unknown", "missing", "unsupported", "refused"), 2),
            "coverage": [{"kind": "certificate", "scope": "local_machine_root", "status": "observed", "count": 4}],
            "observations": [{"kind": "certificate", "label": "PRIVATE-IDENTIFIER-FIXTURE"}]}


class PublicationGuard10(unittest.TestCase):
    def test_refused_prepublish_guard_does_not_publish_or_leak_stage(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            dst = folder/"sample.html"

            def deny(stage):
                self.assertEqual(stage.parent, folder)
                self.assertEqual(stage.read_bytes(), HTML)
                raise PermissionError("simulated revocation")

            with self.assertRaises(PermissionError):
                publish_report(dst, HTML, before_publish=deny)
            self.assertEqual(list(folder.iterdir()), [])

    def test_generated_object_uses_fixed_metadata(self):
        obj = GeneratedReport(inventory(), language="en")
        self.assertNotIn(b"PRIVATE-IDENTIFIER", obj.data)
        self.assertIn(b"Content-Security-Policy", obj.data)
        self.assertTrue(obj.data.startswith(b'<!doctype html><html lang="en">'))


@unittest.skipUnless(os.name == "nt", "requires native Windows NTFS/DPAPI and Tk")
class NativeGuidedExport10(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from test_windows_quality_index05 import set_runner_private_token_owner
        set_runner_private_token_owner()

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.space = create_windows_private_root(self.root/"encrypted", authorized=True)
        self.output = create_windows_private_root(self.root/"reports", authorized=True)
        self.scope = [Grant("alpha", "admin", "one")]
        wrapped = wrap_dpapi(secrets.token_bytes(32), "alpha", authorized=True)
        self.index = WindowsEncryptedQualityIndex(
            self.space/"index.qpi", "alpha", wrapped_key=wrapped, create=True, authorized=True)
        self.addCleanup(self.index.close)

    def test_windows_publication_private_path_collision_and_scope(self):
        backend = WindowsRevocableReview(self.index, lambda: self.scope[0])
        grant = self.scope[0]
        report = GeneratedReport(inventory(), language="fr")
        target = prepare_report_path(backend, grant, self.output, language="fr")
        self.assertEqual(list(self.output.iterdir()), [])
        with self.assertRaises(PermissionError):
            publish_private_html(backend, grant, self.output, target, report)
        with self.assertRaises(ValueError):
            publish_private_html(backend, grant, self.output, target, HTML, consent=True)
        with self.assertRaises(PermissionError):
            prepare_report_path(backend, grant, self.space, language="fr")
        with self.assertRaises(PermissionError):
            prepare_report_path(backend, grant, self.root, language="fr")
        with self.assertRaises(PermissionError):
            publish_private_html(backend, grant, self.output, target.with_name(
                target.name.replace("-fr-", "-en-")), report, consent=True)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertEqual(publish_private_html(backend, grant, self.output, target, report, consent=True), target)
        self.assertEqual(target.read_bytes(), report.data)
        before = target.stat()
        with self.assertRaises(FileExistsError):
            publish_private_html(backend, grant, self.output, target, report, consent=True)
        self.assertEqual(target.read_bytes(), report.data)
        self.assertEqual(target.stat().st_mtime_ns, before.st_mtime_ns)
        self.assertEqual(list(self.output.iterdir()), [target])
        self.scope[0] = Grant("alpha", "admin", "revoked")
        with self.assertRaises(PermissionError):
            prepare_report_path(backend, grant, self.output, language="fr")

    def test_tk_report_preview_no_write_then_plaintext_confirmation(self):
        import tkinter as tk

        with patch("qryptpath.local_crypto_inventory_ux02.collect_local", lambda **kw: inventory()):
            root = tk.Tk()
            try:
                root.geometry("1024x768")
                frame = attach_guided_windows_local(
                    root, self.index, lambda: self.scope[0], language="en", report_directory=self.output)
                frame.pack(expand=True, fill="both")
                root.update()
                w = frame.nametowidget
                self.assertTrue(w("export").instate(["disabled"]))
                w("authorize").invoke()
                w("analyze").invoke()
                end = time.monotonic() + 4
                while w("export").instate(["disabled"]) and time.monotonic() < end:
                    root.update()
                    time.sleep(.01)
                self.assertFalse(w("export").instate(["disabled"]))
                w("report").invoke()
                self.assertEqual(list(self.output.iterdir()), [])
                w("export").invoke()
                self.assertIn("plaintext", w("export_consent").cget("text"))
                self.assertIn(str(self.output), w("export_consent").cget("text"))
                self.assertEqual(list(self.output.iterdir()), [])
                w("discard_export").invoke()
                self.assertEqual(list(self.output.iterdir()), [])
                w("export").invoke()
                w("confirm_export").invoke()
                files = list(self.output.iterdir())
                self.assertEqual(len(files), 1)
                self.assertNotIn(b"PRIVATE-IDENTIFIER", files[0].read_bytes())
                self.assertEqual(files[0].read_bytes(), GeneratedReport(inventory(), language="en").data)
                self.assertIn("HTML report saved", root.globalgetvar(w("status").cget("textvariable")))
                w("export").invoke()
                self.scope[0] = Grant("beta", "admin", "two")
                end = time.monotonic() + 4
                while self.index.db is not None and time.monotonic() < end:
                    root.update()
                    time.sleep(.01)
                self.assertIsNone(self.index.db)
                self.assertTrue(w("confirm_export").instate(["disabled"]))
                self.assertEqual(w("result").get("1.0", "end"), "\n")
                self.assertEqual(list(self.output.iterdir()), files)
            finally:
                root.destroy()
