"""Default-off appendix: portable renderer plus genuine Windows Tk/NTFS output."""
import os
from pathlib import Path
import secrets
import tempfile
import time
import unittest
from unittest.mock import patch

from qryptpath.desktop_guided_local_07 import attach_guided_windows_local
from qryptpath.desktop_review_04 import Grant
from qryptpath.quality_cipher_index_04 import wrap_dpapi
from qryptpath.quality_windows_index_05 import WindowsEncryptedQualityIndex, create_windows_private_root
from qryptpath.windows_guided_report_export_ux05 import GeneratedReport


def sample():
    return {"schema": "qryptpath-local-crypto-inventory-ux02",
            "summary": dict.fromkeys(("observed", "unknown", "missing", "unsupported", "refused"), 2),
            "coverage": [{"kind": "certificate", "scope": "local_machine_root", "status": "observed", "count": 4}],
            "observations": [{"kind": "certificate", "label": "PRIVATE-IDENTIFIER-FIXTURE"}]}


class AppendixPresentation11(unittest.TestCase):
    def test_appendix_default_and_explicit_bilingual_outputs(self):
        for lang, label in (("fr", "Annexe technique"), ("en", "Technical appendix")):
            default = GeneratedReport(sample(), language=lang)
            chosen = GeneratedReport(sample(), language=lang, technical=True)
            self.assertFalse(default.technical)
            self.assertTrue(chosen.technical)
            self.assertNotIn(label.encode("utf-8"), default.data)
            self.assertIn(label.encode("utf-8"), chosen.data)
            self.assertIn(b"Content-Security-Policy", chosen.data)
            self.assertNotIn(b"PRIVATE-IDENTIFIER", chosen.data)
        with self.assertRaises(ValueError):
            GeneratedReport(sample(), language="fr", technical=1)


@unittest.skipUnless(os.name == "nt", "requires native Windows NTFS, DPAPI and Tk")
class NativeGuidedAppendix11(unittest.TestCase):
    def test_keyboard_choice_default_reset_and_bilingual_exports(self):
        from test_windows_quality_index05 import set_runner_private_token_owner
        import tkinter as tk

        set_runner_private_token_owner()
        tenant = "alpha"
        scope = [Grant(tenant, "admin", "one")]
        with tempfile.TemporaryDirectory() as td:
            temp = Path(td)
            home = create_windows_private_root(temp/"index", authorized=True)
            reports = create_windows_private_root(temp/"reports", authorized=True)
            wrapped = wrap_dpapi(secrets.token_bytes(32), tenant, authorized=True)
            with WindowsEncryptedQualityIndex(home/"index.qpi", tenant, wrapped_key=wrapped,
                                              create=True, authorized=True) as index:
                with patch("qryptpath.local_crypto_inventory_ux02.collect_local", lambda **kw: sample()):
                    root = tk.Tk()
                    try:
                        root.geometry("1024x768")
                        frame = attach_guided_windows_local(
                            root, index, lambda: scope[0], language="fr", report_directory=reports)
                        frame.pack(fill="both", expand=True)
                        root.update()
                        w = frame.nametowidget
                        opt = w("export_technical")
                        self.assertFalse(opt.winfo_ismapped())
                        w("authorize").invoke()
                        w("analyze").invoke()
                        deadline = time.monotonic()+4
                        while w("export").instate(["disabled"]) and time.monotonic() < deadline:
                            root.update()
                            time.sleep(.01)
                        self.assertFalse(w("export").instate(["disabled"]))
                        w("export").invoke()
                        root.update()
                        self.assertTrue(opt.winfo_ismapped())
                        self.assertFalse(opt.instate(["selected"]))
                        self.assertIn("annexe", opt.cget("text"))
                        self.assertEqual(list(reports.iterdir()), [])
                        opt.focus_force()
                        root.update()
                        opt.event_generate("<space>", when="tail")
                        root.update()
                        self.assertTrue(opt.instate(["selected"]))
                        opt.event_generate("<Tab>", when="tail")
                        root.update()
                        self.assertEqual(root.focus_get(), w("confirm_export"))
                        w("confirm_export").event_generate("<Return>", when="tail")
                        root.update()
                        fr = list(reports.glob("*-fr-*.html"))
                        self.assertEqual(len(fr), 1)
                        self.assertEqual(fr[0].read_bytes(), GeneratedReport(sample(), language="fr", technical=True).data)
                        w("language").invoke()
                        w("export").invoke()
                        root.update()
                        self.assertIn("technical appendix", opt.cget("text"))
                        self.assertFalse(opt.instate(["selected"]))
                        w("confirm_export").invoke()
                        en = list(reports.glob("*-en-*.html"))
                        self.assertEqual(len(en), 1)
                        self.assertEqual(en[0].read_bytes(), GeneratedReport(sample(), language="en").data)
                        self.assertNotIn(b"Technical appendix", en[0].read_bytes())
                        self.assertFalse(opt.winfo_ismapped())
                        self.assertEqual(len(list(reports.iterdir())), 2)
                        print("Appendix: FR explicit, EN simple default, Space/Tab/Enter, consent-before-write, two private NTFS files", flush=True)
                    finally:
                        root.destroy()
