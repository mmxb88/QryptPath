"""UX03 focus, keyboard, and data-minimization tests; native measurement separate."""
import os
import threading
import time
import unittest
from unittest.mock import patch

from qryptpath.desktop_guided_local_07 import (
    LABEL, STATES, _extra_observations, attach_guided_local,
)
from qryptpath.desktop_review_04 import Grant


def inventory():
    return {
        "schema": "qryptpath-local-crypto-inventory-ux02",
        "summary": dict.fromkeys(STATES, 1),
        "coverage": [
            {"scope": "windows_installed_apps", "status": "observed"},
            {"scope": "windows_runtime_configuration", "status": "unknown"},
        ],
        "observations": [
            {"kind": "application", "scope": "windows_installed_apps",
             "label": "machine_uninstall_entries", "status": "observed", "count": 42},
            {"kind": "loaded_library", "scope": "qryptpath_process_modules",
             "label": "bcrypt.dll", "status": "observed"},
            {"kind": "configuration", "scope": "windows_runtime_configuration",
             "label": "windows_fips_policy", "status": "observed", "value": "disabled"},
            {"kind": "application", "scope": "windows_installed_apps",
             "label": "test-private-app-name", "status": "observed", "count": 58},
        ],
    }


class GuidedExtendedProjection(unittest.TestCase):
    def test_projection_has_only_known_counts_fixed_labels_and_config_enum(self):
        self.assertEqual(_extra_observations(inventory()), (
            ("machine_entries", "", 42), ("acquired_loaded", "bcrypt.dll", None),
            ("fips", "", "disabled"),
        ))
        for locale in LABEL.values():
            self.assertIn("CurrentUser CA", locale["bound"])
            self.assertIn("LocalMachine Root", locale["bound"])
            self.assertIn("FIPS", locale["bound"])
        a = inventory()
        a["observations"][0]["count"] = True
        a["observations"][1]["label"] = r"C:\Users\Private\bcrypt.dll"
        a["observations"][2]["value"] = "policy-compliant"
        self.assertFalse(_extra_observations(a))


@unittest.skipUnless(os.name == "nt" or os.environ.get("DISPLAY"), "requires real Tk display")
class GuidedExtendedKeyboard(unittest.TestCase):
    def test_enter_space_tab_shift_tab_and_escape(self):
        import tkinter as tk

        requested, release = threading.Event(), threading.Event()
        calls = []

        def scan(*, authorized, extended, cancel, progress):
            calls.append((authorized, extended, cancel))
            progress("applications")
            requested.set()
            if not release.wait(timeout=4):
                raise RuntimeError("fixture wait expired")
            return inventory()

        def until(predicate):
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                root.update()
                if predicate():
                    return
                time.sleep(.01)
            self.fail("GUI state timed out")

        def press(widget, key):
            widget.focus_force()
            root.update()
            widget.event_generate(key, when="tail")
            root.update()

        with patch("qryptpath.local_crypto_inventory_ux02.collect_local", scan):
            root = tk.Tk()
            try:
                root.geometry("900x640")
                scope = Grant("alpha", "reviewer", "test")
                frame = attach_guided_local(root, current_grant=lambda: scope, language="en")
                frame.pack(fill="both", expand=True)
                root.update()
                w = frame.nametowidget
                self.assertIn("Shift+Tab", w("help_keys").cget("text"))
                self.assertTrue(w("analyze").instate(["disabled"]))
                self.assertFalse(calls)
                press(w("authorize"), "<Return>")
                self.assertFalse(w("analyze").instate(["disabled"]))
                press(w("analyze"), "<space>")
                until(requested.is_set)
                self.assertEqual(calls[0][:2], (True, True))
                press(w("cancel"), "<Escape>")
                until(calls[0][2].is_set)
                release.set()
                until(lambda: not w("analyze").instate(["disabled"]))
                self.assertTrue(w("report").instate(["disabled"]))
                self.assertEqual(w("result").get("1.0", "end"), "\n")
                release.set()
                press(w("analyze"), "<Return>")
                until(lambda: not w("report").instate(["disabled"]))
                press(w("plan"), "<Tab>")
                self.assertEqual(root.focus_get(), w("report"))
                press(w("report"), "<Shift-Tab>")
                self.assertEqual(root.focus_get(), w("plan"))
                press(w("report"), "<Return>")
                report = w("result").get("1.0", "end")
                for s in ("Machine uninstall entries : 42", "Loaded in QryptPath : bcrypt.dll",
                          "Windows FIPS setting (does not prove compliance) : disabled"):
                    self.assertIn(s, report)
                self.assertNotIn("test-private-app-name", report)
                self.assertEqual(len(calls), 2)
                print("UX03 keyboard: Enter, Space, Tab, Shift+Tab, Escape; extended consent, late-cancel discard and allowlisted report verified", flush=True)
            finally:
                release.set()
                root.destroy()
