"""Native Windows process + Tk controls. Not a human usability study."""
import os
import time
import unittest

from qryptpath.desktop_review_04 import Grant
from qryptpath.desktop_guided_local_07 import attach_guided_local


@unittest.skipUnless(os.name == "nt", "Native Windows lab run only")
class NativeUX02CrossLayer(unittest.TestCase):
    def test_french_scope_analyze_report_at_125_150_and_revocation(self):
        import tkinter as tk

        role = [Grant("scope-a", "reviewer", "lab-only")]
        root = tk.Tk()
        callbacks = []
        try:
            def loop_tick():
                callbacks.append(time.monotonic())
                root.after(20, loop_tick)

            root.after(20, loop_tick)
            scale = float(root.tk.call("tk", "scaling"))
            root.tk.call("tk", "scaling", scale * 1.25)
            root.geometry("1024x768")
            frame = attach_guided_local(root, current_grant=lambda: role[0], language="fr")
            frame.pack(fill="both", expand=True)
            root.update()
            get = frame.nametowidget
            authorize, analyze, report = (get(k) for k in ("authorize", "analyze", "report"))
            self.assertTrue(analyze.instate(["disabled"]))
            self.assertTrue(report.instate(["disabled"]))
            self.assertTrue(authorize.winfo_viewable())
            authorize.focus_force()
            root.update()
            self.assertEqual(root.focus_get(), authorize)
            authorize.invoke()
            self.assertFalse(analyze.instate(["disabled"]))
            analyze.focus_force()
            root.update()
            self.assertEqual(root.focus_get(), analyze)
            start = time.monotonic()
            n0 = len(callbacks)
            analyze.invoke()
            deadline = start + 75
            while report.instate(["disabled"]) and time.monotonic() < deadline:
                root.update()
                time.sleep(.01)
            elapsed = (time.monotonic()-start)*1000
            collection_ticks = callbacks[n0:]
            self.assertFalse(report.instate(["disabled"]), "Native collection did not yield a report")
            report.invoke()
            root.update()
            self.assertGreater(len(get("result").get("1.0", "end").strip()), 80)
            ticks = [start, *collection_ticks]
            if ticks[-1] < start+elapsed/1000:
                ticks.append(start+elapsed/1000)
            max_gap = max((b-a)*1000 for a,b in zip(ticks,ticks[1:])) if len(ticks)>1 else 0
            initial = get("result").get("1.0", "end").strip()
            self.assertNotIn("PRIVATE KEY", initial)
            root.tk.call("tk", "scaling", scale * 1.5)
            root.geometry("900x640")
            root.update()
            for k in ("report", "language", "status", "result"):
                w = get(k)
                self.assertTrue(w.winfo_viewable(), k)
                self.assertLess(w.winfo_rooty(), root.winfo_rooty()+root.winfo_height(), k)
                self.assertLess(w.winfo_rootx(), root.winfo_rootx()+root.winfo_width(), k)
            report.focus_force()
            root.update()
            self.assertEqual(root.focus_get(), report)
            role[0] = Grant("scope-b", "reviewer", "new")
            revoke_deadline = time.monotonic()+3
            while not report.instate(["disabled"]) and time.monotonic() < revoke_deadline:
                root.update()
                time.sleep(.02)
            self.assertTrue(report.instate(["disabled"]))
            self.assertNotIn(initial, get("result").get("1.0", "end"))
            print(f"UX02_CROSS native_ms={elapsed:.1f} event_ticks={len(collection_ticks)} "
                  f"max_event_gap_ms={max_gap:.1f} keyboard_focus=3 resize=1024x768,900x640 "
                  "tk_scale_multipliers=1.25,1.50 revoke_visible_report=cleared", flush=True)
        finally:
            root.destroy()
