"""Standalone planner: actual engine, ordinary-file admission and native UI."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from qryptpath.offline_planner import PlanningSession, read_selected_file, write_template, build_desktop

class PlannerTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.csv=self.base/"inventory.csv"
        write_template(self.csv)
        self.s=PlanningSession()

    def assess(self):
        return self.s.analyze(self.csv,[60,180],"demo-only",authorized=True)

    def test_real_engine_and_reports(self):
        r=self.assess()
        self.assertEqual(r["inventory_size"],5)
        self.assertEqual(r["counts"]["quantum-vulnerable"],2)
        self.assertEqual(r["critical_path_months"],18)
        self.assertFalse(r["evidence_verified"])
        self.assertFalse(r["migration_authorized"])
        r["counts"]["quantum-vulnerable"]=99
        p=self.base/"report.json"
        self.s.export(p,plaintext_confirmed=True)
        self.assertEqual(json.loads(p.read_text())["counts"]["quantum-vulnerable"],2)
        for lang,heading in [("fr","Plan de migration post-quantique"),("en","Post-quantum migration plan")]:
            h=self.base/(lang+".html")
            self.s.export(h,plaintext_confirmed=True,language=lang)
            self.assertIn(heading,h.read_text(encoding="utf-8"))
        old=p.read_bytes()
        with self.assertRaises(FileExistsError):self.s.export(p,plaintext_confirmed=True)
        self.assertEqual(p.read_bytes(),old)

    def test_explicit_admission_and_failed_analysis_invalidate(self):
        self.assess()
        with self.assertRaises(PermissionError):self.s.analyze(self.csv,[60,180],"demo-only")
        p=self.base/"refused.json"
        with self.assertRaises(ValueError):self.s.export(p,plaintext_confirmed=True)
        self.assertFalse(p.exists())
        self.assess()
        with self.assertRaises(ValueError):self.s.analyze(self.csv,[180,60],"demo-only",authorized=True)
        with self.assertRaises(ValueError):self.s.export(p,plaintext_confirmed=True)
        self.assertFalse(p.exists())
        self.assess()
        with self.assertRaises(PermissionError):self.s.export(p)
        self.assertFalse(p.exists())
        self.s.clear()
        with self.assertRaises(ValueError):self.s.export(p,plaintext_confirmed=True)

    def test_input_validation_and_no_overwrite(self):
        before=self.csv.read_bytes()
        with self.assertRaises(FileExistsError):write_template(self.csv)
        self.assertEqual(self.csv.read_bytes(),before)
        for name,raw in [("empty.json",b'{"tenant":"x","assets":[]}'),("duplicate.json",b'{"tenant":"x","tenant":"y","assets":[]}'),("bad.csv",b'a,b\n1,2\n')]:
            p=self.base/name;p.write_bytes(raw)
            with self.assertRaises(ValueError):
                self.s.analyze(p,[60,180],"x" if p.suffix==".csv" else None,authorized=True)
        with self.assertRaises(ValueError):read_selected_file(self.base)
        p=self.base/"large.csv";p.write_bytes(b"x"*4000001)
        with self.assertRaises(ValueError):read_selected_file(p)
        if os.name=="posix":
            p=self.base/"link.csv";p.symlink_to(self.csv)
            with self.assertRaises(ValueError):read_selected_file(p)

    def test_json_and_scenario(self):
        from qryptpath.msp_pilot import read_inventory
        d=read_inventory(self.csv.read_bytes(),"csv","demo-only")
        for a in d["assets"]:
            if a["id"]=="ca":a["duration_months"]=2
        p=self.base/"scenario.json";p.write_text(json.dumps(d),encoding="utf-8")
        r=self.s.analyze(p,[60,180],authorized=True)
        self.assertEqual(r["critical_path_months"],12)
        gateway=next(a for a in r["analysis"]["assets"] if a["id"]=="gateway")
        self.assertEqual(gateway["margin_months"],[-54,66])

    def test_native_window_and_stale_export(self):
        import tkinter as tk
        root=tk.Tk()
        try:
            app=build_desktop(root)
            root.update()
            app.file.set(str(self.csv));app.tenant.set("demo-only")
            app.analyze_button.invoke()
            self.assertEqual(len(app.tree.get_children()),0)
            self.assertEqual(str(app.export_button.cget("state")),"disabled")
            app.authorized.set(True)
            app.analyze_button.invoke()
            root.update()
            self.assertEqual(len(app.tree.get_children()),5)
            self.assertEqual(str(app.export_button.cget("state")),"normal")
            p=self.base/"gui.html"
            with patch("tkinter.messagebox.askyesno",return_value=True),patch("tkinter.filedialog.asksaveasfilename",return_value=str(p)):
                app.export_button.invoke()
            self.assertTrue(p.is_file())
            stale=self.base/"stale.html"
            def change_during_dialog(**kwargs):
                app.high.set("200")
                return str(stale)
            with patch("tkinter.messagebox.askyesno",return_value=True),patch("tkinter.filedialog.asksaveasfilename",side_effect=change_during_dialog):
                app.export_button.invoke()
            self.assertFalse(stale.exists())
            self.assertEqual(len(app.tree.get_children()),0)
            self.assertEqual(str(app.export_button.cget("state")),"disabled")
            app.reset()
            self.assertFalse(app.authorized.get())
            self.assertEqual(app.file.get(),"")
            print("OFFLINE_PLANNER_NATIVE_OK assets=5 stale_export_refused=true")
        finally:root.destroy()

if __name__=="__main__":
    unittest.main(verbosity=2)
