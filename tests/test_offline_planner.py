"""Standalone planner: actual engine, ordinary-file admission and native UI."""
import json
import csv
import hashlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from qryptpath.offline_planner import PlanningSession, read_selected_file, write_template, build_desktop, input_guidance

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

    def test_semicolon_excel_input_preserves_source_digest(self):
        original=self.csv.read_bytes()
        out=io.StringIO(newline="")
        csv.writer(out,delimiter=";",lineterminator="\r\n").writerows(csv.reader(io.StringIO(original.decode())))
        raw=out.getvalue().encode("utf-8-sig")
        p=self.base/"excel.csv";p.write_bytes(raw)
        b=self.assess()
        r=self.s.analyze(p,[60,180],"demo-only",authorized=True)
        self.assertEqual(b["analysis"],r["analysis"])
        self.assertEqual(r["source_sha256"],hashlib.sha256(raw).hexdigest())
        self.assertNotEqual(r["source_sha256"],b["source_sha256"])
        # Existing callers must keep the original default comma contract.
        from qryptpath.msp_pilot import assess
        with self.assertRaises(ValueError):assess(raw,"csv",[60,180],"demo-only")

    def test_actionable_input_diagnostics(self):
        raw=self.csv.read_bytes().replace(b",RSA,8,",b",RSA,secret-invalid,")
        p=self.base/"bad-number.csv";p.write_bytes(raw)
        with self.assertRaises(ValueError) as ctx:
            self.s.analyze(p,[60,180],"demo-only",authorized=True)
        msg=input_guidance(ctx.exception)
        self.assertIn("Ligne 2",msg)
        self.assertIn("duration_months",msg)
        self.assertNotIn("secret-invalid",msg)
        self.assertIn("cycle",input_guidance(ValueError("cyclic dependency; manual review required")))
        self.assertNotIn("private-data",input_guidance(ValueError("private-data")))
        self.assertIn("UTF-8",input_guidance(UnicodeDecodeError("utf-8",b"\\xff",0,1,"invalid")))
        self.assertIn("En-têtes",input_guidance(ValueError("invalid CSV columns")))
        with self.assertRaises(ValueError):self.s.export(self.base/"refused.html",plaintext_confirmed=True)

    def test_editor_transaction_and_save(self):
        from qryptpath.offline_inventory_editor import InventoryEditor
        e=InventoryEditor()
        with self.assertRaises(PermissionError):e.load(self.csv,"demo-only")
        e.load(self.csv,"demo-only",authorized=True)
        original=e.snapshot()
        with self.assertRaises(ValueError):e.remove("ca")
        self.assertEqual(e.snapshot(),original)
        row=next(a for a in original["assets"] if a["id"]=="ca")
        row["depends_on"]=["gateway"]
        with self.assertRaises(ValueError):e.put(row,"ca")
        self.assertEqual(e.snapshot()["assets"][0]["depends_on"],[])
        row["depends_on"]=[];row["duration_months"]=2
        e.put(row,"ca")
        row["duration_months"]=99
        p=self.base/"edited.json"
        with self.assertRaises(PermissionError):e.save(p)
        e.save(p,plaintext_confirmed=True)
        with self.assertRaises(FileExistsError):e.save(p,plaintext_confirmed=True)
        r=self.s.analyze(p,[60,180],authorized=True)
        self.assertEqual(r["critical_path_months"],12)
        self.assertEqual(self.assess()["critical_path_months"],18)

    def test_editor_native_roundtrip(self):
        import tkinter as tk
        root=tk.Tk()
        try:
            app=build_desktop(root)
            app.editor_button.invoke()
            root.update()
            editor=app.editor
            editor.example()
            self.assertEqual(len(editor.tree.get_children()),5)
            editor.tree.selection_set("ca")
            editor.select()
            editor.vars["duration_months"].set("2")
            editor.apply_button.invoke()
            p=self.base/"edited-native.json"
            with patch("tkinter.messagebox.askyesno",return_value=True),patch("tkinter.filedialog.asksaveasfilename",return_value=str(p)):
                editor.save_button.invoke()
            self.assertTrue(p.is_file())
            self.assertEqual(app.file.get(),str(p))
            self.assertFalse(app.authorized.get())
            editor.close()
            root.update()
            self.assertIsNone(app.editor_window)
            app.authorized.set(True)
            app.analyze_button.invoke()
            self.assertEqual(len(app.tree.get_children()),5)
            self.assertIn("12 mois",app.summary.get())
            print("OFFLINE_EDITOR_NATIVE_OK edited_assets=5 original_preserved=true fresh_authorization=true")
        finally:root.destroy()

    def test_hypothetical_comparison_preserves_input_and_scope(self):
        self.assess()
        raw=self.csv.read_bytes()
        r=self.s.compare("ca",2)
        self.assertEqual((r["before_critical_path"],r["after_critical_path"]),(18,12))
        self.assertEqual(r["source_sha256"],hashlib.sha256(raw).hexdigest())
        self.assertFalse(r["evidence_verified"])
        self.assertFalse(r["migration_authorized"])
        row=next(a for a in r["rows"] if a["id"]=="gateway")
        self.assertEqual((row["before_finish"],row["after_finish"],row["delta_months"]),(12,6,-6))
        self.assertEqual((row["before_margin"],row["after_margin"]),([-48,72],[-54,66]))
        self.assertEqual(self.csv.read_bytes(),raw)
        with self.assertRaises(ValueError):self.s.compare("absent",2)
        with self.assertRaises(ValueError):self.s.compare("ca",1201)
        # Compare the analyzed snapshot, not a later disk revision.
        self.csv.write_bytes(raw.replace(b",RSA,8,",b",RSA,4,"))
        self.assertEqual(self.s.compare("ca",2),r)
        self.s.clear()
        with self.assertRaises(ValueError):self.s.compare("ca",2)

    def test_comparator_native_roundtrip_and_stale_export(self):
        import tkinter as tk
        root=tk.Tk()
        try:
            app=build_desktop(root)
            app.file.set(str(self.csv));app.tenant.set("demo-only");app.authorized.set(True)
            app.analyze_button.invoke()
            app.compare_button.invoke()
            root.update()
            c=app.comparator
            c.asset.set("ca");c.duration.set("2");c.run_button.invoke()
            self.assertEqual(len(c.tree.get_children()),5)
            self.assertIn("18 → 12",c.summary.get())
            p=self.base/"comparison.json"
            with patch("tkinter.messagebox.askyesno",return_value=True),patch("tkinter.filedialog.asksaveasfilename",return_value=str(p)):
                c.export_button.invoke()
            self.assertEqual(json.loads(p.read_text())["after_critical_path"],12)
            stale=self.base/"stale-comparison.json"
            def change(**kw):
                c.duration.set("3")
                return str(stale)
            with patch("tkinter.messagebox.askyesno",return_value=True),patch("tkinter.filedialog.asksaveasfilename",side_effect=change):
                c.export_button.invoke()
            self.assertFalse(stale.exists())
            self.assertEqual(len(c.tree.get_children()),0)
            app.comparison_window.destroy()
            root.update()
            self.assertIsNone(app.comparison_window)
            app.reset()
            self.assertEqual(str(app.compare_button.cget("state")),"disabled")
            print("OFFLINE_SCENARIO_NATIVE_OK baseline=18 alternative=12 stale_export_refused=true")
        finally:root.destroy()

    def test_editor_unsaved_fields_are_protected(self):
        import tkinter as tk
        root=tk.Tk()
        try:
            app=build_desktop(root);app.open_editor()
            e=app.editor;e.example()
            e.tree.selection_set("ca");e.select()
            e.vars["duration_months"].set("2")
            self.assertTrue(e.form_changed())
            with patch("tkinter.messagebox.askyesno",return_value=False):
                e.new();e.close()
                self.assertEqual(e.vars["duration_months"].get(),"2")
                self.assertIsNotNone(app.editor_window)
            e.save()
            self.assertIsNone(e.saved_path)
            self.assertIn("Validez",e.status.get())
            e.apply()
            self.assertFalse(e.form_changed())
            with patch("tkinter.messagebox.askyesno",return_value=True):e.close()
            self.assertIsNone(app.editor_window)
        finally:root.destroy()

    def test_encrypted_project_roundtrip_and_authentication(self):
        from qryptpath.offline_project import MAGIC
        password="synthetic passphrase for project"
        r=self.assess()
        original=self.csv.read_bytes()
        a=self.base/"one.qpp";b=self.base/"two.qpp"
        self.s.save_project(a,password);self.s.save_project(b,password)
        envelope=a.read_bytes()
        self.assertTrue(envelope.startswith(MAGIC))
        self.assertNotEqual(envelope,b.read_bytes())
        self.assertNotIn(b"synthetic-ca",envelope)
        self.assertNotIn(original,envelope)
        with self.assertRaises(FileExistsError):self.s.save_project(a,password)
        self.assertEqual(a.read_bytes(),envelope)
        self.s.clear()
        with self.assertRaises(PermissionError):self.s.open_project(a,password)
        self.assertEqual(self.s.open_project(a,password,authorized=True),r)
        self.assertEqual(self.s.compare("ca",2)["after_critical_path"],12)
        with self.assertRaises((PermissionError,ValueError)):self.s.open_project(a,"incorrect synthetic passphrase",authorized=True)
        with self.assertRaises(ValueError):self.s.comparison_assets()
        altered=self.base/"altered.qpp"
        altered.write_bytes(envelope[:-1]+bytes([envelope[-1]^1]))
        with self.assertRaises((PermissionError,ValueError)):self.s.open_project(altered,password,authorized=True)
        with self.assertRaises(ValueError):self.s.save_project(self.base/"refused.qpp",password)
        self.assertEqual(self.csv.read_bytes(),original)

    def test_project_native_reopen(self):
        import tkinter as tk
        root=tk.Tk()
        try:
            app=build_desktop(root)
            app.file.set(str(self.csv));app.tenant.set("demo-only");app.authorized.set(True)
            app.analyze_button.invoke()
            p=self.base/"native.qpp"
            password="synthetic native project password"
            with patch("tkinter.filedialog.asksaveasfilename",return_value=str(p)),patch("tkinter.simpledialog.askstring",side_effect=[password,password]):
                app.save_project_button.invoke()
            self.assertTrue(p.is_file())
            app.reset()
            with patch("tkinter.filedialog.askopenfilename",return_value=str(p)),patch("tkinter.messagebox.askyesno",return_value=True),patch("tkinter.simpledialog.askstring",return_value=password):
                app.open_project()
            self.assertEqual(len(app.tree.get_children()),5)
            self.assertTrue(app.authorized.get())
            self.assertEqual(str(app.compare_button.cget("state")),"normal")
            app.high.set("200")
            self.assertEqual(len(app.tree.get_children()),0)
            self.assertEqual(str(app.save_project_button.cget("state")),"disabled")
            print("OFFLINE_PROJECT_NATIVE_OK encrypted_roundtrip=true stale_state_cleared=true")
        finally:root.destroy()

    def test_lock_revokes_editor_during_save_dialog(self):
        import tkinter as tk
        root=tk.Tk()
        try:
            app=build_desktop(root)
            app.open_editor();e=app.editor;e.example()
            p=self.base/"late-editor.json"
            def expire(**kw):
                app.last_activity-=301
                app.tick()
                return str(p)
            with patch("tkinter.messagebox.askyesno",return_value=True),patch("tkinter.filedialog.asksaveasfilename",side_effect=expire):
                e.save()
            self.assertFalse(p.exists())
            self.assertTrue(e.revoked)
            self.assertEqual(e.model.snapshot()["assets"],[])
            self.assertIsNone(app.editor_window)
            self.assertFalse(app.authorized.get())
            self.assertIn("verrouillée",app.status.get())
        finally:root.destroy()

    def test_lock_revokes_comparator_during_export(self):
        import tkinter as tk
        root=tk.Tk()
        try:
            app=build_desktop(root)
            app.file.set(str(self.csv));app.tenant.set("demo-only");app.authorized.set(True)
            app.analyze_button.invoke();app.open_comparator()
            c=app.comparator;c.asset.set("ca");c.duration.set("2");c.calculate()
            p=self.base/"late-comparison.json"
            def expire(**kw):
                app.lock()
                return str(p)
            with patch("tkinter.messagebox.askyesno",return_value=True),patch("tkinter.filedialog.asksaveasfilename",side_effect=expire):
                c.export()
            self.assertFalse(p.exists())
            self.assertTrue(c.revoked)
            self.assertIsNone(c.result)
            self.assertEqual(c.snapshot,{})
            self.assertEqual(len(app.tree.get_children()),0)
            self.assertEqual(app.file.get(),"")
            self.assertFalse(app.authorized.get())
            self.assertEqual(str(app.save_project_button.cget("state")),"disabled")
            with self.assertRaises(ValueError):app.session.comparison_assets()
            print("OFFLINE_LOCK_REVOCATION_OK stale_editor_export_refused=true stale_comparison_export_refused=true")
        finally:root.destroy()

    def test_dashboard_filters_and_lock(self):
        import tkinter as tk
        root=tk.Tk()
        try:
            app=build_desktop(root)
            app.file.set(str(self.csv));app.tenant.set("demo-only");app.authorized.set(True)
            app.analyze_button.invoke();root.update()
            self.assertEqual(app.metrics["size"].get(),"5")
            self.assertEqual(app.metrics["quantum-vulnerable"].get(),"2")
            self.assertEqual(app.metrics["critical_path"].get(),"18")
            self.assertIn("demo-only",app.scope.get())
            self.assertEqual(len(app.distribution.find_all()),4)
            app.class_filter.set("Vulnérable au quantique")
            self.assertEqual(len(app.tree.get_children()),2)
            app.search.set("ECDH")
            self.assertEqual(len(app.tree.get_children()),1)
            self.assertEqual(app.visible_count.get(),"1 / 5 actifs affichés")
            p=self.base/"full-report.json"
            app.session.export(p,plaintext_confirmed=True)
            self.assertEqual(json.loads(p.read_text())["inventory_size"],5)
            app.lock()
            self.assertIsNone(app.dashboard_data)
            self.assertEqual(app.metrics["size"].get(),"—")
            self.assertEqual(app.search.get(),"")
            self.assertEqual(app.class_filter.get(),"Toutes les classifications")
            self.assertEqual(len(app.distribution.find_all()),0)
            self.assertEqual(len(app.tree.get_children()),0)
            self.assertNotIn("demo-only",app.scope.get())
            print("OFFLINE_DASHBOARD_NATIVE_OK full_inventory=5 filtered=1 full_export=5 lock_cleared=true")
        finally:root.destroy()

    def test_timeline_dependency_bounds(self):
        self.assess()
        d=self.s.timeline()
        self.assertEqual(d["critical_path"],18)
        rows={r["id"]:r for r in d["rows"]}
        for k,start,end in (("ca",0,8),("gateway",8,12),("legacy-vpn",12,18)):
            self.assertEqual((rows[k]["start"],rows[k]["finish"],rows[k]["float_months"]),(start,end,0))
        self.assertEqual(rows["storage"]["float_months"],18)
        self.assertEqual(rows["lab-kem"]["duration"],0)
        self.assertEqual(rows["gateway"]["dependencies"],["ca"])
        self.s.clear()
        with self.assertRaises(ValueError):self.s.timeline()

    def test_timeline_native_filters_and_lock(self):
        import tkinter as tk
        root=tk.Tk()
        try:
            app=build_desktop(root)
            app.file.set(str(self.csv));app.tenant.set("demo-only");app.authorized.set(True)
            app.analyze_button.invoke();app.timeline_button.invoke();root.update()
            v=app.timeline_view
            self.assertIsNotNone(v)
            self.assertEqual(len(v.visible),5)
            v.critical.set(True)
            self.assertEqual(len(v.visible),3)
            v.query.set("gateway")
            self.assertEqual({r["id"] for r in v.visible},{"gateway","legacy-vpn"})
            v.select(v.visible[0])
            self.assertIn("Dépendances",v.detail.get())
            app.lock()
            self.assertTrue(v.revoked)
            self.assertIsNone(v.data)
            self.assertEqual(v.visible,[])
            self.assertIsNone(app.timeline_window)
            self.assertEqual(str(app.timeline_button.cget("state")),"disabled")
            print("OFFLINE_TIMELINE_NATIVE_OK dependency_bound=18 critical_rows=3 lock_revoked=true")
        finally:root.destroy()

    def test_dashboard_safety_footer_at_compact_resolution(self):
        import tkinter as tk
        root=tk.Tk()
        try:
            app=build_desktop(root)
            root.geometry("1024x740+0+0")
            app.file.set(str(self.csv));app.tenant.set("demo-only");app.authorized.set(True)
            app.analyze_button.invoke()
            root.update()
            for widget in (app.warning_label,app.status_label,app.tree):
                self.assertTrue(widget.winfo_ismapped())
                self.assertGreater(widget.winfo_height(),15)
                self.assertGreaterEqual(widget.winfo_rooty(),root.winfo_rooty())
                self.assertLessEqual(widget.winfo_rooty()+widget.winfo_height(),root.winfo_rooty()+root.winfo_height())
            self.assertIn("en clair",app.warning_label.cget("text"))
            self.assertEqual(len(app.tree.get_children()),5)
            print("OFFLINE_COMPACT_LAYOUT_OK safety_footer_visible=true")
        finally:root.destroy()

    def test_windows_acquisition_draft_and_scope(self):
        from qryptpath.offline_acquisition import CertificateAcquisition
        fp="a"*64
        def collector(location,store,*,authorized):
            self.assertTrue(authorized)
            return json.dumps(dict(schema="qryptpath-windows-certificates-2",location=location,store=store,total=1,
                rows=[dict(sha256=fp,public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11")])).encode()
        model=CertificateAcquisition(collector)
        with self.assertRaises(PermissionError):model.collect("CurrentUser","My")
        r=model.collect("CurrentUser","My",authorized=True)
        self.assertFalse(r["migration_authorized"])
        self.assertIsNone(r["rows"][0]["duration_months"])
        d=model.draft(fp,"signature")
        self.assertEqual(d["algorithm"],"RSA")
        self.assertEqual(d["duration_months"],"")
        self.assertEqual(d["criticality"],"")
        self.assertEqual(d["evidence"],"cert-"+fp+"-key")
        p=self.base/"observations.json"
        with self.assertRaises(PermissionError):model.export(p)
        model.export(p,plaintext_confirmed=True)
        self.assertEqual(json.loads(p.read_text())["coverage"],"unknown")
        with self.assertRaises(FileExistsError):model.export(p,plaintext_confirmed=True)
        model.clear()
        with self.assertRaises(ValueError):model.draft(fp,"signature")

    def test_windows_acquisition_native_editor_roundtrip(self):
        import tkinter as tk
        import time
        root=tk.Tk()
        fp="b"*64
        def collector(location,store,*,authorized):
            return json.dumps(dict(schema="qryptpath-windows-certificates-2",location=location,store=store,total=1,
                rows=[dict(sha256=fp,public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11")])).encode()
        try:
            app=build_desktop(root);app.open_editor()
            e=app.editor;e.open_acquisition(collector)
            a=e.acquisition
            a.collect_button.invoke()
            self.assertIsNone(a.pending)
            a.consent.set(True);a.collect_button.invoke()
            deadline=time.monotonic()+5
            while a.pending is not None and time.monotonic()<deadline:
                root.update();time.sleep(.02)
            self.assertEqual(len(a.tree.get_children()),1)
            a.tree.selection_set(fp);a.role.set("signature");a.draft_button.invoke()
            self.assertIsNone(e.acquisition_window)
            self.assertEqual(e.vars["algorithm"].get(),"RSA")
            e.apply()
            self.assertEqual(e.model.snapshot()["assets"],[])
            e.vars["duration_months"].set("4");e.vars["criticality"].set("5")
            e.apply()
            self.assertEqual(len(e.model.snapshot()["assets"]),1)
            self.assertEqual(e.model.snapshot()["assets"][0]["duration_months"],4)
            e.open_acquisition(collector);a=e.acquisition
            a.consent.set(True);a.collect()
            app.lock()
            self.assertTrue(a.revoked)
            self.assertIsNone(a.pending)
            self.assertIsNone(a.model.report)
            self.assertIsNone(app.editor_window)
            print("OFFLINE_ACQUISITION_NATIVE_OK draft_requires_manual_assumptions=true lock_revoked=true")
        finally:root.destroy()

    def test_tls_acquisition_real_loopback(self):
        import ssl
        import ipaddress
        from datetime import datetime,timedelta,timezone
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes,serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        from msp_tls_discovery_lab import LoopbackTLS
        from qryptpath.offline_tls_acquisition import TLSAcquisition
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"QryptPath synthetic loopback")])
        now=datetime.now(timezone.utc)
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
              .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=1))
              .not_valid_after(now+timedelta(days=1))
              .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
              .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),critical=False)
              .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=True,
                data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=False,decipher_only=False),critical=True)
              .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),critical=False)
              .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),critical=False)
              .sign(key,hashes.SHA256()))
        cp=self.base/"loopback.pem";kp=self.base/"loopback-key.pem"
        cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        kp.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        m=TLSAcquisition()
        with patch("qryptpath.msp_tls_discovery.socket.create_connection") as connect:
            with self.assertRaises(PermissionError):m.collect("127.0.0.1",443)
            connect.assert_not_called()
        with LoopbackTLS(cp,kp) as server:
            r=m.collect("127.0.0.1",server.port,authorized=True,cafile=cp)
        self.assertTrue(server.handshake_completed,server.error)
        self.assertEqual(server.received,b"",server.error)
        self.assertTrue(r["certificate_hostname_verified"])
        self.assertEqual(r["certificate_sha256"],cert.fingerprint(hashes.SHA256()).hex())
        self.assertEqual(r["pqc_status"],"unknown")
        self.assertFalse(r["migration_authorized"])
        d=m.draft()
        self.assertEqual(d["duration_months"],"")
        self.assertEqual(d["criticality"],"")
        self.assertNotIn("127.0.0.1",json.dumps(d))
        p=self.base/"tls-observation.json"
        m.export(p,plaintext_confirmed=True)
        with self.assertRaises(FileExistsError):m.export(p,plaintext_confirmed=True)
        from qryptpath.offline_observation_register import ObservationRegister,encode
        register=ObservationRegister("lab")
        register.add("machine-a",p.read_bytes(),authorized=True)
        batch=dict(schema="qryptpath-tls-list-observations-1",requested=2,attempted=2,completed=2,complete=True,
                   migration_authorized=False,coverage="explicit-list-only",rows=[
                       dict(host=r["host"],port=r["port"],status="observed",observation=r,draft=d),
                       dict(host="unavailable.test",port=443,status="refused",observation=None,draft=None)])
        register.add("machine-a",encode(batch),authorized=True)
        rows=register.snapshot()["rows"]
        self.assertEqual(len(rows),2)
        self.assertEqual({x["kind"] for x in rows},{"tls","tls-refused"})
        self.assertEqual(len(next(x for x in rows if x["kind"]=="tls")["sources"]),2)
        batch["rows"][0]["draft"]["duration_months"]="12"
        with self.assertRaises(ValueError):register.add("machine-a",encode(batch),authorized=True)
        with LoopbackTLS(cp,kp) as server:
            with self.assertRaises(ssl.SSLCertVerificationError):
                m.collect("127.0.0.1",server.port,authorized=True)
        with self.assertRaises(ValueError):m.draft()
        with LoopbackTLS(cp,kp) as server:
            with self.assertRaises(ssl.SSLCertVerificationError):
                m.collect("localhost",server.port,authorized=True,cafile=cp)
        print("OFFLINE_TLS_REAL_LOOPBACK_OK protocol="+r["protocol"]+" group="+r["negotiated_key_exchange"]+" app_payload_bytes=0 untrusted_refused=true hostname_refused=true")

    def test_tls_native_draft_and_scope(self):
        import tkinter as tk
        import time
        from datetime import datetime,timezone
        root=tk.Tk()
        calls=[]
        def collector(host,port,*,authorized):
            calls.append((host,port,authorized))
            return dict(schema="qryptpath-msp-tls-observation-1",host=host,port=port,observed_at=datetime.now(timezone.utc).isoformat(),
                        protocol="TLSv1.3",cipher_suite="TLS_AES_256_GCM_SHA384",certificate_sha256="a"*64,
                        trust_profile="runtime-default-trust",certificate_hostname_verified=True,handshake_completed=True,
                        negotiated_key_exchange="X25519",server_handshake_signature="not-observed",key_exchange_classification="classical-group-observed",
                        pqc_status="unknown",migration_authorized=False,coverage="one-successful-handshake-only")
        def wait(a):
            deadline=time.monotonic()+5
            while a.pending is not None and time.monotonic()<deadline:
                root.update();time.sleep(.02)
            self.assertIsNone(a.pending)
        try:
            app=build_desktop(root);app.open_editor()
            e=app.editor;e.open_tls(collector)
            a=e.acquisition;a.host.set("example.test")
            a.collect_button.invoke()
            self.assertEqual(calls,[])
            a.consent.set(True);a.collect_button.invoke();wait(a)
            self.assertEqual(calls,[("example.test",443,True)])
            self.assertEqual(len(a.tree.get_children()),9)
            a.host.set("other.test")
            self.assertFalse(a.consent.get())
            self.assertIsNone(a.model.report)
            self.assertEqual(len(a.tree.get_children()),0)
            a.consent.set(True);a.collect_button.invoke();wait(a)
            a.draft_button.invoke()
            self.assertIsNone(e.acquisition_window)
            self.assertEqual(e.vars["algorithm"].get(),"X25519")
            e.apply();self.assertEqual(e.model.snapshot()["assets"],[])
            e.vars["duration_months"].set("6");e.vars["criticality"].set("4");e.apply()
            self.assertEqual(len(e.model.snapshot()["assets"]),1)
            e.open_tls(collector);a=e.acquisition
            a.host.set("example.test");a.consent.set(True);a.collect()
            app.lock()
            self.assertTrue(a.revoked)
            self.assertIsNone(a.pending)
            self.assertIsNone(a.model.report)
            print("OFFLINE_TLS_GUI_OK explicit_consent=true scope_invalidated=true manual_draft=true lock_revoked=true")
        finally:root.destroy()

    def test_tls_batch_scope_and_cancellation(self):
        from qryptpath.offline_tls_batch import parse_endpoints,acquire_list
        import threading
        endpoints=parse_endpoints(b"host;port\nAlpha.test;443\nbeta.test;8443\n")
        self.assertEqual(endpoints,(("alpha.test",443),("beta.test",8443)))
        for raw in (b"host,port\na.test,443\nA.TEST,443\n",b"host,port\n192.168.1.0/24,443\n",
                    b"host,port\n*.test,443\n",b"host,port\na.test,0\n",b"host,port\n"):
            with self.assertRaises(ValueError):parse_endpoints(raw)
        with self.assertRaises(ValueError):parse_endpoints(("host,port\n"+"".join(f"h{i}.test,443\n" for i in range(33))).encode())
        calls=[]
        def collector(host,port,*,authorized):
            calls.append((host,port,authorized))
            raise OSError("synthetic failure")
        with self.assertRaises(PermissionError):acquire_list(endpoints,collector=collector)
        self.assertEqual(calls,[])
        r=acquire_list(endpoints,authorized=True,collector=collector)
        self.assertTrue(r["complete"])
        self.assertEqual(r["attempted"],2)
        self.assertEqual([x["status"] for x in r["rows"]],["refused","refused"])
        self.assertEqual(calls,[("alpha.test",443,True),("beta.test",8443,True)])
        stop=threading.Event();calls.clear()
        def cancel(host,port,*,authorized):
            calls.append(host);stop.set();raise OSError("synthetic stop")
        r=acquire_list(endpoints,authorized=True,collector=cancel,stop=stop)
        self.assertFalse(r["complete"]);self.assertEqual(r["attempted"],1)
        self.assertEqual(r["completed"],0);self.assertEqual(calls,["alpha.test"])

    def test_tls_batch_native_review(self):
        import tkinter as tk
        import time
        from datetime import datetime,timezone
        root=tk.Tk()
        calls=[]
        def collector(host,port,*,authorized):
            calls.append((host,port))
            if host=="bad.test":raise OSError("synthetic refusal")
            return dict(schema="qryptpath-msp-tls-observation-1",host=host,port=port,observed_at=datetime.now(timezone.utc).isoformat(),
                        protocol="TLSv1.3",cipher_suite="TLS_AES_256_GCM_SHA384",certificate_sha256="a"*64,
                        trust_profile="runtime-default-trust",certificate_hostname_verified=True,handshake_completed=True,
                        negotiated_key_exchange="X25519",server_handshake_signature="not-observed",key_exchange_classification="classical-group-observed",
                        pqc_status="unknown",migration_authorized=False,coverage="one-successful-handshake-only")
        try:
            app=build_desktop(root);app.open_editor();e=app.editor;e.open_batch(collector)
            a=e.acquisition
            p=self.base/"endpoints.csv";p.write_text("host,port\na.test,443\nb.test,443\nbad.test,443\n")
            with patch("tkinter.filedialog.askopenfilename",return_value=str(p)):a.load()
            self.assertEqual(len(a.tree.get_children()),3)
            a.start();self.assertEqual(calls,[])
            a.consent.set(True);a.start()
            deadline=time.monotonic()+5
            while a.pending is not None and time.monotonic()<deadline:
                root.update();time.sleep(.02)
            self.assertIsNotNone(a.report)
            self.assertEqual([r["status"] for r in a.report["rows"]],["observed","observed","refused"])
            for i in (0,1):
                a.tree.selection_set(str(i));root.update();a.selection_changed()
                a.apply_review()
                self.assertEqual(len(e.model.snapshot()["assets"]),i)
                a.duration.set("4");a.criticality.set("3");a.apply_review()
                self.assertEqual(len(e.model.snapshot()["assets"]),i+1)
                a.apply_review()
                self.assertEqual(len(e.model.snapshot()["assets"]),i+1)
            self.assertEqual(len(calls),3)
            out=self.base/"batch-evidence.json"
            with patch("tkinter.messagebox.askyesno",return_value=True),patch("tkinter.filedialog.asksaveasfilename",return_value=str(out)):a.export()
            self.assertEqual(json.loads(out.read_text())["completed"],3)
            app.lock();self.assertTrue(a.revoked);self.assertIsNone(a.report)
            self.assertEqual(a.endpoints,());self.assertEqual(e.model.snapshot()["assets"],[])
            print("OFFLINE_TLS_BATCH_NATIVE_OK observed=2 refused=1 reviewed=2 no_repeat_connections=true lock_revoked=true")
        finally:root.destroy()

    def test_public_certificate_bundle_and_import(self):
        from datetime import datetime,timedelta,timezone
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes,serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        from qryptpath.offline_public_certificates import collect_file,parse_snapshot,PublicCertificateAcquisition,main
        key=ec.generate_private_key(ec.SECP256R1())
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"synthetic-public-cert")])
        now=datetime.now(timezone.utc)
        cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1)).sign(key,hashes.SHA256())
        pem=cert.public_bytes(serialization.Encoding.PEM)
        p=self.base/"public.pem";p.write_bytes(pem+pem)
        with self.assertRaises(PermissionError):collect_file(p)
        d=collect_file(p,authorized=True)
        self.assertEqual(d["total"],1)
        self.assertEqual(d["rows"][0]["sha256"],cert.fingerprint(hashes.SHA256()).hex())
        self.assertEqual(d["rows"][0]["public_key_oid"],"1.2.840.10045.2.1")
        self.assertNotIn("synthetic-public-cert",json.dumps(d))
        der=self.base/"public.der";der.write_bytes(cert.public_bytes(serialization.Encoding.DER))
        self.assertEqual(collect_file(der,authorized=True),d)
        mixed=self.base/"mixed.pem";mixed.write_bytes(pem+key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        with self.assertRaises(ValueError):collect_file(mixed,authorized=True)
        out=self.base/"snapshot.json"
        self.assertEqual(main([str(p),"--authorized","--output",str(out)]),0)
        self.assertEqual(main([str(p),"--authorized","--output",str(out)]),2)
        m=PublicCertificateAcquisition();r=m.load(out,authorized=True)
        self.assertFalse(r["evidence_verified"]);self.assertFalse(r["migration_authorized"])
        fields=m.draft(d["rows"][0]["sha256"],"signature")
        self.assertEqual(fields["algorithm"],"ECDSA")
        self.assertEqual(fields["duration_months"],"")
        self.assertEqual(fields["criticality"],"")
        d["rows"].append(d["rows"][0]);d["total"]=2
        with self.assertRaises(ValueError):parse_snapshot(json.dumps(d).encode())
        m.clear()
        with self.assertRaises(ValueError):m.draft(fields["id"][5:],"signature")
        print("OFFLINE_PUBLIC_CERT_OK deduplicated=true private_key_bundle_refused=true metadata_only=true")

    def test_public_certificate_import_native(self):
        import tkinter as tk
        from qryptpath.offline_public_certificates import SCHEMA
        root=tk.Tk();fp="c"*64
        p=self.base/"public-snapshot.json"
        p.write_text(json.dumps(dict(schema=SCHEMA,total=1,rows=[dict(sha256=fp,public_key_oid="1.2.840.10045.2.1",signature_oid="1.2.840.10045.4.3.2")])))
        try:
            app=build_desktop(root);app.open_editor()
            e=app.editor;e.public_cert_button.invoke();a=e.acquisition
            with patch("tkinter.filedialog.askopenfilename",return_value=str(p)):a.choose()
            a.collect()
            self.assertIsNone(a.model.report)
            a.consent.set(True);a.collect_button.invoke()
            self.assertEqual(len(a.tree.get_children()),1)
            a.tree.selection_set(fp);a.role.set("signature");a.draft_button.invoke()
            self.assertIsNone(e.acquisition_window)
            self.assertEqual(e.vars["algorithm"].get(),"ECDSA")
            e.apply();self.assertEqual(e.model.snapshot()["assets"],[])
            e.vars["duration_months"].set("5");e.vars["criticality"].set("4");e.apply()
            self.assertEqual(len(e.model.snapshot()["assets"]),1)
            e.public_cert_button.invoke();a=e.acquisition
            with patch("tkinter.filedialog.askopenfilename",return_value=str(p)):a.choose()
            a.consent.set(True);a.collect()
            app.lock();self.assertTrue(a.revoked);self.assertIsNone(a.model.report)
            self.assertIsNone(a.path)
            print("OFFLINE_PUBLIC_CERT_GUI_OK explicit_consent=true manual_review=true lock_revoked=true")
        finally:root.destroy()

    def test_crypto_component_inventory(self):
        from qryptpath.offline_crypto_components import debian_inventory,python_inventory,parse_snapshot,main
        from importlib.metadata import version
        raw=(b"Package: libssl3t64\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.2-1ubuntu1.20\n\n"
             b"Package: openssl\nStatus: deinstall ok config-files\nArchitecture: amd64\nVersion: 3.0.2\n\n"
             b"Package: libgnutls30t64\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.8.3-1\n\n"
             b"Package: unrelated\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n")
        with self.assertRaises(PermissionError):debian_inventory(raw)
        with self.assertRaises(PermissionError):python_inventory()
        d=debian_inventory(raw,authorized=True)
        self.assertEqual(d["total"],2)
        self.assertEqual({r["name"] for r in d["rows"]},{"libssl3t64","libgnutls30t64"})
        r=parse_snapshot(json.dumps(d).encode())
        self.assertFalse(r["usage_verified"]);self.assertFalse(r["vulnerability_assessed"])
        self.assertFalse(r["migration_authorized"])
        self.assertFalse(r["evidence_verified"])
        d["rows"].append(d["rows"][0]);d["total"]+=1
        with self.assertRaises(ValueError):parse_snapshot(json.dumps(d).encode())
        p=python_inventory(authorized=True)
        self.assertTrue(any(x["name"]=="cryptography" and x["version"]==version("cryptography") for x in p["rows"]))
        inp=self.base/"status";inp.write_bytes(raw)
        out=self.base/"components.json"
        self.assertEqual(main(["--dpkg-status",str(inp),"--authorized","--output",str(out)]),0)
        self.assertEqual(main(["--dpkg-status",str(inp),"--authorized","--output",str(out)]),2)
        self.assertEqual(parse_snapshot(out.read_bytes())["total"],2)
        self.assertEqual(inp.read_bytes(),raw)
        print("OFFLINE_COMPONENTS_OK real_python_metadata=true installed_only=true no_usage_claim=true")

    def test_crypto_component_inventory_native(self):
        import tkinter as tk
        from qryptpath.offline_crypto_components import SCHEMA
        root=tk.Tk()
        p=self.base/"components.json"
        p.write_text(json.dumps(dict(schema=SCHEMA,total=1,rows=[dict(source="debian-dpkg",name="openssl",version="3.0.2",architecture="amd64")])))
        try:
            app=build_desktop(root);app.open_editor()
            e=app.editor;e.components_button.invoke();a=e.acquisition
            with patch("tkinter.filedialog.askopenfilename",return_value=str(p)) as choose:
                a.load();choose.assert_not_called()
                a.consent.set(True);a.load()
            self.assertEqual(len(a.tree.get_children()),1)
            self.assertEqual(e.model.snapshot()["assets"],[])
            out=self.base/"export-components.json"
            with patch("tkinter.messagebox.askyesno",return_value=True),patch("tkinter.filedialog.asksaveasfilename",return_value=str(out)):
                a.export()
            self.assertEqual(json.loads(out.read_text())["total"],1)
            a.consent.set(False)
            self.assertIsNone(a.report)
            self.assertEqual(len(a.tree.get_children()),0)
            a.consent.set(True)
            with patch("tkinter.filedialog.askopenfilename",return_value=str(p)):a.load()
            app.lock()
            self.assertTrue(a.revoked);self.assertIsNone(a.report)
            print("OFFLINE_COMPONENTS_GUI_OK explicit_consent=true separate_from_assets=true lock_revoked=true")
        finally:root.destroy()

    def test_manifest_extended_scope(self):
        from qryptpath.offline_collection import parse_manifest,collect_manifest
        from qryptpath.offline_tls_batch import acquire_list
        from qryptpath.offline_observation_register import encode
        p=self.base/"selected-rpm.tsv"
        p.write_bytes(b"openssl-libs\t1:3.2.2-8.el9\tx86_64\n")
        base=dict(schema="qryptpath-local-collection-1",tenant="lab",machine="collector-a")
        ep=dict(host="example.test",port=443)
        task=dict(kind="tls-endpoints",endpoints=[ep])
        raw=encode(dict(base,tasks=[dict(kind="rpm-tsv",path=str(p.resolve())),task]))
        calls=[]
        def refused(host,port,*,authorized):
            calls.append((host,port,authorized))
            raise OSError("synthetic refusal")
        def acquire(endpoints,*,authorized):
            return acquire_list(endpoints,authorized=authorized,collector=refused)
        with patch("qryptpath.offline_collection.acquire_list",side_effect=acquire):
            with self.assertRaises(PermissionError):collect_manifest(raw)
            self.assertEqual(calls,[])
            result=collect_manifest(raw,authorized=True)
        self.assertEqual(calls,[("example.test",443,True)])
        self.assertEqual({r["kind"] for r in result.snapshot()["rows"]},{"component","tls-refused"})
        for bad in ([task,task],[dict(kind="tls-endpoints",endpoints=[dict(host="*.test",port=443)])],[dict(kind="tls-endpoints",endpoints=[dict(host="10.0.0.0/24",port=443)])],[dict(kind="tls-endpoints",endpoints=[dict(host="EXAMPLE.test",port=443)])],[dict(kind="tls-endpoints",endpoints=[dict(host=f"h{i}.test",port=443) for i in range(33)])]):
            with self.assertRaises(ValueError):parse_manifest(encode(dict(base,tasks=bad)))
        print("OFFLINE_MANIFEST_EXTENDED_OK rpm_import=true tls_explicit_scope=true refusal_retained=true network_simulated=true")

    def test_inventory_supervisor_continuity(self):
        from qryptpath.offline_inventory_supervisor import supervise,LOCK
        from qryptpath.offline_observation_register import encode
        import threading
        source=self.base/"supervisor-packages"
        def write(version):
            source.write_text(f"Package: openssl\nStatus: install ok installed\nVersion: {version}\nArchitecture: amd64\n\n",encoding="utf-8")
        write("3.0.1")
        raw=encode(dict(schema="qryptpath-local-collection-1",tenant="lab",machine="machine-a",tasks=[dict(kind="dpkg",path=str(source.resolve()))]))
        root=self.base/"supervisor-history";root.mkdir(mode=0o700)
        password="synthetic supervisor history"
        kw=dict(interval_seconds=60,max_cycles=1,authorized=True)
        first=list(supervise(raw,root,password,**kw))[0]
        self.assertEqual(first["sequence"],1)
        old=root/"cycle-000001"/"checkpoint-0001.qpc";original=old.read_bytes()
        write("3.0.2")
        second=list(supervise(raw,root,password,**kw))[0]
        self.assertEqual(second["sequence"],2)
        self.assertEqual(second["changes"]["changed"],1)
        self.assertFalse(second["alerts"]["baseline"])
        self.assertEqual(old.read_bytes(),original)
        (root/LOCK).mkdir()
        with self.assertRaises(FileExistsError):list(supervise(raw,root,password,**kw))
        self.assertTrue((root/LOCK).is_dir());(root/LOCK).rmdir()
        stop=threading.Event();stop.set()
        self.assertEqual(list(supervise(raw,root,password,stop=stop,**kw)),[])
        (root/"cycle-000003").mkdir()
        with self.assertRaises(ValueError):list(supervise(raw,root,password,**kw))
        self.assertFalse((root/LOCK).exists())
        self.assertFalse((root/"cycle-000004").exists())
        print("OFFLINE_INVENTORY_SUPERVISOR_OK auto_resume=true exclusive_lock=true incomplete_refused=true stop_respected=true")

    def test_inventory_supervisor_authenticates_latest_pair(self):
        from qryptpath.offline_inventory_supervisor import supervise,LOCK
        from qryptpath.offline_observation_register import encode
        source=self.base/"pair-packages"
        def write(version):
            source.write_text(f"Package: openssl\nStatus: install ok installed\nVersion: {version}\nArchitecture: amd64\n\n",encoding="utf-8")
        raw=encode(dict(schema="qryptpath-local-collection-1",tenant="lab",machine="machine-a",tasks=[dict(kind="dpkg",path=str(source.resolve()))]))
        root=self.base/"pair-history";root.mkdir(mode=0o700)
        password="synthetic pair passphrase"
        kw=dict(interval_seconds=60,max_cycles=1,authorized=True)
        write("3.0.1")
        list(supervise(raw,root,password,**kw))
        write("3.0.2")
        list(supervise(raw,root,password,**kw))
        first=root/"cycle-000001"
        latest=root/"cycle-000002"
        snapshot=latest/"snapshot-0001.qpr"
        checkpoint=latest/"checkpoint-0001.qpc"
        original_snapshot=snapshot.read_bytes()
        original_checkpoint=checkpoint.read_bytes()
        def reject(path,replacement,error):
            original=path.read_bytes()
            try:
                path.write_bytes(replacement)
                with self.assertRaises(error):list(supervise(raw,root,password,**kw))
                self.assertFalse((root/"cycle-000003").exists())
                self.assertFalse((root/LOCK).exists())
                self.assertEqual(path.read_bytes(),replacement)
            finally:
                path.write_bytes(original)
        reject(snapshot,(first/snapshot.name).read_bytes(),ValueError)
        reject(checkpoint,(first/checkpoint.name).read_bytes(),ValueError)
        reject(snapshot,original_snapshot[:-1]+bytes([original_snapshot[-1]^1]),PermissionError)
        reject(checkpoint,original_checkpoint[:-1]+bytes([original_checkpoint[-1]^1]),PermissionError)
        receipt=list(supervise(raw,root,password,**kw))[0]
        self.assertEqual(receipt["sequence"],3)
        self.assertFalse(receipt["rollback_protection"])
        self.assertEqual(snapshot.read_bytes(),original_snapshot)
        self.assertEqual(checkpoint.read_bytes(),original_checkpoint)

    def test_inventory_supervisor_independent_head_anchor(self):
        from qryptpath.offline_inventory_supervisor import supervise,head_anchor,LOCK
        from qryptpath.offline_observation_register import encode
        source=self.base/"anchor-packages"
        def write(version):
            source.write_text(f"Package: openssl\nStatus: install ok installed\nVersion: {version}\nArchitecture: amd64\n\n",encoding="utf-8")
        raw=encode(dict(schema="qryptpath-local-collection-1",tenant="lab",machine="machine-a",tasks=[dict(kind="dpkg",path=str(source.resolve()))]))
        root=self.base/"anchor-history";root.mkdir(mode=0o700)
        password="synthetic anchor passphrase"
        kw=dict(interval_seconds=60,max_cycles=1,authorized=True)
        write("3.0.1")
        first=list(supervise(raw,root,password,expected_head=head_anchor(0),**kw))[0]
        self.assertTrue(first["initial_head_anchor_matched"])
        write("3.0.2")
        second=list(supervise(raw,root,password,expected_head=first["head_anchor"],**kw))[0]
        self.assertTrue(second["initial_head_anchor_matched"])
        self.assertNotEqual(first["head_anchor"],second["head_anchor"])
        self.assertFalse(second["rollback_protection"])
        latest=root/"cycle-000002"
        held=self.base/"held-anchor-cycle"
        latest.rename(held)
        try:
            with self.assertRaises(ValueError):list(supervise(raw,root,password,expected_head=second["head_anchor"],**kw))
            self.assertFalse(latest.exists())
            self.assertFalse((root/LOCK).exists())
        finally:
            held.rename(latest)
        names=("snapshot-0001.qpr","checkpoint-0001.qpc")
        originals={name:(latest/name).read_bytes() for name in names}
        try:
            for name in names:(latest/name).write_bytes((root/"cycle-000001"/name).read_bytes())
            with self.assertRaises(ValueError):list(supervise(raw,root,password,expected_head=second["head_anchor"],**kw))
            self.assertFalse((root/"cycle-000003").exists())
        finally:
            for name in names:(latest/name).write_bytes(originals[name])
        for bad in ("invalid",True,"000002:"+"A"*64):
            with self.assertRaises(ValueError):list(supervise(raw,root,password,expected_head=bad,**kw))
        third=list(supervise(raw,root,password,expected_head=second["head_anchor"],**kw))[0]
        self.assertEqual(third["sequence"],3)
        self.assertTrue(third["initial_head_anchor_matched"])
        self.assertFalse(third["rollback_protection"])

    def test_inventory_supervisor_witness_directory(self):
        from qryptpath.offline_inventory_supervisor import supervise,LOCK
        from qryptpath.offline_observation_register import encode
        from unittest.mock import patch
        source=self.base/"witness-packages"
        source.write_bytes(b"Package: openssl\nStatus: install ok installed\nVersion: 3.0.1\nArchitecture: amd64\n\n")
        raw=encode(dict(schema="qryptpath-local-collection-1",tenant="lab",machine="machine-a",tasks=[dict(kind="dpkg",path=str(source.resolve()))]))
        root=self.base/"witness-history";root.mkdir(mode=0o700)
        witness=self.base/"witness-receipts";witness.mkdir(mode=0o700)
        password="synthetic witness passphrase"
        kw=dict(interval_seconds=60,max_cycles=1,authorized=True,anchor_directory=witness)
        first=list(supervise(raw,root,password,**kw))[0]
        self.assertTrue(first["witness_receipt_saved"])
        self.assertFalse(first["rollback_protection"])
        receipt=witness/"head-000001.sha256"
        self.assertEqual(receipt.read_text("ascii"),first["head_anchor"])
        second=list(supervise(raw,root,password,**kw))[0]
        self.assertEqual(second["sequence"],2)
        self.assertEqual(receipt.read_text("ascii"),first["head_anchor"])
        self.assertEqual((witness/"head-000002.sha256").read_text("ascii"),second["head_anchor"])
        held=self.base/"held-witness-cycle"
        latest=root/"cycle-000002"
        latest.rename(held)
        try:
            with self.assertRaises(ValueError):list(supervise(raw,root,password,**kw))
            self.assertFalse(latest.exists())
        finally:held.rename(latest)
        empty=self.base/"empty-witness";empty.mkdir(mode=0o700)
        for bad in (root,empty):
            with self.assertRaises(ValueError):list(supervise(raw,root,password,**dict(kw,anchor_directory=bad)))
        (witness/LOCK).mkdir()
        with self.assertRaises(FileExistsError):list(supervise(raw,root,password,**kw))
        self.assertTrue((witness/LOCK).exists())
        (witness/LOCK).rmdir()
        self.assertFalse((root/LOCK).exists())
        with patch("qryptpath.offline_inventory_supervisor.publish_report",side_effect=OSError("witness unavailable")):
            with self.assertRaises(OSError):list(supervise(raw,root,password,**kw))
        self.assertTrue((root/"cycle-000003"/"checkpoint-0001.qpc").exists())
        self.assertFalse((witness/"head-000003.sha256").exists())
        self.assertFalse((witness/LOCK).exists())
        self.assertFalse((root/LOCK).exists())
        with self.assertRaises(ValueError):list(supervise(raw,root,password,**kw))
        self.assertFalse((root/"cycle-000004").exists())

    def test_inventory_supervisor_windows_dpapi_secret(self):
        import os
        from qryptpath.offline_inventory_supervisor import provision_windows_secret,load_windows_secret
        from qryptpath.offline_observation_register import encode
        source=self.base/"dpapi-packages"
        source.write_bytes(b"Package: openssl\nStatus: install ok installed\nVersion: 3.0.1\nArchitecture: amd64\n\n")
        manifest=dict(schema="qryptpath-local-collection-1",tenant="lab",machine="machine-a",tasks=[dict(kind="dpkg",path=str(source.resolve()))])
        raw=encode(manifest)
        directory=self.base/"dpapi-secret";directory.mkdir(mode=0o700)
        target=directory/"inventory.qps"
        password="synthetic DPAPI passphrase"
        with self.assertRaises(PermissionError):provision_windows_secret(target,raw,password)
        with self.assertRaises(PermissionError):load_windows_secret(target,raw)
        self.assertFalse(target.exists())
        if os.name!="nt":
            with self.assertRaises(OSError):provision_windows_secret(target,raw,password,authorized=True)
            self.assertFalse(target.exists())
            return
        provision_windows_secret(target,raw,password,authorized=True)
        original=target.read_bytes()
        self.assertNotIn(password.encode("utf-8"),original)
        self.assertNotIn(password.encode("utf-16-le"),original)
        self.assertEqual(load_windows_secret(target,raw,authorized=True),password)
        with self.assertRaises(FileExistsError):provision_windows_secret(target,raw,password,authorized=True)
        self.assertEqual(target.read_bytes(),original)
        with self.assertRaises((PermissionError,ValueError)):
            load_windows_secret(target,encode(dict(manifest,machine="machine-b")),authorized=True)
        target.write_bytes(original[:len(original)//2])
        with self.assertRaises((PermissionError,ValueError)):
            load_windows_secret(target,raw,authorized=True)
        target.write_bytes(original)
        self.assertEqual(load_windows_secret(target,raw,authorized=True),password)

    def test_inventory_supervisor_dpapi_unattended_subprocess(self):
        import os,subprocess,sys
        from qryptpath.offline_observation_register import encode
        from qryptpath.offline_register_crypto import open_register
        if os.name!="nt":self.skipTest("native Windows DPAPI required")
        source=self.base/"unattended-packages"
        source.write_bytes(b"Package: openssl\nStatus: install ok installed\nVersion: 3.0.1\nArchitecture: amd64\n\n")
        manifest=self.base/"unattended-manifest.json"
        manifest.write_bytes(encode(dict(schema="qryptpath-local-collection-1",tenant="lab",machine="machine-a",tasks=[dict(kind="dpkg",path=str(source.resolve()))])))
        root=self.base/"unattended-history";root.mkdir(mode=0o700)
        witness=self.base/"unattended-witness";witness.mkdir(mode=0o700)
        vault=self.base/"unattended-vault";vault.mkdir(mode=0o700)
        target=vault/"inventory.qps"
        password="synthetic unattended passphrase"
        command=[sys.executable,"-B","-m","qryptpath.offline_inventory_supervisor",str(manifest)]
        def execute(flags,secret=None):
            if secret is None:
                result=subprocess.run(command+flags,stdin=subprocess.DEVNULL,capture_output=True,timeout=45)
            else:
                result=subprocess.run(command+flags,input=secret,capture_output=True,timeout=45)
            self.assertNotIn(password.encode(),result.stdout+result.stderr)
            return result
        provisioning=["--provision-windows-secret",str(target)]
        collection=["--history-directory",str(root),"--interval-seconds","60","--max-cycles","1"]
        secret_file=["--windows-secret-file",str(target)]
        self.assertEqual(execute(provisioning,password.encode()+b"\n").returncode,2)
        self.assertEqual(execute(provisioning+collection+["--authorized"],password.encode()+b"\n").returncode,2)
        self.assertFalse(target.exists())
        result=execute(provisioning+["--authorized"],password.encode()+b"\n")
        self.assertEqual(result.returncode,0,(result.stdout,result.stderr))
        self.assertEqual(json.loads(result.stdout),dict(secret_provisioned=True,collection_started=False))
        self.assertFalse(list(root.iterdir()))
        self.assertEqual(execute(collection+secret_file+["--authorized"]).returncode,2)
        args=collection+secret_file+["--authorized","--anchor-directory",str(witness)]
        self.assertEqual(execute(args+["--supervisor-secret-pipe"]).returncode,2)
        for n in (1,2):
            result=execute(args)
            self.assertEqual(result.returncode,0,(result.stdout,result.stderr))
            self.assertEqual(json.loads(result.stdout)["sequence"],n)
            snapshot=root/f"cycle-{n:06d}"/"snapshot-0001.qpr"
            reg=open_register(snapshot.read_bytes(),"lab",password,authorized=True)
            self.assertEqual(len(reg.snapshot()["rows"]),1)
            reg.clear()
        self.assertEqual(len(list(witness.glob("head-*.sha256"))),2)

    def test_inventory_supervisor_windows_private_acl(self):
        import os,subprocess
        from qryptpath.offline_inventory_supervisor import verify_windows_private_acl
        if os.name!="nt":self.skipTest("native Windows ACL required")
        directory=self.base/"acl-policy";directory.mkdir()
        target=directory/"manifest.json";target.write_text("synthetic",encoding="ascii")
        def configure(path,mode):
            script=r"""
$ErrorActionPreference='Stop'
$p=$env:QRYPTPATH_ACL_TEST_PATH
$sid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User
$acl=[System.Security.AccessControl.FileSecurity]::new()
$acl.SetOwner($sid)
$acl.SetAccessRuleProtection($true,$false)
$rule=[System.Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','Allow')
$acl.AddAccessRule($rule)
if ($env:QRYPTPATH_ACL_TEST_MODE -eq 'broad') {
    $everyone=[System.Security.Principal.SecurityIdentifier]::new('S-1-1-0')
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($everyone,'ReadAndExecute','Allow'))
}
if ($env:QRYPTPATH_ACL_TEST_MODE -eq 'inherited') {
    $acl.SetAccessRuleProtection($false,$true)
}
[System.IO.File]::SetAccessControl($p,$acl)
"""
            env=dict(os.environ,QRYPTPATH_ACL_TEST_PATH=str(path),QRYPTPATH_ACL_TEST_MODE=mode)
            result=subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-Command",script],
                                  env=env,capture_output=True,timeout=20)
            self.assertEqual(result.returncode,0,result.stderr)
        configure(target,"private")
        verify_windows_private_acl(target)
        configure(target,"broad")
        with self.assertRaises(PermissionError):verify_windows_private_acl(target)
        configure(target,"inherited")
        with self.assertRaises(PermissionError):verify_windows_private_acl(target)
        configure(target,"private")
        verify_windows_private_acl(target)
        with self.assertRaises(OSError):verify_windows_private_acl(directory/"missing")

    def test_native_workspace_wizard_consent(self):
        if os.name!="nt":self.skipTest("Windows workspace wizard")
        import tkinter as tk
        from qryptpath.offline_collection import parse_manifest
        root=tk.Tk()
        try:
            app=build_desktop(root)
            destination=self.base/"new-workspace"
            password="synthetic wizard passphrase"
            fields=["lab","machine-a","new-workspace",password,password]
            def wizard(answers,sources=(True,False,False,False,False,False,False,False),strings=None,files=()):
                with patch("tkinter.messagebox.askyesno",side_effect=answers), \
                     patch("tkinter.messagebox.askyesnocancel",side_effect=sources), \
                     patch("tkinter.simpledialog.askstring",side_effect=fields if strings is None else strings), \
                     patch("tkinter.filedialog.askopenfilenames",side_effect=files), \
                     patch("tkinter.filedialog.askdirectory",return_value=str(self.base)):
                    app.create_inventory_workspace()
            with patch("qryptpath.offline_inventory_supervisor.create_windows_inventory_workspace",
                       return_value=dict(manifest=str(destination/"manifest.json"))) as create:
                wizard([False]);create.assert_not_called()
                wizard([True],sources=(False,False,False,False,False,False,False,False));create.assert_not_called()
                wizard([True,False]);create.assert_not_called()
                wizard([True],strings=fields[:-1]+["different"]);create.assert_not_called()
                wizard([True,True]);create.assert_called_once()
                args,kwargs=create.call_args
                self.assertEqual(args[0],destination)
                self.assertEqual(args[2],password)
                self.assertEqual(kwargs,{"authorized":True})
                scope=parse_manifest(args[1])
                self.assertEqual(scope["tenant"],"lab")
                self.assertEqual(scope["machine"],"machine-a")
                self.assertEqual(scope["tasks"],[dict(kind="windows-certificates",location="CurrentUser",store=store) for store in ("My","CA","Root")])
                self.assertNotIn(password,app.status.get())
                self.assertFalse(destination.exists())
                create.reset_mock()
                ssh=self.base/"selected.pub";ssh.write_bytes(b"synthetic public source")
                cert=self.base/"selected.cer";cert.write_bytes(b"synthetic certificate source")
                wizard([True,True],sources=(False,False,True,True,False,False,False,False),files=[(str(ssh),),(str(cert),)])
                create.assert_called_once()
                self.assertEqual(parse_manifest(create.call_args.args[1])["tasks"],
                    [dict(kind="ssh-public-keys",path=str(ssh.resolve())),
                     dict(kind="public-certificates",path=str(cert.resolve()))])
                create.reset_mock()
                wizard([True],sources=(False,False,True,False,False,False,False,False),files=[(str(self.csv),)])
                create.assert_not_called()
                dpkg=self.base/"status";dpkg.write_bytes(b"Package: openssl\n")
                rpm=self.base/"packages.tsv";rpm.write_bytes(b"openssl\t3.0\tx86_64\n")
                wizard([True,True],sources=(False,False,False,False,True,True,False,False),
                       files=[(str(dpkg),),(str(rpm),)])
                create.assert_called_once()
                self.assertEqual(parse_manifest(create.call_args.args[1])["tasks"],
                    [dict(kind="dpkg",path=str(dpkg.resolve())),
                     dict(kind="rpm-tsv",path=str(rpm.resolve()))])
                create.reset_mock()
                wizard([True],sources=(False,False,False,False,False,True,False,False),files=[(str(self.csv),)])
                create.assert_not_called()
                wizard([True,True],sources=(False,False,False,False,False,False,True,False))
                create.assert_called_once()
                self.assertEqual(parse_manifest(create.call_args.args[1])["tasks"],
                                 [dict(kind="windows-system-components")])
                create.reset_mock()
                wizard([True],sources=(True,False,False,False,False,False,None))
                create.assert_not_called()
                executable=self.base/"reviewed.exe";executable.write_bytes(b"synthetic selected executable path")
                app_sources=(False,False,False,False,False,False,False,True)
                app_fields=fields[:2]+["app-a"]+fields[2:]
                wizard([True,True],sources=app_sources,strings=app_fields,files=[(str(executable),)])
                create.assert_called_once()
                self.assertEqual(parse_manifest(create.call_args.args[1])["tasks"],
                                 [dict(kind="windows-application-mappings",path=str(executable.resolve()),alias="app-a")])
                create.reset_mock()
                wizard([True],sources=app_sources,strings=fields[:2]+[None],files=[(str(executable),)])
                create.assert_not_called()
                other=self.base/"other.exe";other.write_bytes(b"synthetic selected executable path")
                wizard([True],sources=app_sources,strings=fields[:2]+["app-a","APP-A"],files=[(str(executable),str(other))])
                create.assert_not_called()
                wizard([True],sources=app_sources,files=[(str(self.csv),)])
                create.assert_not_called()
                def revoke(*args,**kwargs):
                    app.lock()
                    return True
                wizard([True],sources=(None,));create.assert_not_called()
                with patch("tkinter.messagebox.askyesno",side_effect=lambda *a,**k:revoke()):
                    app.create_inventory_workspace()
                create.assert_not_called()
            print("OFFLINE_WORKSPACE_WIZARD_OK explicit_scope=true password_confirmation=true cancellation_refused=true revoked_session_refused=true")
        finally:root.destroy()

    def test_native_workspace_activation(self):
        if os.name!="nt":self.skipTest("Windows workspace activation")
        import tkinter as tk
        from qryptpath.offline_observation_register import encode
        from qryptpath.offline_inventory_supervisor import create_windows_inventory_workspace,request_supervisor_stop
        root=tk.Tk()
        try:
            app=build_desktop(root)
            workspace=self.base/"activation-workspace"
            executable=self.base/"authorized-app.exe";executable.write_bytes(b"synthetic selected executable path")
            raw=encode(dict(schema="qryptpath-local-collection-1",tenant="lab",machine="machine-a",
                            tasks=[dict(kind="windows-certificates",location="CurrentUser",store="My"),
                                   dict(kind="windows-system-components"),
                                   dict(kind="windows-application-mappings",path=str(executable.resolve()),alias="app-a")]))
            create_windows_inventory_workspace(workspace,raw,"synthetic activation passphrase",authorized=True)
            def activate(answer):
                with patch("tkinter.filedialog.askdirectory",return_value=str(workspace)), \
                     patch("tkinter.simpledialog.askinteger",return_value=3600), \
                     patch("tkinter.messagebox.askyesno",side_effect=answer):
                    app.activate_inventory_workspace()
            with patch("qryptpath.offline_windows_task.register_logon_task",return_value="QryptPath-lab") as register:
                activate([False]);register.assert_not_called()
                activate([True])
                register.assert_called_once_with(workspace/"manifest.json",workspace/"history",workspace/"witness",
                                                 workspace/"inventory.qps",3600,authorized=True)
                self.assertIn("Aucune collecte lancée",app.status.get())
                register.reset_mock()
                def revoke(*args,**kwargs):
                    app.lock()
                    return True
                activate(revoke);register.assert_not_called()
                def changed(*args,**kwargs):
                    (workspace/"manifest.json").write_bytes(raw+b" ")
                    return True
                try:activate(changed);register.assert_not_called()
                finally:(workspace/"manifest.json").write_bytes(raw)
                request_supervisor_stop(workspace/"history",authorized=True)
                activate([]);register.assert_not_called()
                self.assertIn("Arrêt persistant",app.status.get())
                self.assertFalse(list((workspace/"witness").iterdir()))
            print("OFFLINE_WORKSPACE_ACTIVATION_OK one_folder=true scope_review=true changed_scope_refused=true stop_respected=true")
        finally:root.destroy()

    def test_native_workspace_start_ui(self):
        if os.name!="nt":self.skipTest("Windows workspace start")
        import tkinter as tk
        from qryptpath.offline_observation_register import encode
        from qryptpath.offline_inventory_supervisor import create_windows_inventory_workspace,request_supervisor_stop
        root=tk.Tk()
        try:
            app=build_desktop(root)
            workspace=self.base/"start-workspace"
            raw=encode(dict(schema="qryptpath-local-collection-1",tenant="lab",machine="machine-a",
                            tasks=[dict(kind="windows-certificates",location="CurrentUser",store="My")]))
            create_windows_inventory_workspace(workspace,raw,"synthetic start passphrase",authorized=True)
            ready=dict(name="QryptPath-lab",exists=True,enabled=True,state=3,running_instances=0)
            def launch(answer):
                with patch("tkinter.filedialog.askdirectory",return_value=str(workspace)), \
                     patch("tkinter.simpledialog.askinteger",return_value=3600), \
                     patch("tkinter.messagebox.askyesno",side_effect=answer):
                    app.start_inventory_workspace()
            with patch("qryptpath.offline_windows_task.manage_logon_task",return_value=ready) as status, \
                 patch("qryptpath.offline_windows_task.start_logon_task",return_value=dict(start_requested=True,collection_completed=False)) as start, \
                 patch("qryptpath.offline_windows_task.register_logon_task") as register:
                launch([False]);start.assert_not_called()
                launch([True])
                start.assert_called_once_with(workspace/"manifest.json",workspace/"history",workspace/"witness",
                                              workspace/"inventory.qps",3600,authorized=True)
                self.assertIn("Aucun inventaire terminé",app.status.get())
                start.reset_mock()
                for changed in (dict(ready,exists=False),dict(ready,enabled=False),dict(ready,running_instances=1)):
                    status.return_value=changed
                    launch([]);start.assert_not_called()
                status.return_value=ready
                def revoke(*args,**kwargs):
                    app.lock()
                    return True
                launch(revoke);start.assert_not_called()
                start.return_value=dict(start_requested=False)
                launch([True]);self.assertIn("Démarrage non confirmé",app.status.get())
                start.reset_mock()
                request_supervisor_stop(workspace/"history",authorized=True)
                launch([]);start.assert_not_called()
                register.assert_not_called()
            print("OFFLINE_WORKSPACE_START_UI_OK consent_required=true inactive_task_refused=true no_registration=true request_not_completion=true")
        finally:root.destroy()

    def test_windows_inventory_workspace_creation(self):
        if os.name!="nt":self.skipTest("native Windows workspace provisioning")
        from qryptpath.offline_inventory_supervisor import create_windows_inventory_workspace,verify_windows_private_acl,load_windows_secret
        from qryptpath.offline_observation_register import encode
        from qryptpath.offline_windows_task import manage_logon_task
        workspace=self.base/"new-private-inventory"
        raw=encode(dict(schema="qryptpath-local-collection-1",tenant="lab",machine="test-machine",
                        tasks=[dict(kind="windows-certificates",location="CurrentUser",store="My")]))
        password="synthetic workspace passphrase"
        with self.assertRaises(PermissionError):
            create_windows_inventory_workspace(workspace,raw,password)
        with self.assertRaises(ValueError):
            create_windows_inventory_workspace(workspace,raw,"short",authorized=True)
        self.assertFalse(workspace.exists())
        result=create_windows_inventory_workspace(workspace,raw,password,authorized=True)
        for item in (workspace,*(Path(result[k]) for k in ("manifest","history","witness","secret"))):
            verify_windows_private_acl(item)
        self.assertEqual(Path(result["manifest"]).read_bytes(),raw)
        self.assertEqual(load_windows_secret(Path(result["secret"]),raw,authorized=True),password)
        self.assertFalse(result["collection_started"])
        self.assertFalse(result["scheduler_modified"])
        self.assertFalse(manage_logon_task(result["manifest"],authorized=True)["exists"])
        self.assertFalse(list(Path(result["history"]).iterdir()))
        self.assertFalse(list(Path(result["witness"]).iterdir()))
        original=Path(result["secret"]).read_bytes()
        with self.assertRaises(FileExistsError):
            create_windows_inventory_workspace(workspace,raw,password,authorized=True)
        self.assertEqual(Path(result["secret"]).read_bytes(),original)
        print("OFFLINE_WORKSPACE_PROVISIONING_OK private_acl=true dpapi_verified=true no_overwrite=true no_collection=true no_task=true")

    def test_native_windows_system_components(self):
        from qryptpath.offline_crypto_components import (windows_system_inventory,parse_snapshot,row,WINDOWS_SYSTEM_NAMES)
        from qryptpath.offline_collection import collect_manifest,parse_manifest
        from qryptpath.offline_observation_register import encode
        with self.assertRaises(PermissionError):windows_system_inventory()
        for name,version in (("unreviewed.dll","10.0.1.2"),("bcrypt.dll","10x0x1x2")):
            with self.assertRaises(ValueError):row("windows-system-file",name,version,"unknown")
        raw=encode(dict(schema="qryptpath-local-collection-1",tenant="lab",machine="native",
                        tasks=[dict(kind="windows-system-components")]))
        self.assertEqual(parse_manifest(raw)["tasks"],[dict(kind="windows-system-components")])
        if os.name!="nt":
            with self.assertRaises(OSError):windows_system_inventory(authorized=True)
            with self.assertRaises(ValueError):collect_manifest(raw,authorized=True)
            return
        report=windows_system_inventory(authorized=True)
        names={r["name"] for r in report["rows"]}
        self.assertTrue({"bcrypt.dll","crypt32.dll","ncrypt.dll"}<=names)
        self.assertTrue(names<=WINDOWS_SYSTEM_NAMES)
        self.assertTrue(all(r["architecture"]=="unknown" for r in report["rows"]))
        parsed=parse_snapshot(encode(report))
        self.assertFalse(parsed["usage_verified"])
        self.assertFalse(parsed["vulnerability_assessed"])
        register=collect_manifest(raw,authorized=True)
        try:
            rows=register.snapshot()["rows"]
            self.assertEqual(len(rows),report["total"])
            self.assertTrue(all(r["kind"]=="component" and r["identity"].startswith("windows-system-file:") for r in rows))
        finally:register.clear()
        print("OFFLINE_WINDOWS_SYSTEM_COMPONENTS_OK native_version_api=true fixed_allowlist=true no_usage_claim=true")

    def test_native_scheduled_inventory_start_and_cooperative_exit(self):
        if os.name!="nt":self.skipTest("native Windows Task Scheduler required")
        import time
        from qryptpath.offline_observation_register import encode
        from qryptpath.offline_inventory_supervisor import (create_windows_inventory_workspace,
            request_supervisor_stop,inspect_windows_inventory,supervisor_lock,verify_cycle)
        from qryptpath.offline_windows_task import (register_logon_task,start_logon_task,
            manage_logon_task,current_sid,scoped_task_name,_task_service_script)
        source=self.base/"scheduler-synthetic-packages"
        source.write_bytes(b"Package: openssl\nStatus: install ok installed\nVersion: 3.0.1\nArchitecture: amd64\n\n")
        raw=encode(dict(schema="qryptpath-local-collection-1",tenant="scheduler-lab",machine="lab-machine",
                        tasks=[dict(kind="dpkg",path=str(source.resolve()))]))
        password="synthetic scheduler qualification passphrase"
        workspace=self.base/"scheduler-workspace"
        result=create_windows_inventory_workspace(workspace,raw,password,authorized=True)
        manifest,history,witness,secret=(Path(result[k]) for k in ("manifest","history","witness","secret"))
        name=scoped_task_name(current_sid(),manifest)
        self.assertFalse(manage_logon_task(manifest,authorized=True)["exists"])
        original=secret.read_bytes()
        try:
            self.assertEqual(register_logon_task(manifest,history,witness,secret,60,authorized=True),name)
            with self.assertRaises(OSError):
                start_logon_task(manifest,history,witness,secret,61,authorized=True)
            self.assertFalse(list(witness.glob("head-*.sha256")))
            started=start_logon_task(manifest,history,witness,secret,60,authorized=True)
            self.assertTrue(started["start_requested"])
            self.assertFalse(started["collection_completed"])
            deadline=time.monotonic()+45
            receipt=witness/"head-000001.sha256"
            while not receipt.is_file() and time.monotonic()<deadline:
                time.sleep(.25)
            self.assertTrue(receipt.is_file(),"scheduled task did not commit first synthetic cycle")
            request_supervisor_stop(history,authorized=True)
            deadline=time.monotonic()+25
            while time.monotonic()<deadline:
                if manage_logon_task(manifest,authorized=True)["running_instances"]==0:break
                time.sleep(.25)
            self.assertEqual(manage_logon_task(manifest,authorized=True)["running_instances"],0)
            with supervisor_lock(history,system_lock=True),supervisor_lock(witness,system_lock=True):
                verify_cycle(history/"cycle-000001",raw,password)
            report=inspect_windows_inventory(manifest,history,witness,secret,authorized=True)
            self.assertEqual(report["sequence"],1)
            self.assertTrue(report["latest_cycle_authenticated"])
            self.assertEqual(report["observations"],1)
            self.assertTrue(report["stop_requested"])
            self.assertFalse((history/"cycle-000002").exists())
            self.assertEqual(secret.read_bytes(),original)
        finally:
            # Never leave the test task scheduled. The stop marker is local
            # to this disposable lab. Any forced stop is emergency cleanup
            # only and fails qualification; no production task is touched.
            request_supervisor_stop(history,authorized=True)
            cleanup=_task_service_script(r"""
$ErrorActionPreference='Stop'
$s=New-Object -ComObject 'Schedule.Service'
$s.Connect()
$f=$s.GetFolder('\')
$m=@($f.GetTasks(1) | Where-Object {$_.Name -ceq $env:QRYPTPATH_TASK_NAME})
if ($m.Count -gt 1) {exit 2}
$forced=$false
if ($m.Count -eq 1) {
    $t=$m[0]
    if ($t.Definition.RegistrationInfo.Description -ne 'QryptPath authorized cryptographic inventory; review before registration.' -or
        $t.Definition.Actions.Count -ne 1 -or
        -not $t.Definition.Actions.Item(1).Arguments.Contains($env:QRYPTPATH_LAB_MANIFEST)) {exit 3}
    $t.Enabled=$false
    for ($i=0; $i -lt 20 -and $t.GetInstances(0).Count -gt 0; $i++) {Start-Sleep -Milliseconds 250}
    if ($t.GetInstances(0).Count -gt 0) {$forced=$true; $t.Stop(0)}
    $f.DeleteTask($env:QRYPTPATH_TASK_NAME,0)
}
if (@($f.GetTasks(1) | Where-Object {$_.Name -ceq $env:QRYPTPATH_TASK_NAME}).Count -ne 0) {exit 4}
if ($forced) {[Console]::WriteLine('FORCED_CLEANUP')} else {[Console]::WriteLine('REMOVED')}
""",dict(QRYPTPATH_TASK_NAME=name,QRYPTPATH_LAB_MANIFEST=str(manifest.resolve()))).strip()
            self.assertEqual(cleanup,b"REMOVED","cooperative scheduler exit not confirmed")
        print("OFFLINE_REAL_SCHEDULED_START_OK synthetic_cycle_committed=true cooperative_exit=true exact_scope=true lab_task_removed=true")

    def test_inventory_supervisor_strict_dpapi_provisioning(self):
        import os,subprocess,sys
        from qryptpath.offline_inventory_supervisor import protect_windows_secret_acl,verify_windows_private_acl,load_windows_secret
        from qryptpath.offline_observation_register import encode
        if os.name!="nt":self.skipTest("native Windows ACL and DPAPI required")
        source=self.base/"strict-packages"
        source.write_bytes(b"Package: openssl\nStatus: install ok installed\nVersion: 3.0.1\nArchitecture: amd64\n\n")
        manifest=self.base/"strict-manifest.json"
        raw=encode(dict(schema="qryptpath-local-collection-1",tenant="lab",machine="machine-a",tasks=[dict(kind="dpkg",path=str(source.resolve()))]))
        manifest.write_bytes(raw)
        protect_windows_secret_acl(manifest)
        directory=self.base/"strict-vault";directory.mkdir()
        script=r"""
$ErrorActionPreference='Stop'
$p=$env:QRYPTPATH_TEST_DIRECTORY
$sid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User
$acl=[System.Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($sid)
$acl.SetAccessRuleProtection($true,$false)
$rule=[System.Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
$acl.AddAccessRule($rule)
[System.IO.Directory]::SetAccessControl($p,$acl)
"""
        result=subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-Command",script],
                              env=dict(os.environ,QRYPTPATH_TEST_DIRECTORY=str(directory)),capture_output=True,timeout=20)
        self.assertEqual(result.returncode,0,result.stderr)
        verify_windows_private_acl(directory)
        target=directory/"inventory.qps"
        password="synthetic strict ACL passphrase"
        command=[sys.executable,"-B","-m","qryptpath.offline_inventory_supervisor",str(manifest),
                 "--authorized","--require-private-windows-acl","--provision-windows-secret",str(target)]
        result=subprocess.run(command,input=password.encode()+b"\n",capture_output=True,timeout=45)
        self.assertEqual(result.returncode,0,(result.stdout,result.stderr))
        self.assertNotIn(password.encode(),result.stdout+result.stderr)
        verify_windows_private_acl(target)
        self.assertEqual(load_windows_secret(target,raw,authorized=True),password)
        original=target.read_bytes()
        result=subprocess.run(command,input=password.encode()+b"\n",capture_output=True,timeout=45)
        self.assertEqual(result.returncode,2)
        self.assertEqual(target.read_bytes(),original)
        # Both output directories must meet the same policy as the vault.
        root=self.base/"strict-history";root.mkdir()
        witness=self.base/"strict-witness";witness.mkdir()
        collection=[sys.executable,"-B","-m","qryptpath.offline_inventory_supervisor",str(manifest),
                    "--authorized","--require-private-windows-acl","--windows-secret-file",str(target),
                    "--history-directory",str(root),"--anchor-directory",str(witness),
                    "--interval-seconds","60","--max-cycles","1"]
        def collect():
            result=subprocess.run(collection,stdin=subprocess.DEVNULL,capture_output=True,timeout=45)
            self.assertNotIn(password.encode(),result.stdout+result.stderr)
            return result
        self.assertEqual(collect().returncode,2)
        self.assertFalse(list(root.iterdir()))
        self.assertFalse(list(witness.iterdir()))
        for output in (root,witness):
            result=subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-Command",script],
                                  env=dict(os.environ,QRYPTPATH_TEST_DIRECTORY=str(output)),capture_output=True,timeout=20)
            self.assertEqual(result.returncode,0,result.stderr)
            verify_windows_private_acl(output)
        from qryptpath.offline_register_crypto import open_register
        for sequence,version in ((1,"3.0.1"),(2,"3.0.2")):
            source.write_text(f"Package: openssl\nStatus: install ok installed\nVersion: {version}\nArchitecture: amd64\n\n",encoding="utf-8")
            result=collect()
            self.assertEqual(result.returncode,0,(result.stdout,result.stderr))
            receipt=json.loads(result.stdout)
            self.assertEqual(receipt["sequence"],sequence)
            self.assertTrue(receipt["witness_receipt_saved"])
            if sequence==2:self.assertEqual(receipt["changes"]["changed"],1)
            snapshot=root/f"cycle-{sequence:06d}"/"snapshot-0001.qpr"
            register=open_register(snapshot.read_bytes(),"lab",password,authorized=True)
            self.assertEqual(len(register.snapshot()["rows"]),1)
            register.clear()
            self.assertEqual((witness/f"head-{sequence:06d}.sha256").read_text("ascii"),receipt["head_anchor"])
        self.assertEqual(target.read_bytes(),original)
        print("OFFLINE_STRICT_WINDOWS_SUPERVISOR_OK dpapi=true native_acl=true process_restart=true changes_detected=true")

        # Register a uniquely scoped lab task, without starting collection.
        from qryptpath.offline_windows_task import register_logon_task,current_sid,_task_service_script
        sid=current_sid()
        name="QryptPath-Inventory-"+hashlib.sha256((sid+"\0"+str(manifest.resolve()).casefold()).encode("utf-8")).hexdigest()[:32]
        env=dict(QRYPTPATH_TASK_NAME=name)
        prefix=r"""
$ErrorActionPreference='Stop'
$s=New-Object -ComObject 'Schedule.Service'
$s.Connect()
$f=$s.GetFolder('\')
$matches=@($f.GetTasks(1) | Where-Object {$_.Name -ceq $env:QRYPTPATH_TASK_NAME})
"""
        self.assertEqual(_task_service_script(prefix+r"""
if ($matches.Count -ne 0) {exit 2}
[Console]::WriteLine('ABSENT')
""",env).strip(),b"ABSENT")
        with self.assertRaises(PermissionError):
            register_logon_task(manifest,root,witness,target,60,authorized=False)
        try:
            self.assertEqual(register_logon_task(manifest,root,witness,target,60,authorized=True),name)
            self.assertEqual(_task_service_script(prefix+r"""
if ($matches.Count -ne 1) {exit 3}
$t=$matches[0]
$d=$t.Definition
if (-not $t.Enabled -or $d.Principal.LogonType -ne 3 -or $d.Principal.RunLevel -ne 0 -or
    $d.Triggers.Count -ne 1 -or $d.Triggers.Item(1).Type -ne 9 -or
    $d.Actions.Count -ne 1 -or $d.Actions.Item(1).Arguments -notlike '*--system-lock*' -or
    $d.Actions.Item(1).Arguments -notlike '*--require-private-windows-acl*') {exit 4}
[Console]::WriteLine('VERIFIED')
""",env).strip(),b"VERIFIED")
            with self.assertRaises(OSError):
                register_logon_task(manifest,root,witness,target,60,authorized=True)
            from qryptpath.offline_windows_task import manage_logon_task
            with self.assertRaises(PermissionError):
                manage_logon_task(manifest,operation="disable",authorized=False)
            state=manage_logon_task(manifest,authorized=True)
            self.assertTrue(state["exists"])
            self.assertTrue(state["enabled"])
            self.assertEqual(state["name"],name)
            self.assertEqual(state["running_instances"],0)
            from qryptpath.offline_windows_task import start_logon_task
            with self.assertRaises(PermissionError):
                start_logon_task(manifest,root,witness,target,60)
            # Exercise the start contract without launching an unbounded task
            # on a shared CI runner. The native disabled refusal below is real.
            with patch("qryptpath.offline_windows_task._task_service_script",return_value=b"START_REQUESTED") as call:
                start=start_logon_task(manifest,root,witness,target,60,authorized=True)
                self.assertTrue(start["start_requested"])
                self.assertFalse(start["collection_completed"])
                script,env=call.call_args.args
                self.assertIn("$t.Run($null)",script)
                self.assertIn("$a.Arguments -cne",script)
                self.assertEqual(env["QRYPTPATH_TASK_OPERATION"],"start")
                self.assertIn("--interval-seconds 60",env["QRYPTPATH_TASK_EXPECTED"])
                self.assertIn("--system-lock",env["QRYPTPATH_TASK_EXPECTED"])
            disabled=manage_logon_task(manifest,operation="disable",authorized=True)
            self.assertTrue(disabled["exists"])
            self.assertFalse(disabled["enabled"])
            self.assertFalse(manage_logon_task(manifest,authorized=True)["enabled"])
            with self.assertRaises(OSError):
                start_logon_task(manifest,root,witness,target,60,authorized=True)
            self.assertEqual(manage_logon_task(manifest,authorized=True)["running_instances"],0)
            print("OFFLINE_TASK_START_CONTRACT_OK authorized_only=true exact_arguments=true disabled_native_refused=true real_start_not_executed=true")
            self.assertFalse(manage_logon_task(source,authorized=True)["exists"])
            self.assertFalse((root/"cycle-000003").exists())
            self.assertEqual(target.read_bytes(),original)
            print("OFFLINE_NATIVE_TASK_MANAGEMENT_OK scoped_status=true disable_verified=true data_preserved=true")
        finally:
            self.assertEqual(_task_service_script(prefix+r"""
if ($matches.Count -gt 1) {exit 6}
if ($matches.Count -eq 1) {
    $t=$matches[0]
    if ($t.Definition.RegistrationInfo.Description -ne 'QryptPath authorized cryptographic inventory; review before registration.') {exit 7}
    $f.DeleteTask($env:QRYPTPATH_TASK_NAME,0)
}
if (@($f.GetTasks(1) | Where-Object {$_.Name -ceq $env:QRYPTPATH_TASK_NAME}).Count -ne 0) {exit 8}
[Console]::WriteLine('REMOVED')
""",env).strip(),b"REMOVED")
        print("OFFLINE_NATIVE_TASK_REGISTRATION_OK create_only=true duplicate_refused=true no_start=true lab_task_removed=true")

        # A cooperative stop between committed cycles never terminates a writer.
        from qryptpath.offline_inventory_supervisor import supervise,request_supervisor_stop,stop_requested,verify_cycle
        from contextlib import closing
        with self.assertRaises(PermissionError):
            request_supervisor_stop(root,authorized=False)
        self.assertFalse(stop_requested(root))
        kw=dict(interval_seconds=60,max_cycles=2,authorized=True,anchor_directory=witness,system_lock=True)
        with closing(supervise(raw,root,password,**kw)) as stream:
            third=next(stream)
            self.assertEqual(third["sequence"],3)
            marker=request_supervisor_stop(root,authorized=True)
            self.assertEqual(request_supervisor_stop(root,authorized=True),marker)
            self.assertIsNone(next(stream,None))
        self.assertTrue(stop_requested(root))
        self.assertEqual(list(supervise(raw,root,password,**kw)),[])
        self.assertFalse((root/"cycle-000004").exists())
        verify_cycle(root/"cycle-000003",raw,password)
        self.assertEqual((witness/"head-000003.sha256").read_text("ascii"),third["head_anchor"])
        self.assertEqual(target.read_bytes(),original)
        # An invalid marker must never be overwritten or interpreted as resume.
        marker.write_bytes(b"invalid")
        with self.assertRaises(ValueError):request_supervisor_stop(root,authorized=True)
        with self.assertRaises(ValueError):list(supervise(raw,root,password,**kw))
        self.assertEqual(marker.read_bytes(),b"invalid")
        print("OFFLINE_COOPERATIVE_STOP_OK persistent=true cycle_committed=true restart_refused=true malformed_refused=true")

        from qryptpath.offline_inventory_supervisor import clear_windows_supervisor_stop,supervisor_lock
        with self.assertRaises(PermissionError):
            clear_windows_supervisor_stop(manifest,root,witness,target,authorized=False)
        with self.assertRaises(ValueError):
            clear_windows_supervisor_stop(manifest,root,witness,target,authorized=True)
        self.assertEqual(marker.read_bytes(),b"invalid")
        # Restore only the synthetic marker for the subsequent resume checks.
        marker.write_bytes(b"")
        with supervisor_lock(root,system_lock=True):
            with self.assertRaises(OSError):
                clear_windows_supervisor_stop(manifest,root,witness,target,authorized=True)
        self.assertTrue(stop_requested(root))
        receipt_path=witness/"head-000003.sha256"
        saved=receipt_path.read_bytes()
        receipt_path.write_bytes(b"000003:"+b"0"*64)
        with self.assertRaises(ValueError):
            clear_windows_supervisor_stop(manifest,root,witness,target,authorized=True)
        self.assertTrue(stop_requested(root))
        receipt_path.write_bytes(saved)
        result=clear_windows_supervisor_stop(manifest,root,witness,target,authorized=True)
        self.assertEqual(result,dict(sequence=3,head_anchor=third["head_anchor"],
            stop_request_cleared=True,collection_started=False,scheduler_modified=False))
        self.assertFalse(stop_requested(root))
        self.assertFalse((root/"cycle-000004").exists())
        resumed=list(supervise(raw,root,password,**dict(kw,max_cycles=1)))[0]
        self.assertEqual(resumed["sequence"],4)
        verify_cycle(root/"cycle-000004",raw,password)
        self.assertEqual((witness/"head-000004.sha256").read_text("ascii"),resumed["head_anchor"])
        self.assertEqual(target.read_bytes(),original)
        print("OFFLINE_CONTROLLED_RESUME_OK lock_required=true witness_required=true malformed_refused=true sequence_continued=true")

        from qryptpath.offline_inventory_supervisor import inspect_windows_inventory
        def inspect():
            return inspect_windows_inventory(manifest,root,witness,target,authorized=True)
        with self.assertRaises(PermissionError):
            inspect_windows_inventory(manifest,root,witness,target,authorized=False)
        with supervisor_lock(root,system_lock=True):
            with self.assertRaises(OSError):inspect()
        before={p:p.read_bytes() for d in (root,witness) for p in d.rglob("*") if p.is_file()}
        result=inspect()
        self.assertEqual(result["sequence"],4)
        self.assertTrue(result["latest_cycle_authenticated"])
        self.assertTrue(result["comparison_authenticated"])
        self.assertEqual(result["observations"],1)
        self.assertEqual(result["head_anchor"],resumed["head_anchor"])
        self.assertEqual(result["changes"]["changed"],0)
        self.assertEqual(result["alerts"],resumed["alerts"])
        self.assertFalse(result["collection_started"])
        self.assertFalse(result["rollback_protection"])
        self.assertFalse(result["migration_authorized"])
        self.assertEqual(before,{p:p.read_bytes() for d in (root,witness) for p in d.rglob("*") if p.is_file()})
        receipt_path.write_bytes(b"000003:"+b"0"*64)
        try:
            with self.assertRaises(ValueError):inspect()
        finally:receipt_path.write_bytes(saved)
        self.assertEqual(target.read_bytes(),original)
        self.assertFalse((root/"cycle-000005").exists())
        print("OFFLINE_AUTHENTICATED_MONITORING_OK latest_and_previous_verified=true aggregate_only=true no_collection=true unchanged_history=true")

        # Active monitoring only admits witness-committed cycles. A writer
        # may hold both locks and have created an unfinished next directory.
        def live():
            return inspect_windows_inventory(manifest,root,witness,target,authorized=True,allow_active=True)
        pending=root/"cycle-000005"
        with supervisor_lock(root,system_lock=True),supervisor_lock(witness,system_lock=True):
            pending.mkdir()
            try:
                (pending/"snapshot-0001.qpr").write_bytes(b"synthetic partial write")
                with self.assertRaises(OSError):inspect()
                self.assertEqual(live(),result)
                gap=root/"cycle-000006";gap.mkdir()
                try:
                    with self.assertRaises(ValueError):live()
                finally:gap.rmdir()
                receipt_path.write_bytes(b"000003:"+b"0"*64)
                try:
                    with self.assertRaises(ValueError):live()
                finally:receipt_path.write_bytes(saved)
                # A moving witness cannot be reported as a stable view.
                from qryptpath import offline_inventory_supervisor as supervisor
                actual_head=supervisor.witness_head(witness)
                with patch.object(supervisor,"witness_head",side_effect=[actual_head,actual_head,"000005:"+("0"*64)]):
                    with self.assertRaisesRegex(ValueError,"witness advanced"):live()
                self.assertEqual((pending/"snapshot-0001.qpr").read_bytes(),b"synthetic partial write")
            finally:
                (pending/"snapshot-0001.qpr").unlink()
                pending.rmdir()
        self.assertEqual(before,{p:p.read_bytes() for d in (root,witness) for p in d.rglob("*") if p.is_file()})
        self.assertEqual(live(),result)
        print("OFFLINE_ACTIVE_MONITORING_OK writer_locks_held=true partial_cycle_ignored=true moving_witness_refused=true")







    def test_inventory_supervisor_system_lock_process_death(self):
        import os,subprocess,sys
        from qryptpath.offline_inventory_supervisor import supervise,supervisor_lock,LOCK
        from qryptpath.offline_observation_register import encode
        if os.name not in ("nt","posix"):self.skipTest("native file locks required")
        source=self.base/"lock-packages"
        source.write_bytes(b"Package: openssl\nStatus: install ok installed\nVersion: 3.0.1\nArchitecture: amd64\n\n")
        raw=encode(dict(schema="qryptpath-local-collection-1",tenant="lab",machine="machine-a",tasks=[dict(kind="dpkg",path=str(source.resolve()))]))
        root=self.base/"lock-history";root.mkdir(mode=0o700)
        witness=self.base/"lock-witness";witness.mkdir(mode=0o700)
        password="synthetic crash lock passphrase"
        kw=dict(interval_seconds=60,max_cycles=1,authorized=True,anchor_directory=witness,system_lock=True)
        first=list(supervise(raw,root,password,**kw))[0]
        self.assertEqual(first["sequence"],1)
        snapshot=root/"cycle-000001"/"snapshot-0001.qpr"
        original=snapshot.read_bytes()
        program=("from pathlib import Path; import sys; "
                 "from qryptpath.offline_inventory_supervisor import supervisor_lock; "
                 "lock=supervisor_lock(Path(sys.argv[1]),system_lock=True); "
                 "lock.__enter__(); print('LOCKED',flush=True); sys.stdin.read()")
        child=subprocess.Popen([sys.executable,"-B","-c",program,str(root)],stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            self.assertEqual(child.stdout.readline().strip(),b"LOCKED")
            with self.assertRaises(OSError):list(supervise(raw,root,password,**kw))
            self.assertFalse((root/"cycle-000002").exists())
        finally:
            child.kill()
            child.communicate(timeout=15)
        self.assertTrue((root/LOCK).is_file())
        second=list(supervise(raw,root,password,**kw))[0]
        self.assertEqual(second["sequence"],2)
        self.assertEqual(snapshot.read_bytes(),original)
        self.assertTrue((witness/LOCK).is_file())
        with supervisor_lock(witness,system_lock=True):
            with self.assertRaises(OSError):list(supervise(raw,root,password,**kw))
        with self.assertRaises(OSError):list(supervise(raw,root,password,**dict(kw,system_lock=False)))
        # A legacy directory remains a manual-review case.
        legacy=self.base/"legacy-lock";legacy.mkdir(mode=0o700)
        (legacy/LOCK).mkdir()
        # Windows may deny opening a directory before O_EXCL reports existence.
        # Either exception must reject acquisition without changing the legacy lock.
        with self.assertRaises((ValueError,OSError)):
            with supervisor_lock(legacy,system_lock=True):self.fail("legacy lock accepted")
        self.assertTrue((legacy/LOCK).is_dir())
        self.assertFalse(list((legacy/LOCK).iterdir()))
        invalid=self.base/"invalid-lock";invalid.mkdir(mode=0o700)
        invalid_lock=invalid/LOCK
        invalid_lock.write_bytes(b"unexpected legacy content")
        with self.assertRaises((ValueError,OSError)):
            with supervisor_lock(invalid,system_lock=True):self.fail("nonempty lock accepted")
        self.assertEqual(invalid_lock.read_bytes(),b"unexpected legacy content")
        (root/"cycle-000003").mkdir()
        with self.assertRaises(ValueError):list(supervise(raw,root,password,**kw))
        self.assertFalse((root/"cycle-000004").exists())
        self.assertEqual(snapshot.read_bytes(),original)
        print("OFFLINE_NATIVE_PROCESS_LOCK_OK killed_process=true concurrent_writer_refused=true incomplete_cycle_refused=true")

    def test_windows_logon_task_export(self):
        import os,subprocess
        from xml.etree import ElementTree as ET
        from qryptpath.offline_windows_task import task_xml,current_sid,NS
        sid="S-1-5-21-111-222-333-1001"
        args=dict(sid=sid,python=r"C:\Program Files\Python\python.exe",
                  working_directory=r"C:\QryptPath source",manifest=r"C:\Private\manifest & scope.json",
                  history=r"C:\Inventory history",witness=r"D:\Witness",secret=r"C:\Private\secret.qps",
                  interval_seconds=60,authorized=True)
        raw=task_xml(**args);root=ET.fromstring(raw)
        ns={"t":NS}
        def value(path):return root.findtext(path,namespaces=ns)
        self.assertEqual(value("t:Triggers/t:LogonTrigger/t:UserId"),sid)
        self.assertEqual(value("t:Principals/t:Principal/t:UserId"),sid)
        self.assertEqual(value("t:Principals/t:Principal/t:LogonType"),"InteractiveToken")
        self.assertEqual(value("t:Principals/t:Principal/t:RunLevel"),"LeastPrivilege")
        self.assertEqual(value("t:Settings/t:MultipleInstancesPolicy"),"IgnoreNew")
        self.assertEqual(value("t:Settings/t:ExecutionTimeLimit"),"PT0S")
        self.assertEqual(value("t:Actions/t:Exec/t:Command"),args["python"])
        command=value("t:Actions/t:Exec/t:Arguments")
        for flag in ("--authorized","--system-lock","--require-private-windows-acl","--windows-secret-file"):
            self.assertIn(flag,command)
        self.assertIn('"C:\\Private\\manifest & scope.json"',command)
        self.assertNotIn("--supervisor-secret-pipe",command)
        self.assertNotIn("--provision-windows-secret",command)
        with self.assertRaises(PermissionError):task_xml(**dict(args,authorized=False))
        for change in (dict(sid="S-1-5-18"),dict(history=r"C:\Private",witness=r"C:\Private\witness"),
                       dict(manifest=r"\\server\share\scope.json"),dict(secret=r"C:\%TEMP%\secret.qps"),
                       dict(interval_seconds=1),dict(python=r"C:\Windows\cmd.exe")):
            with self.assertRaises(ValueError):task_xml(**dict(args,**change))
        if os.name=="nt":
            # Parse through the real Task Scheduler COM service, without registering a task.
            actual=task_xml(**dict(args,sid=current_sid()))
            xml=self.base/"logon-task.xml";xml.write_bytes(actual)
            script=r"""
$ErrorActionPreference='Stop'
$type=[type]::GetTypeFromProgID('Schedule.Service')
$service=[Activator]::CreateInstance($type)
$service.Connect()
$task=$service.NewTask(0)
$task.XmlText=[System.IO.File]::ReadAllText($env:QRYPTPATH_TASK_XML)
if ($task.Principal.LogonType -ne 3 -or $task.Principal.RunLevel -ne 0 -or
    $task.Triggers.Count -ne 1 -or $task.Triggers.Item(1).Type -ne 9 -or
    $task.Actions.Count -ne 1) {exit 2}
"""
            result=subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-Command",script],
                                  env=dict(os.environ,QRYPTPATH_TASK_XML=str(xml)),capture_output=True,timeout=25)
            self.assertEqual(result.returncode,0,(result.stdout,result.stderr))
        print("OFFLINE_WINDOWS_LOGON_TASK_OK least_privilege=true registration=false")

    def test_native_automatic_inventory_export_consent(self):
        if os.name!="nt":self.skipTest("Windows task preparation")
        import tkinter as tk
        from qryptpath.offline_periodic_collection import MIN_INTERVAL
        root=tk.Tk()
        try:
            app=build_desktop(root)
            paths=[str(self.base/n) for n in ("scope.json","vault.qps","history","witness","task.xml")]
            def exercise(consent,export):
                with patch("tkinter.messagebox.askyesno",side_effect=consent), \
                     patch("tkinter.filedialog.askopenfilename",side_effect=paths[:2]), \
                     patch("tkinter.filedialog.askdirectory",side_effect=paths[2:4]), \
                     patch("tkinter.simpledialog.askinteger",return_value=MIN_INTERVAL), \
                     patch("tkinter.filedialog.asksaveasfilename",return_value=paths[4]):
                    app.export_automatic_inventory()
            with patch("qryptpath.offline_windows_task.export_logon_task") as export:
                exercise([True,False],export)
                export.assert_not_called()
                exercise([True,True],export)
                export.assert_called_once_with(paths[0],paths[2],paths[3],paths[1],MIN_INTERVAL,paths[4],authorized=True)
                self.assertIn("Aucune tâche enregistrée",app.status.get())
                export.reset_mock()
                def revoke(**kwargs):
                    app.lock()
                    return paths[0]
                with patch("tkinter.messagebox.askyesno",return_value=True),patch("tkinter.filedialog.askopenfilename",side_effect=revoke):
                    app.export_automatic_inventory()
                export.assert_not_called()
            self.assertFalse((self.base/"task.xml").exists())
            print("OFFLINE_NATIVE_AUTOMATION_EXPORT_UI_OK consent_required=true revoked_session_refused=true registration=false")
        finally:root.destroy()

    def test_native_automatic_inventory_activation_consent(self):
        if os.name!="nt":self.skipTest("Windows task activation")
        import tkinter as tk
        from qryptpath.offline_periodic_collection import MIN_INTERVAL
        root=tk.Tk()
        try:
            app=build_desktop(root)
            paths=[str(self.base/n) for n in ("scope.json","vault.qps","history","witness")]
            def exercise(consent):
                with patch("tkinter.messagebox.askyesno",side_effect=consent), \
                     patch("tkinter.filedialog.askopenfilename",side_effect=paths[:2]), \
                     patch("tkinter.filedialog.askdirectory",side_effect=paths[2:]), \
                     patch("tkinter.simpledialog.askinteger",return_value=MIN_INTERVAL), \
                     patch("tkinter.filedialog.asksaveasfilename") as save:
                    app.activate_automatic_inventory()
                    save.assert_not_called()
            with patch("qryptpath.offline_windows_task.register_logon_task",return_value="QryptPath-Inventory-test") as register, \
                 patch("qryptpath.offline_windows_task.export_logon_task") as export:
                exercise([True,False])
                register.assert_not_called()
                exercise([True,True])
                register.assert_called_once_with(paths[0],paths[2],paths[3],paths[1],MIN_INTERVAL,authorized=True)
                self.assertIn("Aucune collecte lancée maintenant",app.status.get())
                register.reset_mock()
                register.side_effect=OSError("ambiguous registration")
                exercise([True,True])
                self.assertIn("résultat incertain",app.status.get())
                register.reset_mock()
                with patch("tkinter.messagebox.askyesno",side_effect=[True,False]), \
                     patch("tkinter.filedialog.askopenfilename",side_effect=paths[:2]), \
                     patch("tkinter.filedialog.askdirectory",side_effect=paths[2:]), \
                     patch("tkinter.simpledialog.askinteger",side_effect=lambda *a,**k:(app.lock(),MIN_INTERVAL)[1]):
                    app.activate_automatic_inventory()
                register.assert_not_called()
                export.assert_not_called()
            print("OFFLINE_NATIVE_AUTOMATION_ACTIVATION_UI_OK consent_required=true revoked_session_refused=true ambiguous_result_reported=true")
        finally:root.destroy()

    def test_native_automatic_inventory_management_consent(self):
        if os.name!="nt":self.skipTest("Windows task management")
        import tkinter as tk
        root=tk.Tk()
        try:
            app=build_desktop(root)
            manifest=str(self.base/"scope.json")
            ready=dict(name="QryptPath-Inventory-test",exists=True,enabled=True,state=3,running_instances=0)
            disabled=dict(ready,enabled=False,state=1,running_instances=1)
            with patch("tkinter.filedialog.askopenfilename",return_value=manifest), \
                 patch("qryptpath.offline_windows_task.manage_logon_task",return_value=ready) as manage:
                app.automatic_inventory_status()
                manage.assert_called_once_with(manifest,authorized=True)
                self.assertIn("Démarrages futurs : autorisés",app.status.get())
                manage.reset_mock()
                with patch("tkinter.messagebox.askyesno",return_value=False):
                    app.disable_automatic_inventory()
                manage.assert_called_once_with(manifest,authorized=True)
                manage.reset_mock()
                manage.side_effect=[ready,disabled]
                with patch("tkinter.messagebox.askyesno",return_value=True):
                    app.disable_automatic_inventory()
                self.assertEqual(manage.call_count,2)
                manage.assert_called_with(manifest,operation="disable",authorized=True)
                self.assertIn("Démarrages futurs : désactivés",app.status.get())
                self.assertIn("Instances actives : 1",app.status.get())
                manage.reset_mock()
                manage.side_effect=None
                def revoke(*args,**kwargs):
                    app.lock()
                    return True
                with patch("tkinter.messagebox.askyesno",side_effect=revoke):
                    app.disable_automatic_inventory()
                manage.assert_called_once_with(manifest,authorized=True)
                manage.reset_mock()
                manage.return_value=dict(ready,exists=False,enabled=False,state=None)
                app.automatic_inventory_status()
                self.assertIn("Aucune tâche",app.status.get())
            print("OFFLINE_NATIVE_AUTOMATION_MANAGEMENT_UI_OK consent_required=true active_instances_reported=true revoked_session_refused=true")
        finally:root.destroy()

    def test_native_automatic_inventory_stop_resume_consent(self):
        if os.name!="nt":self.skipTest("Windows stop and resume UI")
        import tkinter as tk
        root=tk.Tk()
        try:
            app=build_desktop(root)
            manifest,history,witness,secret=[str(self.base/n) for n in ("scope.json","history","witness","vault.qps")]
            with patch("tkinter.filedialog.askdirectory",return_value=history), \
                 patch("qryptpath.offline_inventory_supervisor.request_supervisor_stop") as stop:
                with patch("tkinter.messagebox.askyesno",return_value=False):
                    app.stop_automatic_inventory()
                stop.assert_not_called()
                with patch("tkinter.messagebox.askyesno",return_value=True):
                    app.stop_automatic_inventory()
                stop.assert_called_once_with(history,authorized=True)
                self.assertIn("Arrêt demandé",app.status.get())
                stop.reset_mock()
                def revoke(*args,**kwargs):
                    app.lock()
                    return True
                with patch("tkinter.messagebox.askyesno",side_effect=revoke):
                    app.stop_automatic_inventory()
                stop.assert_not_called()
            def resume(consent):
                with patch("tkinter.filedialog.askopenfilename",side_effect=[manifest,secret]), \
                     patch("tkinter.filedialog.askdirectory",side_effect=[history,witness]), \
                     patch("tkinter.messagebox.askyesno",side_effect=consent):
                    app.resume_automatic_inventory()
            with patch("qryptpath.offline_inventory_supervisor.clear_windows_supervisor_stop",
                       return_value=dict(stop_request_cleared=True,sequence=4)) as clear:
                resume([False])
                clear.assert_not_called()
                resume([True])
                clear.assert_called_once_with(manifest,history,witness,secret,authorized=True)
                self.assertIn("cycle 4",app.status.get())
                clear.reset_mock()
                resume(revoke)
                clear.assert_not_called()
                clear.side_effect=ValueError("integrity check failed")
                resume([True])
                self.assertIn("Reprise non confirmée",app.status.get())
            print("OFFLINE_NATIVE_STOP_RESUME_UI_OK consent_required=true revoked_session_refused=true integrity_failure_reported=true")
        finally:root.destroy()

    def test_native_authenticated_inventory_monitor(self):
        if os.name!="nt":self.skipTest("Windows monitoring UI")
        import tkinter as tk
        import time
        from tkinter import ttk
        root=tk.Tk()
        try:
            app=build_desktop(root)
            manifest,history,witness,secret=[str(self.base/n) for n in ("scope.json","history","witness","vault.qps")]
            result=dict(sequence=4,head_anchor="000004:"+("1"*64),latest_cycle_authenticated=True,comparison_authenticated=True,
                        collected_at="2026-12-01T10:00:00+00:00",stop_requested=True,
                        observations=7,changes=dict(newly_observed=2,changed=1,not_reobserved=3),
                        alerts=dict(active={"expired":2},new={"expired":1},no_longer_observed={}))
            def open_view(consent):
                with patch("tkinter.filedialog.askopenfilename",side_effect=[manifest,secret]), \
                     patch("tkinter.filedialog.askdirectory",side_effect=[history,witness]), \
                     patch("tkinter.messagebox.askyesno",side_effect=consent):
                    app.open_inventory_monitor()
            def descendants(widget):
                for child in widget.winfo_children():
                    yield child
                    yield from descendants(child)
            with patch("qryptpath.offline_inventory_supervisor.inspect_windows_inventory",return_value=result) as inspect:
                open_view([False])
                inspect.assert_not_called()
                self.assertIsNone(app.monitor_window)
                open_view([True])
                inspect.assert_called_once_with(manifest,history,witness,secret,authorized=True,allow_active=True)
                w=app.monitor_window
                self.assertIsNotNone(w)
                root.update()
                widgets=list(descendants(w))
                tree=next(x for x in widgets if isinstance(x,ttk.Treeview))
                self.assertEqual(len(tree.get_children()),1)
                self.assertEqual(tuple(map(str,tree.item(tree.get_children()[0],"values"))),
                                 ("Certificats expirés","2","1","0"))
                button=next(x for x in widgets if isinstance(x,ttk.Button) and x.cget("text")=="Actualiser")
                def refresh():
                    button.invoke()
                    app.monitor_worker.join(10)
                    self.assertFalse(app.monitor_worker.is_alive())
                    deadline=time.monotonic()+3
                    while str(button.cget("state"))=="disabled" and time.monotonic()<deadline:
                        root.update()
                        time.sleep(.01)
                    self.assertEqual(str(button.cget("state")),"normal")
                inspect.return_value=dict(result,sequence=5,head_anchor="000005:"+("2"*64),
                    alerts=dict(active={"expired":4},new={"expired":2},no_longer_observed={}))
                refresh()
                self.assertEqual(tuple(map(str,tree.item(tree.get_children()[0],"values"))),
                                 ("Certificats expirés","4","2","0"))
                # A regressed or replaced committed head cannot be displayed.
                inspect.return_value=result
                refresh()
                self.assertFalse(tree.get_children())
                app.lock()
                self.assertIsNone(app.monitor_window)
                inspect.reset_mock()
                inspect.return_value=dict(result,comparison_authenticated=False)
                open_view([True])
                self.assertIsNone(app.monitor_window)
                self.assertIn("Surveillance indisponible",app.status.get())
                inspect.reset_mock()
                def revoke(*args,**kwargs):
                    app.lock()
                    return True
                open_view(revoke)
                inspect.assert_not_called()
            print("OFFLINE_NATIVE_MONITOR_UI_OK authenticated_only=true aggregate_alerts=true locked_view_closed=true refresh_verified=true regressed_head_refused=true")
        finally:root.destroy()

    def test_periodic_supervisor_pipe(self):
        import subprocess,sys
        from qryptpath.offline_observation_register import encode
        from qryptpath.offline_register_crypto import open_register
        p=self.base/"supervisor-status"
        p.write_bytes(b"Package: openssl\nStatus: install ok installed\nVersion: 3.0.1\nArchitecture: amd64\n\n")
        m=self.base/"supervisor-manifest.json"
        m.write_bytes(encode(dict(schema="qryptpath-local-collection-1",tenant="lab",machine="machine-a",tasks=[dict(kind="dpkg",path=str(p.resolve()))])))
        password="synthetic supervisor passphrase"
        out=self.base/"supervised"
        command=[sys.executable,"-B","-m","qryptpath.offline_periodic_collection",str(m),"--new-run-directory",str(out),"--cycles","1","--interval-seconds","60"]
        def execute(flags,secret):
            return subprocess.run(command+flags,input=secret,capture_output=True,timeout=30)
        for flags,secret in ((["--checkpoint","--supervisor-secret-pipe"],password.encode()+b"\n"),(["--authorized","--supervisor-secret-pipe"],password.encode()+b"\n"),(["--authorized","--checkpoint"],password.encode()+b"\n"),(["--authorized","--checkpoint","--supervisor-secret-pipe"],b"short\n"),(["--authorized","--checkpoint","--supervisor-secret-pipe"],password.encode()+b"\nextra\n")):
            r=execute(flags,secret);self.assertEqual(r.returncode,2,(r.stdout,r.stderr))
            self.assertFalse(out.exists())
        flags=["--authorized","--checkpoint","--supervisor-secret-pipe"]
        r=execute(flags,password.encode()+b"\n")
        self.assertEqual(r.returncode,0,(r.stdout,r.stderr))
        self.assertNotIn(password.encode(),r.stdout+r.stderr)
        self.assertTrue(json.loads(r.stdout)["checkpoint_saved"])
        self.assertTrue((out/"checkpoint-0001.qpc").is_file())
        reg=open_register((out/"snapshot-0001.qpr").read_bytes(),"lab",password,authorized=True)
        self.assertEqual(len(reg.snapshot()["rows"]),1)
        print("OFFLINE_SUPERVISOR_PIPE_OK real_subprocess=true secret_not_echoed=true unauthorized_refused=true checkpoint_saved=true")

    def test_periodic_checkpoint_resume(self):
        from qryptpath.offline_periodic_collection import run
        from qryptpath.offline_collection_checkpoint import load_checkpoint
        from qryptpath.offline_observation_register import encode
        p=self.base/"checkpoint-status"
        def write(version):
            p.write_text(f"Package: openssl\nStatus: install ok installed\nVersion: {version}\nArchitecture: amd64\n\n",encoding="utf-8")
        write("3.0.1")
        d=dict(schema="qryptpath-local-collection-1",tenant="lab",machine="machine-a",tasks=[dict(kind="dpkg",path=str(p.resolve()))])
        raw=encode(d);password="synthetic checkpoint passphrase"
        first=self.base/"checkpoint-first"
        receipt=list(run(raw,first,password,cycles=1,interval_seconds=60,authorized=True,checkpoint=True))[0]
        self.assertTrue(receipt["checkpoint_saved"])
        cp=first/"checkpoint-0001.qpc";original=cp.read_bytes()
        self.assertNotIn(b"openssl",original)
        write("3.0.2")
        second=self.base/"checkpoint-second"
        r=list(run(raw,second,password,cycles=1,interval_seconds=60,authorized=True,checkpoint=True,resume_from=cp))[0]
        self.assertEqual(r["changes"]["changed"],1)
        self.assertFalse(r["alerts"]["baseline"])
        self.assertEqual(cp.read_bytes(),original)
        denied=self.base/"checkpoint-denied"
        for invalid in (encode(dict(d,machine="machine-b")),encode(dict(d,tenant="other"))):
            with self.assertRaises(PermissionError):list(run(invalid,denied,password,cycles=1,interval_seconds=60,authorized=True,checkpoint=True,resume_from=cp))
        self.assertFalse(denied.exists())
        bad=self.base/"tampered.qpc";bad.write_bytes(original[:-1]+bytes([original[-1]^1]))
        with self.assertRaises(PermissionError):load_checkpoint(bad,raw,password,authorized=True)
        with self.assertRaises(PermissionError):load_checkpoint(cp,raw,"different valid passphrase",authorized=True)
        with self.assertRaises(PermissionError):load_checkpoint(cp,raw,password)
        print("OFFLINE_CHECKPOINT_RESUME_OK scope_bound=true authenticated=true changed_detected=true prior_unchanged=true")

    def test_periodic_alert_transitions(self):
        from datetime import datetime,timezone
        from qryptpath.offline_inventory_alerts import alert_summary
        from qryptpath.offline_observation_register import ObservationRegister,encode
        r=ObservationRegister("demo-only")
        r.add("machine-a",encode(dict(schema="qryptpath-windows-pki-1",location="LocalMachine",store="Root",total=1,rows=[dict(sha256="a"*64,public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11",key_bits=2048,not_before="2020-01-01T00:00:00Z",not_after="2030-01-01T00:00:00Z",ca_declared=True,key_usage_mask=6)])),authorized=True)
        dt=lambda y,m,d:datetime(y,m,d,tzinfo=timezone.utc)
        a=alert_summary(r,dt(2029,1,1))
        self.assertEqual(a["new"],{"classical-review":1})
        b=alert_summary(r,dt(2029,11,1),previous=r,previous_as_of=dt(2029,1,1))
        self.assertEqual(b["new"],{"renewal-review":1})
        c=alert_summary(r,dt(2029,11,2),previous=r,previous_as_of=dt(2029,11,1))
        self.assertEqual(c["new"],{})
        d=alert_summary(r,dt(2030,1,2),previous=r,previous_as_of=dt(2029,11,2))
        self.assertEqual(d["new"],{"expired":1})
        self.assertEqual(d["no_longer_observed"],{"renewal-review":1})
        self.assertFalse(d["resolution_verified"])
        self.assertNotIn("machine-a",str(d))
        with self.assertRaises(ValueError):alert_summary(r,dt(2029,1,1),previous=r,previous_as_of=dt(2030,1,2))
        with self.assertRaises(ValueError):alert_summary(r,dt(2030,1,2),previous=ObservationRegister("other"),previous_as_of=dt(2029,1,1))
        print("OFFLINE_PERIODIC_ALERTS_OK renewal_transition=true expiry_transition=true duplicate_suppressed=true aggregate_only=true")

    def test_periodic_local_collection_and_changes(self):
        from qryptpath.offline_periodic_collection import run,compare
        from qryptpath.offline_observation_register import encode,ObservationRegister
        from qryptpath.offline_register_crypto import open_register
        source=self.base/"package-status"
        def package(name,version):
            return f"Package: {name}\nStatus: install ok installed\nVersion: {version}\nArchitecture: amd64\n\n"
        source.write_text(package("openssl","3.0.1")+package("libssl3","3.0.1"),encoding="utf-8")
        raw=encode(dict(schema="qryptpath-local-collection-1",tenant="demo-only",machine="machine-a",tasks=[dict(kind="dpkg",path=str(source.resolve()))]))
        password="synthetic periodic test passphrase"
        out=self.base/"periodic"
        with self.assertRaises(PermissionError):list(run(raw,out,password,cycles=2,interval_seconds=60))
        self.assertFalse(out.exists())
        def change(seconds):
            self.assertEqual(seconds,60)
            source.write_text(package("openssl","3.0.2")+package("libnss3","3.99"),encoding="utf-8")
        with patch("qryptpath.offline_periodic_collection.time.sleep",side_effect=change):
            receipts=list(run(raw,out,password,cycles=2,interval_seconds=60,authorized=True))
        self.assertIsNone(receipts[0]["changes"])
        self.assertTrue(receipts[0]["alerts"]["baseline"])
        self.assertFalse(receipts[1]["alerts"]["baseline"])
        self.assertEqual(receipts[1]["changes"],dict(newly_observed=1,not_reobserved=1,changed=1,unchanged=0,deletion_verified=False,migration_authorized=False))
        files=sorted(out.iterdir());self.assertEqual([p.name for p in files],["snapshot-0001.qpr","snapshot-0002.qpr"])
        first,second=[open_register(p.read_bytes(),"demo-only",password,authorized=True) for p in files]
        self.assertEqual(compare(first,second),receipts[1]["changes"])
        with self.assertRaises(ValueError):compare(first,ObservationRegister("other"))
        with self.assertRaises(ValueError):list(run(raw,out,password,cycles=1,interval_seconds=60,authorized=True))
        failed=self.base/"periodic-failed"
        def break_source(seconds):source.write_text("invalid record",encoding="utf-8")
        with patch("qryptpath.offline_periodic_collection.time.sleep",side_effect=break_source):
            with self.assertRaises(ValueError):list(run(raw,failed,password,cycles=2,interval_seconds=60,authorized=True))
        self.assertEqual([p.name for p in failed.iterdir()],["snapshot-0001.qpr"])
        print("OFFLINE_PERIODIC_COLLECTION_OK actual_collectors=true encrypted_snapshots=2 changes_detected=true incomplete_cycle_refused=true timing_simulated=true")

    def test_resource_view_native(self):
        import tkinter as tk
        root=tk.Tk()
        try:
            app=build_desktop(root)
            self.assertEqual(str(app.resource_button.cget("state")),"disabled")
            app.file.set(str(self.csv));app.tenant.set("demo-only");app.authorized.set(True)
            app.analyze_button.invoke();app.resource_button.invoke()
            root.update()
            v=app.resource_view
            self.assertIsNotNone(v)
            self.assertEqual(len(v.tree.get_children()),5)
            v.calculate();self.assertIsNone(v.result)
            v.team.set("ops");v.capacity.set("1");v.set_team()
            v.assign_all()
            v.team.set("security");v.capacity.set("2");v.set_team()
            v.tree.selection_set("gateway");v.assign_selected()
            v.calculate();self.assertIsNotNone(v.result,v.status.get())
            self.assertEqual(v.result["scheduled_months"],18)
            self.assertEqual(v.assignments["gateway"],"security")
            p=self.base/"resources.json"
            with patch("tkinter.messagebox.askyesno",return_value=True),patch("tkinter.filedialog.asksaveasfilename",return_value=str(p)):
                v.export()
            self.assertEqual(json.loads(p.read_bytes()),v.result)
            stale=self.base/"stale-resources.json"
            def change(**kw):
                v.team.set("ops");v.capacity.set("2");v.set_team()
                return str(stale)
            with patch("tkinter.messagebox.askyesno",return_value=True),patch("tkinter.filedialog.asksaveasfilename",side_effect=change):
                v.export()
            self.assertFalse(stale.exists());self.assertIsNone(v.result)
            self.assertEqual(str(v.export_button.cget("state")),"disabled")
            v.calculate();self.assertIsNotNone(v.result)
            app.lock()
            self.assertTrue(v.revoked);self.assertIsNone(v.result)
            self.assertEqual(v.assets,[]);self.assertEqual(v.assignments,{})
            self.assertEqual(v.capacities,{})
            self.assertIsNone(app.resource_window)
            self.assertEqual(str(app.resource_button.cget("state")),"disabled")
            with self.assertRaises(ValueError):app.session.resources({}, {})
            print("OFFLINE_RESOURCE_GUI_OK assignments=true export=true stale_refused=true lock_revoked=true")
        finally:root.destroy()

    def test_capacity_limited_resource_plan(self):
        from qryptpath.msp_pilot import assess
        from qryptpath.offline_resource_plan import resource_plan
        def asset(k,d,deps=(),c=30):
            return dict(id=k,role="key-establishment",algorithm="RSA",duration_months=d,
                        confidentiality_months=c,criticality=3,depends_on=list(deps),evidence="lab")
        doc=dict(tenant="lab",assets=[asset("a",4),asset("b",3),asset("gate",0,("a",)),
                                     asset("c",2,("gate",)),asset("d",1,("b",))])
        raw=json.dumps(doc).encode()
        r=assess(raw,"json",[6,12])
        original=json.dumps(r,sort_keys=True)
        assign=dict(a="ops",b="ops",gate="ops",c="security",d="security")
        one=resource_plan(r,dict(ops=1,security=1),assign)
        two=resource_plan(r,dict(ops=2,security=1),assign)
        self.assertEqual((one["dependency_only_months"],one["scheduled_months"],one["additional_months"]),(6,8,2))
        self.assertEqual((two["scheduled_months"],two["additional_months"]),(6,0))
        self.assertEqual({x["team"]:x["peak_slots"] for x in one["teams"]},dict(ops=1,security=1))
        rows={x["id"]:x for x in one["rows"]}
        self.assertEqual((rows["gate"]["start_month"],rows["gate"]["finish_month"]),(4,4))
        self.assertEqual(rows["b"]["capacity_delay_months"],4)
        self.assertEqual(rows["b"]["scenario_margin_months"],[25,31])
        self.assertFalse(one["optimality_proven"]);self.assertFalse(one["migration_authorized"])
        self.assertEqual(json.dumps(r,sort_keys=True),original)
        self.assertEqual(one,resource_plan(r,dict(security=1,ops=1),dict(reversed(list(assign.items())))))
        for caps,assignments in ((dict(ops=0,security=1),assign),(dict(ops=True,security=1),assign),
                                  (dict(ops=1),assign),(dict(ops=1,security=1),dict(a="ops"))):
            with self.assertRaises(ValueError):resource_plan(r,caps,assignments)
        # Simultaneous completion and zero-length chains never consume capacity.
        z=assess(json.dumps(dict(tenant="lab",assets=[asset("z",0),asset("z2",0,("z",))])).encode(),"json",[6,12])
        result=resource_plan(z,dict(ops=1),dict(z="ops",z2="ops"))
        self.assertEqual(result["scheduled_months"],0)
        self.assertEqual(result["teams"][0]["peak_slots"],0)
        from qryptpath.offline_resource_plan import main
        inp=self.base/"capacity-input.json";inp.write_bytes(raw)
        config=self.base/"capacity-config.json"
        config.write_text(json.dumps(dict(capacities=dict(ops=1,security=1),assignments=assign)))
        out=self.base/"capacity-result.json"
        args=[str(inp),"--horizon","6","12","--resources",str(config),"--output",str(out)]
        self.assertEqual(main(args),2)
        self.assertFalse(out.exists())
        self.assertEqual(main(args+["--authorized"]),2)
        self.assertFalse(out.exists())
        self.assertEqual(main(args+["--authorized","--plaintext-confirmed"]),0)
        self.assertEqual(json.loads(out.read_bytes()),one)
        self.assertEqual(main(args+["--authorized","--plaintext-confirmed"]),2)
        self.assertEqual(inp.read_bytes(),raw)
        print("OFFLINE_RESOURCE_PLAN_OK dependency_only=6 constrained=8 increased_capacity=6")


    def test_scenario_exposure_review_policy(self):
        import copy
        from qryptpath.msp_pilot import assess,REVIEW_POLICY
        from qryptpath.msp_dashboard import dashboard
        def asset(name,conf,criticality=3,role="key-establishment",alg="RSA",deps=None,duration=10):
            return dict(id=name,role=role,algorithm=alg,duration_months=duration,
                        confidentiality_months=conf,criticality=criticality,depends_on=deps or [],evidence="synthetic")
        assets=[asset("negative",0,5),asset("boundary",50),asset("some",75),
                asset("all",120,1),asset("unknown-duration",None,5),
                asset("signature",None,4,role="signature"),
                asset("uncertain",None,5,role="unknown",alg="unknown"),
                asset("prerequisite",None,1,role="symmetric",alg="AES-256",duration=20),
                asset("dependent",45,3,deps=["prerequisite"])]
        raw=json.dumps(dict(tenant="lab",assets=assets)).encode()
        r=assess(raw,"json",[60,120])
        expected=["all","some","dependent","boundary","unknown-duration","signature","negative","uncertain","prerequisite"]
        self.assertEqual(r["review_policy"],REVIEW_POLICY)
        self.assertEqual(r["review_order"],expected)
        self.assertEqual([x["id"] for x in dashboard(r,"lab")["rows"]],expected)
        self.assertFalse(r["evidence_verified"]);self.assertFalse(r["migration_authorized"])
        bad=copy.deepcopy(r);bad["review_order"]=list(reversed(expected))
        with self.assertRaises(ValueError):dashboard(bad,"lab")
        bad=copy.deepcopy(r);bad["review_policy"]="unrecognized"
        with self.assertRaises(ValueError):dashboard(bad,"lab")
        legacy=copy.deepcopy(r);del legacy["review_policy"]
        from qryptpath.msp_pilot import CLASS_ORDER
        legacy["review_order"]=[x["id"] for x in sorted(legacy["analysis"]["assets"],key=lambda x:(CLASS_ORDER[x["classification"]],-x["criticality"],x["id"]))]
        self.assertEqual([x["id"] for x in dashboard(legacy,"lab")["rows"]],legacy["review_order"])
        self.assertEqual(assess(json.dumps(dict(tenant="lab",assets=list(reversed(assets)))).encode(),"json",[60,120])["review_order"],expected)

    def test_rpm_inventory_native(self):
        import tkinter as tk
        from qryptpath.offline_crypto_components import parse_snapshot
        from qryptpath.offline_observation_register import ObservationRegister
        p=self.base/"rpm.tsv"
        raw=b"openssl-libs\t1:3.2.2-8.el9\tx86_64\nopenssl-libs\t1:3.2.2-8.el9\ti686\nnss-softokn-freebl\t0:3.101-2.el9\tx86_64\n"
        p.write_bytes(raw)
        root=tk.Tk()
        try:
            app=build_desktop(root);app.open_editor()
            e=app.editor;e.components_button.invoke();a=e.acquisition
            with patch("tkinter.filedialog.askopenfilename",return_value=str(p)) as choose:
                a.load();choose.assert_not_called()
                a.consent.set(True);a.load()
            self.assertIsNotNone(a.report,a.status.get())
            self.assertEqual(len(a.tree.get_children()),3)
            self.assertEqual(e.model.snapshot()["assets"],[])
            out=self.base/"rpm-export.json"
            with patch("tkinter.messagebox.askyesno",return_value=True),patch("tkinter.filedialog.asksaveasfilename",return_value=str(out)):
                a.export()
            report=parse_snapshot(out.read_bytes())
            self.assertEqual(report["total"],3)
            self.assertEqual({x["architecture"] for x in report["rows"]},{"x86_64","i686"})
            self.assertEqual({x["source"] for x in report["rows"]},{"rpm-query"})
            registry=ObservationRegister("lab")
            registry.add("rpm-host",out.read_bytes(),authorized=True)
            self.assertEqual(len(registry.snapshot()["rows"]),3)
            bad=self.base/"bad.tsv";bad.write_bytes(raw[:-1])
            with patch("tkinter.filedialog.askopenfilename",return_value=str(bad)):a.load()
            self.assertIsNone(a.report)
            self.assertEqual(len(a.tree.get_children()),0)
            self.assertEqual(str(a.export_button.cget("state")),"disabled")
            with patch("tkinter.filedialog.askopenfilename",return_value=str(p)):a.load()
            self.assertIsNotNone(a.report)
            app.lock()
            self.assertTrue(a.revoked);self.assertIsNone(a.report)
            self.assertEqual(p.read_bytes(),raw)
            print("OFFLINE_RPM_GUI_OK consent=true export=true invalid_clears=true lock_revoked=true")
        finally:root.destroy()

    def test_process_mapping_metadata(self):
        from qryptpath.offline_process_mappings import parse_maps,parse_snapshot,collect,SCHEMA
        raw=(b"1000-2000 r--p 00000000 08:01 10 /usr/lib/libssl.so.3\n"
             b"2000-3000 r-xp 00001000 08:01 10 /usr/lib/libssl.so.3\n"
             b"3000-4000 r--p 00000000 08:01 11 /private/path/libcrypto.so.3 (deleted)\n"
             b"4000-5000 rw-p 00000000 00:00 0 [heap]\n"
             b"5000-6000 r--p 00000000 08:01 12 /private/other.so\n")
        rows=parse_maps(raw)
        self.assertEqual(rows,[dict(library="libcrypto.so.3",deleted=True),dict(library="libssl.so.3",deleted=False)])
        with self.assertRaises(PermissionError):collect(1,"test")
        d=dict(schema=SCHEMA,application="app-a",total=2,rows=rows)
        r=parse_snapshot(json.dumps(d).encode())
        self.assertFalse(r["crypto_operation_verified"]);self.assertFalse(r["version_verified"])
        self.assertNotIn("/private",json.dumps(r))
        d["rows"].append(rows[0]);d["total"]=3
        with self.assertRaises(ValueError):parse_snapshot(json.dumps(d).encode())

    def test_process_mapping_native(self):
        import tkinter as tk
        from qryptpath.offline_process_mappings import SCHEMA
        root=tk.Tk()
        p=self.base/"mappings.json"
        p.write_text(json.dumps(dict(schema=SCHEMA,application="app-a",total=1,rows=[dict(library="libssl.so.3",deleted=False)])))
        try:
            app=build_desktop(root);app.open_editor();e=app.editor
            e.mapping_button.invoke();a=e.acquisition
            with patch("tkinter.filedialog.askopenfilename",return_value=str(p)) as choose:
                a.load();choose.assert_not_called()
                a.consent.set(True);a.load()
            self.assertEqual(len(a.tree.get_children()),1)
            self.assertEqual(e.model.snapshot()["assets"],[])
            app.lock()
            self.assertTrue(a.revoked);self.assertIsNone(a.report)
            print("OFFLINE_PROCESS_MAPPING_GUI_OK metadata_only=true lock_revoked=true")
        finally:root.destroy()

    def test_application_availability_gap_is_not_dependency_change(self):
        from datetime import datetime,timezone
        from qryptpath.offline_observation_register import ObservationRegister,encode
        from qryptpath.offline_periodic_collection import compare
        from qryptpath.offline_inventory_alerts import alert_summary
        from qryptpath.offline_cbom import build_cbom
        old,missing,resumed=(ObservationRegister("lab") for _ in range(3))
        mapping=dict(schema="qryptpath-windows-process-crypto-mappings-1",application="app-a",
                     total=1,rows=[dict(library="libssl-3-x64.dll",deleted=None)])
        absent=dict(schema="qryptpath-windows-application-availability-1",application="app-a",status="not-running")
        for reg in (old,resumed):
            reg.add("machine-a",encode(mapping),authorized=True)
        missing.add("machine-a",encode(absent),authorized=True)
        with self.assertRaises(ValueError):
            missing.add("machine-a",encode(dict(absent,status="denied")),authorized=True)
        restored=ObservationRegister.restore(missing.serialize(),"lab",authorized=True)
        self.assertEqual(restored.snapshot(),missing.snapshot())
        for a,b in ((old,missing),(missing,resumed)):
            d=compare(a,b)
            self.assertEqual((d["newly_observed"],d["not_reobserved"],d["changed"]),(0,0,0))
        # A separate machine's dependency change remains visible.
        old.add("machine-b",encode(mapping),authorized=True)
        self.assertEqual(compare(old,missing)["not_reobserved"],1)
        now=datetime(2026,1,1,tzinfo=timezone.utc)
        alerts=alert_summary(missing,now,previous=old,previous_as_of=now)
        self.assertEqual(alerts["new"],{"application-not-running":1})
        self.assertEqual(alert_summary(resumed,now,previous=missing,previous_as_of=now)["no_longer_observed"],
                         {"application-not-running":1})
        cbom=build_cbom(missing)
        self.assertFalse(cbom["components"])
        self.assertIn("application-unavailable",str(cbom["metadata"]))
        print("OFFLINE_APPLICATION_AVAILABILITY_OK coverage_gap_not_change=true scoped_machine=true alert=true")

    def test_windows_application_scope_real_process(self):
        import sys,ssl
        from qryptpath.offline_windows_mappings import collect_windows,collect_windows_application
        from qryptpath.offline_collection import parse_manifest,collect_manifest
        from qryptpath.offline_observation_register import encode
        if sys.platform!="win32":self.skipTest("Windows application resolution")
        import ctypes,shutil,subprocess,time
        # On Windows a venv launcher can set sys.executable to its own
        # path while the interpreter process actually maps the base image.
        # GetModuleFileNameW(NULL) independently identifies the real image.
        from ctypes import wintypes as w
        get_module=ctypes.WinDLL("kernel32",use_last_error=True).GetModuleFileNameW
        get_module.argtypes=[w.HMODULE,w.LPWSTR,w.DWORD];get_module.restype=w.DWORD
        image=ctypes.create_unicode_buffer(32768)
        count=get_module(None,image,len(image))
        self.assertTrue(0<count<len(image))
        path=str(Path(image.value).resolve(strict=True))
        launcher=str(Path(sys.executable).resolve(strict=True))
        if os.path.normcase(launcher)!=os.path.normcase(path):
            with self.assertRaises(ValueError):
                collect_windows(os.getpid(),"lab",authorized=True,expected_executable=launcher)
            print("OFFLINE_VENV_IMAGE_DISTINCTION_OK launcher_refused=true")
        with self.assertRaises(PermissionError):
            collect_windows_application(path,"lab")
        # Pin and verify the actual interpreter image before reading modules.
        actual=collect_windows(os.getpid(),"lab",authorized=True,expected_executable=path)
        self.assertTrue(any(r["library"].startswith("libssl") for r in actual["rows"]))
        with self.assertRaises(ValueError):
            collect_windows(os.getpid(),"lab",authorized=True,expected_executable=str(self.base/"wrong.exe"))
        # Use a uniquely named disposable copy of the system command
        # interpreter. It only waits for the test's stdin, no shell commands.
        buf=ctypes.create_unicode_buffer(32768)
        self.assertTrue(0<ctypes.windll.kernel32.GetSystemDirectoryW(buf,len(buf))<len(buf))
        unique=self.base/"qryptpath-scope-lab.exe"
        shutil.copyfile(Path(buf.value)/"cmd.exe",unique)
        unique=str(unique.resolve())
        raw=encode(dict(schema="qryptpath-local-collection-1",tenant="lab",machine="native",
                        tasks=[dict(kind="windows-application-mappings",path=unique,alias="lab-app")]))
        self.assertEqual(parse_manifest(raw)["tasks"][0]["alias"],"lab-app")
        from qryptpath.offline_windows_mappings import ApplicationUnavailable
        with self.assertRaises(ApplicationUnavailable):collect_windows_application(unique,"lab-app",authorized=True)
        closed=collect_manifest(raw,authorized=True)
        try:self.assertEqual(closed.snapshot()["rows"][0]["kind"],"application-unavailable")
        finally:closed.clear()
        children=[]
        try:
            def spawn():
                p=subprocess.Popen([unique,"/d","/q","/k"],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                children.append(p);time.sleep(.6)
                self.assertIsNone(p.poll())
                return p
            spawn()
            observation=collect_windows_application(unique,"lab-app",authorized=True)
            self.assertEqual(observation["application"],"lab-app")
            self.assertEqual(set(observation),{"schema","application","total","rows"})
            register=collect_manifest(raw,authorized=True)
            try:self.assertEqual(register.snapshot()["sources"],1)
            finally:register.clear()
            spawn()
            with self.assertRaises(ValueError):collect_windows_application(unique,"lab-app",authorized=True)
        finally:
            for p in children:
                if p.poll() is None:p.terminate()
                p.communicate(timeout=10)
        print("OFFLINE_WINDOWS_APPLICATION_SCOPE_OK exact_image=true real_process=true ambiguous_refused=true no_pid_persistence=true")

    def test_windows_mbedtls_shared_module_names(self):
        from qryptpath.offline_process_mappings import parse_snapshot
        from qryptpath.offline_windows_mappings import normalize_names, SCHEMA
        rows=normalize_names(["MBEDX509.DLL","mbedx509.dll","libmbedx509-7.dll",
                              "mbedcrypto.dll","mbedtls.dll","notmbedx509.dll"])
        self.assertEqual([r["library"] for r in rows],
                         ["libmbedx509-7.dll","mbedcrypto.dll","mbedtls.dll","mbedx509.dll"])
        self.assertTrue(all(r["deleted"] is None for r in rows))
        result=parse_snapshot(json.dumps(dict(schema=SCHEMA,application="sample",total=4,rows=rows)).encode())
        self.assertFalse(result["version_verified"])
        self.assertFalse(result["crypto_operation_verified"])

    def test_windows_mapping_real_and_native(self):
        import sys
        import ssl
        import tkinter as tk
        from qryptpath.offline_windows_mappings import collect_windows,normalize_names,SCHEMA
        from qryptpath.offline_process_mappings import parse_snapshot
        self.assertEqual(normalize_names(["BCRYPT.DLL","bcrypt.dll","libssl-3-x64.dll","unrelated.dll"]),
                         [dict(library="bcrypt.dll",deleted=None),dict(library="libssl-3-x64.dll",deleted=None)])
        with self.assertRaises(PermissionError):collect_windows(os.getpid(),"test")
        if sys.platform!="win32":self.skipTest("Windows native collection required")
        r=collect_windows(os.getpid(),"synthetic-runtime",authorized=True)
        names={x["library"] for x in r["rows"]}
        self.assertTrue(any(n.startswith("libssl") for n in names),names)
        self.assertTrue(any(n.startswith("libcrypto") for n in names),names)
        self.assertTrue(all(x["deleted"] is None for x in r["rows"]))
        self.assertEqual(set(r),{"schema","application","total","rows"})
        d=parse_snapshot(json.dumps(r).encode())
        self.assertFalse(d["crypto_operation_verified"])
        self.assertFalse(d["version_verified"])
        root=tk.Tk()
        try:
            app=build_desktop(root);app.open_editor();e=app.editor
            e.mapping_button.invoke();a=e.acquisition
            a.pid.set(str(os.getpid()));a.alias.set("synthetic-runtime")
            a.local();self.assertIsNone(a.report)
            a.consent.set(True);a.collect_button.invoke()
            self.assertIsNotNone(a.report,a.status.get())
            self.assertEqual(a.report["schema"],SCHEMA)
            self.assertGreater(len(a.tree.get_children()),0)
            p=self.base/"windows-mappings.json"
            with patch("tkinter.messagebox.askyesno",return_value=True),patch("tkinter.filedialog.asksaveasfilename",return_value=str(p)):
                a.export()
            self.assertEqual(parse_snapshot(p.read_bytes())["application"],"synthetic-runtime")
            a.alias.set("different-scope");self.assertFalse(a.consent.get());self.assertIsNone(a.report)
            a.consent.set(True);a.local()
            self.assertIsNotNone(a.report,a.status.get())
            app.lock();self.assertTrue(a.revoked);self.assertIsNone(a.report);self.assertEqual(a.pid.get(),"")
            print("OFFLINE_REAL_WINDOWS_MAPPING_OK count="+str(r["total"])+" ssl_and_crypto_observed=true explicit_consent=true lock_revoked=true")
        finally:root.destroy()

    def test_observation_register_roundtrip(self):
        from qryptpath.offline_observation_register import ObservationRegister,encode
        from qryptpath.offline_crypto_components import SCHEMA
        from qryptpath.offline_process_mappings import SCHEMA as MAPPING
        from qryptpath.msp_certificate_review import review_queue
        fp="a"*64
        certificate=dict(schema="qryptpath-windows-certificates-2",location="LocalMachine",store="Root",total=1,
                         rows=[dict(sha256=fp,public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11")])
        cert=encode(certificate)
        comp=dict(schema=SCHEMA,total=1,rows=[dict(source="debian-dpkg",name="openssl",version="3.0.2",architecture="amd64")])
        raw=encode(comp)
        mapping=encode(dict(schema=MAPPING,application="app-a",total=1,rows=[dict(library="libssl.so.3",deleted=False)]))
        r=ObservationRegister("tenant-a")
        with self.assertRaises(PermissionError):r.add("machine-a",raw)
        self.assertTrue(r.add("machine-a",raw,authorized=True))
        self.assertFalse(r.add("machine-a",raw,authorized=True))
        self.assertTrue(r.add("machine-a",json.dumps(comp,indent=2).encode(),authorized=True))
        self.assertTrue(r.add("machine-b",raw,authorized=True))
        r.add("machine-a",mapping,authorized=True)
        r.add("machine-b",cert,authorized=True)
        r.add("machine-b",encode(review_queue(cert)),authorized=True)
        snap=r.snapshot()
        self.assertEqual(snap["sources"],6)
        self.assertEqual(len(snap["rows"]),4)
        self.assertFalse(snap["evidence_verified"])
        self.assertEqual(sorted(len(x["sources"]) for x in snap["rows"]),[1,1,2,2])
        p=self.base/"register.json"
        with self.assertRaises(PermissionError):r.save(p)
        r.save(p,plaintext_confirmed=True)
        self.assertEqual(ObservationRegister.restore(p.read_bytes(),"tenant-a",authorized=True).snapshot(),snap)
        with self.assertRaises(ValueError):ObservationRegister.restore(p.read_bytes(),"tenant-b",authorized=True)
        tampered=json.loads(p.read_bytes());tampered["sources"][0]["sha256"]="0"*64
        with self.assertRaises(ValueError):ObservationRegister.restore(encode(tampered),"tenant-a",authorized=True)
        with self.assertRaises(FileExistsError):r.save(p,plaintext_confirmed=True)
        with self.assertRaises(ValueError):r.add("machine-a",b'{"schema":"invalid"}',authorized=True)
        self.assertEqual(r.snapshot(),snap)
        print("OFFLINE_REGISTER_OK sources=6 rows=4 machine_scope_preserved=true digest_tamper_refused=true")

    def test_observation_register_native(self):
        import tkinter as tk
        from qryptpath.offline_observation_register import encode
        from qryptpath.offline_crypto_components import SCHEMA
        p=self.base/"components.json"
        p.write_bytes(encode(dict(schema=SCHEMA,total=1,rows=[dict(source="debian-dpkg",name="openssl",version="3.0.2",architecture="amd64")])))
        root=tk.Tk()
        try:
            app=build_desktop(root);app.open_editor();e=app.editor
            e.register_button.invoke();a=e.acquisition
            a.machine.set("machine-a")
            with patch("tkinter.filedialog.askopenfilename",return_value=str(p)) as choose:
                a.load();choose.assert_not_called()
                a.consent.set(True);a.load();a.load()
            self.assertEqual(len(a.tree.get_children()),1)
            self.assertEqual(a.model.snapshot()["sources"],1)
            a.machine.set("machine-b");self.assertFalse(a.consent.get())
            a.consent.set(True)
            with patch("tkinter.filedialog.askopenfilename",return_value=str(p)):a.load()
            self.assertEqual(len(a.tree.get_children()),2)
            dest=self.base/"registry.qpr"
            password="synthetic-register-passphrase"
            with patch("tkinter.simpledialog.askstring",return_value=password),patch("tkinter.filedialog.asksaveasfilename",return_value=str(dest)):
                a.save()
            self.assertFalse(a.dirty)
            a.close();self.assertIsNone(e.acquisition_window)
            e.register_button.invoke();a=e.acquisition
            a.consent.set(True)
            with patch("tkinter.filedialog.askopenfilename",return_value=str(dest)),patch("tkinter.simpledialog.askstring",return_value="incorrect-passphrase"):a.restore()
            self.assertEqual(a.model.snapshot()["sources"],0)
            with patch("tkinter.filedialog.askopenfilename",return_value=str(dest)),patch("tkinter.simpledialog.askstring",return_value=password):a.restore()
            self.assertEqual(len(a.tree.get_children()),2)
            self.assertEqual(e.model.snapshot()["assets"],[])
            app.lock()
            self.assertTrue(a.revoked);self.assertEqual(a.model.snapshot()["sources"],0)
            print("OFFLINE_REGISTER_GUI_OK encrypted_reopen=true wrong_password_refused=true no_automatic_assets=true lock_revoked=true")
        finally:root.destroy()

    def test_encrypted_observation_register(self):
        from qryptpath.offline_observation_register import ObservationRegister,encode
        from qryptpath.offline_register_crypto import seal_register,open_register,save_register,MAGIC
        from qryptpath.offline_crypto_components import SCHEMA
        password="synthetic-register-passphrase"
        r=ObservationRegister("tenant-a")
        r.add("machine-a",encode(dict(schema=SCHEMA,total=1,rows=[dict(source="debian-dpkg",name="openssl",version="3.0.2",architecture="amd64")])),authorized=True)
        envelope=seal_register(r,password)
        self.assertTrue(envelope.startswith(MAGIC))
        self.assertNotIn(b"machine-a",envelope)
        self.assertNotIn(b"tenant-a",envelope)
        self.assertNotEqual(envelope,seal_register(r,password))
        with self.assertRaises(PermissionError):open_register(envelope,"tenant-a",password)
        self.assertEqual(open_register(envelope,"tenant-a",password,authorized=True).snapshot(),r.snapshot())
        with self.assertRaises(PermissionError):open_register(envelope,"tenant-b",password,authorized=True)
        with self.assertRaises(PermissionError):open_register(envelope,"tenant-a","incorrect-passphrase",authorized=True)
        for pos in (len(MAGIC),len(envelope)-1):
            tampered=bytearray(envelope);tampered[pos]^=1
            with self.assertRaises(PermissionError):open_register(bytes(tampered),"tenant-a",password,authorized=True)
        with self.assertRaises(ValueError):open_register(r.serialize(),"tenant-a",password,authorized=True)
        with self.assertRaises(ValueError):seal_register(r,"short")
        p=self.base/"encrypted.qpr"
        save_register(p,r,password)
        before=p.read_bytes()
        with self.assertRaises(FileExistsError):save_register(p,r,password)
        self.assertEqual(p.read_bytes(),before)
        self.assertEqual(open_register(before,"tenant-a",password,authorized=True).serialize(),r.serialize())
        print("OFFLINE_REGISTER_CRYPTO_OK salt_nonce_random=true wrong_password_refused=true tenant_bound=true tamper_refused=true no_overwrite=true")

    def test_register_lock_during_password_dialog(self):
        import tkinter as tk
        from qryptpath.offline_observation_register import encode
        from qryptpath.offline_crypto_components import SCHEMA
        root=tk.Tk()
        try:
            app=build_desktop(root);app.open_editor();e=app.editor
            e.register_button.invoke();a=e.acquisition
            a.model.add("machine-a",encode(dict(schema=SCHEMA,total=1,rows=[dict(source="debian-dpkg",name="openssl",version="3.0.2",architecture="amd64")])),authorized=True)
            dest=self.base/"must-not-write.qpr"
            def revoke_during_password(*args,**kwargs):
                app.lock()
                return "synthetic-register-passphrase"
            with patch("tkinter.filedialog.asksaveasfilename",return_value=str(dest)),patch("tkinter.simpledialog.askstring",side_effect=revoke_during_password):
                a.save()
            self.assertFalse(dest.exists())
            self.assertTrue(a.revoked)
            self.assertEqual(a.model.snapshot()["sources"],0)
            print("OFFLINE_REGISTER_DIALOG_REVOKED_OK no_stale_write=true")
        finally:root.destroy()

    def test_ssh_public_keys_and_register(self):
        from cryptography.hazmat.primitives.asymmetric import rsa,ec,ed25519
        from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
        from qryptpath.offline_ssh_keys import collect_file,parse_snapshot,encode,main
        from qryptpath.offline_observation_register import ObservationRegister
        import hashlib,base64
        keys=[rsa.generate_private_key(public_exponent=65537,key_size=2048),
              ec.generate_private_key(ec.SECP384R1()),ed25519.Ed25519PrivateKey.generate()]
        lines=[k.public_key().public_bytes(Encoding.OpenSSH,PublicFormat.OpenSSH) for k in keys]
        p=self.base/"keys.pub"
        p.write_bytes(b"\n".join(x+b" private-comment-not-exported" for x in lines+[lines[0]])+b"\n")
        with self.assertRaises(PermissionError):collect_file(p)
        report=collect_file(p,authorized=True)
        self.assertEqual(report["total"],3)
        self.assertEqual({(x["algorithm"],x["bits"]) for x in report["rows"]},{("RSA",2048),("ECDSA",384),("ED25519",256)})
        self.assertEqual({x["sha256"] for x in report["rows"]},{hashlib.sha256(base64.b64decode(x.split()[1])).hexdigest() for x in lines})
        self.assertNotIn(b"private-comment-not-exported",encode(report))
        self.assertNotIn(lines[0].split()[1],encode(report))
        for name,raw in (("private.pub",keys[0].private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption())),
                         ("options.pub",b'command="echo" '+lines[0]),("invalid.pub",b"ssh-ed25519 "+lines[0].split()[1])):
            q=self.base/name;q.write_bytes(raw)
            with self.assertRaises(ValueError):collect_file(q,authorized=True)
        out=self.base/"ssh.json"
        self.assertEqual(main([str(p),"--authorized","--output",str(out)]),0)
        self.assertEqual(main([str(p),"--authorized","--output",str(out)]),2)
        r=ObservationRegister("test")
        r.add("linux-a",out.read_bytes(),authorized=True)
        self.assertEqual(len(r.snapshot()["rows"]),3)
        self.assertEqual({x["kind"] for x in r.snapshot()["rows"]},{"ssh-key"})
        self.assertFalse(parse_snapshot(out.read_bytes())["usage_verified"])
        print("OFFLINE_SSH_KEYS_OK real_key_types=3 deduplicated=true private_key_refused=true register_import=true")

    def test_ssh_native_import_and_lock(self):
        import tkinter as tk
        from qryptpath.offline_ssh_keys import SCHEMA,encode
        fp="d"*64
        p=self.base/"ssh.json"
        p.write_bytes(encode(dict(schema=SCHEMA,total=1,rows=[dict(sha256=fp,key_type="ssh-ed25519",algorithm="ED25519",bits=256)])))
        root=tk.Tk()
        try:
            app=build_desktop(root);app.open_editor();e=app.editor
            e.ssh_button.invoke();a=e.acquisition
            with patch("tkinter.filedialog.askopenfilename",return_value=str(p)) as choose:
                a.load();choose.assert_not_called()
                a.consent.set(True);a.load()
            self.assertEqual(len(a.tree.get_children()),1)
            a.tree.selection_set(fp);a.draft_button.invoke()
            self.assertIsNone(e.acquisition_window)
            self.assertEqual(e.vars["algorithm"].get(),"ED25519")
            self.assertEqual(e.vars["duration_months"].get(),"")
            e.apply();self.assertEqual(e.model.snapshot()["assets"],[])
            e.vars["duration_months"].set("4");e.vars["criticality"].set("3");e.apply()
            self.assertEqual(len(e.model.snapshot()["assets"]),1)
            e.ssh_button.invoke();a=e.acquisition;a.consent.set(True)
            with patch("tkinter.filedialog.askopenfilename",return_value=str(p)):a.load()
            app.lock();self.assertTrue(a.revoked);self.assertIsNone(a.report)
            print("OFFLINE_SSH_GUI_OK explicit_consent=true manual_review=true lock_revoked=true")
        finally:root.destroy()

    def test_manifest_collection_and_encrypted_merge(self):
        from qryptpath.offline_collection import parse_manifest,run,SCHEMA
        from qryptpath.offline_observation_register import ObservationRegister,encode
        from qryptpath.offline_register_crypto import open_register
        from cryptography.hazmat.primitives.asymmetric import ed25519
        from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
        pub=self.base/"host.pub"
        pub.write_bytes(ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH,PublicFormat.OpenSSH))
        d=dict(schema=SCHEMA,tenant="lab",machine="machine-a",tasks=[dict(kind="python"),dict(kind="ssh-public-keys",path=str(pub.absolute()))])
        raw=encode(d)
        self.assertEqual(parse_manifest(raw),d)
        for task in (dict(kind="shell",command="test"),dict(kind="ssh-public-keys",path="relative.pub"),dict(kind="python",extra=True)):
            with self.assertRaises(ValueError):parse_manifest(encode(dict(d,tasks=[task])))
        with self.assertRaises(ValueError):parse_manifest(encode(dict(d,tasks=d["tasks"]*2)))
        password="synthetic-collection-passphrase"
        p=self.base/"inventory.qpr"
        with self.assertRaises(PermissionError):run(raw,p,password)
        with self.assertRaises(ValueError):run(raw,p,"short",authorized=True)
        self.assertFalse(p.exists())
        result=run(raw,p,password,authorized=True)
        self.assertEqual(result["sources"],2)
        self.assertGreaterEqual(result["observations"],2)
        original=p.read_bytes()
        with self.assertRaises(ValueError):run(raw,p,password,authorized=True)
        self.assertEqual(p.read_bytes(),original)
        r=open_register(original,"lab",password,authorized=True)
        self.assertEqual({x["kind"] for x in r.snapshot()["rows"]},{"component","ssh-key"})
        missing=self.base/"missing.pub"
        dest=self.base/"incomplete.qpr"
        with self.assertRaises(OSError):
            run(encode(dict(d,tasks=d["tasks"]+[dict(kind="ssh-public-keys",path=str(missing.absolute()))])),dest,password,authorized=True)
        self.assertFalse(dest.exists())
        target=ObservationRegister("lab")
        self.assertEqual(target.merge(r,authorized=True),2)
        self.assertEqual(target.merge(r,authorized=True),0)
        snap=target.snapshot()
        with self.assertRaises(ValueError):target.merge(ObservationRegister("other"),authorized=True)
        self.assertEqual(target.snapshot(),snap)
        print("OFFLINE_MANIFEST_OK sources=2 encrypted_only=true incomplete_not_published=true merge_deduplicated=true")

    def test_encrypted_registry_native_merge(self):
        import tkinter as tk
        from qryptpath.offline_observation_register import ObservationRegister,encode
        from qryptpath.offline_register_crypto import save_register
        from qryptpath.offline_crypto_components import SCHEMA
        root=tk.Tk()
        p=self.base/"remote.qpr"
        password="synthetic-collection-passphrase"
        r=ObservationRegister("inventory")
        r.add("machine-b",encode(dict(schema=SCHEMA,total=1,rows=[dict(source="debian-dpkg",name="openssl",version="3.0.2",architecture="amd64")])),authorized=True)
        save_register(p,r,password)
        try:
            app=build_desktop(root);app.open_editor();e=app.editor
            e.register_button.invoke();a=e.acquisition
            a.consent.set(True)
            with patch("tkinter.filedialog.askopenfilename",return_value=str(p)),patch("tkinter.simpledialog.askstring",return_value="incorrect-passphrase"):a.merge()
            self.assertEqual(a.model.snapshot()["sources"],0)
            with patch("tkinter.filedialog.askopenfilename",return_value=str(p)),patch("tkinter.simpledialog.askstring",return_value=password):
                a.merge();a.merge()
            self.assertEqual(a.model.snapshot()["sources"],1)
            self.assertEqual(len(a.tree.get_children()),1)
            self.assertTrue(a.dirty)
            app.lock();self.assertTrue(a.revoked);self.assertEqual(a.model.snapshot()["sources"],0)
            print("OFFLINE_REGISTER_MERGE_GUI_OK wrong_password_refused=true deduplicated=true lock_revoked=true")
        finally:root.destroy()

    def test_extended_windows_pki_metadata(self):
        import sys
        from qryptpath.offline_pki import collect,parse_snapshot,encode,SCHEMA
        from qryptpath.offline_observation_register import ObservationRegister
        row=dict(sha256="a"*64,public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11",
                 key_bits=2048,not_before="2020-01-01T00:00:00Z",not_after="2030-01-01T00:00:00Z",ca_declared=True,key_usage_mask=6)
        d=dict(schema=SCHEMA,location="LocalMachine",store="Root",total=1,rows=[row])
        self.assertFalse(parse_snapshot(encode(d))["usage_verified"])
        for change in (dict(key_bits=True),dict(not_after="2019-01-01T00:00:00Z"),dict(key_usage_mask=256),dict(ca_declared=1)):
            with self.assertRaises(ValueError):parse_snapshot(encode(dict(d,rows=[dict(row,**change)])))
        with self.assertRaises(PermissionError):collect("LocalMachine","Root")
        r=ObservationRegister("test")
        r.add("machine-a",encode(d),authorized=True)
        self.assertEqual(r.snapshot()["rows"][0]["detail"]["key_bits"],2048)
        if sys.platform!="win32":self.skipTest("native Windows PKI")
        actual=collect("LocalMachine","Root",authorized=True)
        self.assertGreater(actual["total"],0)
        sized=[x for x in actual["rows"] if x["key_bits"] is not None]
        self.assertGreater(len(sized),0)
        self.assertTrue(all(x["not_before"]<=x["not_after"] for x in actual["rows"]))
        self.assertTrue(all(set(x)==set(row) for x in actual["rows"]))
        r.add("machine-b",encode(actual),authorized=True)
        self.assertEqual(len(r.snapshot()["rows"]),1+actual["total"])
        print("OFFLINE_REAL_PKI_OK count="+str(actual["total"])+" sizes_observed="+str(len(sized))+" metadata_only=true register_import=true")

    def test_observation_review_validity_boundaries(self):
        from datetime import datetime,timezone
        from qryptpath.offline_observation_register import ObservationRegister,encode
        from qryptpath.offline_observation_review import review
        from qryptpath.offline_pki import SCHEMA
        base=dict(public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11",
                  key_bits=2048,ca_declared=True,key_usage_mask=6,not_before="2020-01-01T00:00:00Z")
        rows=[dict(base,sha256=str(i)*64,not_after=end) for i,end in enumerate(
            ("2026-01-01T00:00:00Z","2026-04-01T00:00:00Z","2030-01-01T00:00:00Z"))]
        rows.append(dict(base,sha256="3"*64,not_before="2027-01-01T00:00:00Z",not_after="2030-01-01T00:00:00Z",key_bits=None))
        r=ObservationRegister("lab")
        raw=encode(dict(schema=SCHEMA,location="LocalMachine",store="Root",total=4,rows=rows))
        r.add("machine-a",raw,authorized=True)
        r.add("machine-b",raw,authorized=True)
        as_of=datetime(2026,1,1,0,0,1,tzinfo=timezone.utc)
        result=review(r,as_of)
        self.assertEqual(result["validity_counts"],{"expired":2,"not-yet-valid":2,"renewal-review":2,"within-declared-validity":2,"unknown":0})
        self.assertEqual(result["risk_counts"]["classical-review"],8)
        self.assertEqual(result["pki_size_counts"],{"known":6,"unknown":2})
        self.assertEqual(review(r,datetime(2026,1,1,tzinfo=timezone.utc))["validity_counts"]["expired"],0)
        self.assertEqual(result["count_basis"],"normalized-observations-not-unique-assets")
        self.assertFalse(result["migration_authorized"])
        with self.assertRaises(ValueError):review(r,datetime(2026,1,1))
        self.assertEqual(r.snapshot()["sources"],2)
        print("OFFLINE_REVIEW_OK expiry_boundaries=true machine_scope_preserved=true risk_not_assurance=true")

    def test_observation_review_native_filter(self):
        import tkinter as tk
        from qryptpath.offline_observation_register import encode
        from qryptpath.offline_pki import SCHEMA
        root=tk.Tk()
        try:
            app=build_desktop(root);app.open_editor();e=app.editor
            e.register_button.invoke();a=e.acquisition
            row=dict(sha256="a"*64,public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11",
                     key_bits=2048,not_before="2000-01-01T00:00:00Z",not_after="2001-01-01T00:00:00Z",ca_declared=True,key_usage_mask=6)
            a.model.add("machine-a",encode(dict(schema=SCHEMA,location="LocalMachine",store="Root",total=2,rows=[row,dict(row,sha256="b"*64,not_after="2099-01-01T00:00:00Z")])),authorized=True)
            a.refresh()
            self.assertEqual(len(a.tree.get_children()),2)
            a.review_filter.set("Expirés");a.refresh()
            self.assertEqual(len(a.tree.get_children()),1)
            a.tree.selection_set(a.tree.get_children()[0]);a.detail()
            self.assertIn("expired",a.details.get("1.0","end"))
            a.review_filter.set("Algorithmes classiques");a.refresh()
            self.assertEqual(len(a.tree.get_children()),2)
            self.assertEqual(len(a.model.snapshot()["rows"]),2)
            app.lock();self.assertTrue(a.revoked);self.assertIsNone(a.analysis)
            self.assertEqual(a.review_summary.get(),"")
            print("OFFLINE_REVIEW_GUI_OK filter_preserves_registry=true lock_revoked=true")
        finally:root.destroy()

    def test_adcs_template_snapshot_and_review(self):
        from datetime import datetime,timezone
        from qryptpath.offline_adcs import parse_snapshot,collect,SCHEMA
        from qryptpath.offline_observation_register import ObservationRegister,encode
        from qryptpath.offline_observation_review import review
        row=dict(template_id="a"*64,schema_version=3,minimum_key_bits=2048,asymmetric_algorithm="RSA",request_hash="SHA256")
        legacy=dict(template_id="b"*64,schema_version=2,minimum_key_bits=1024,asymmetric_algorithm=None,request_hash=None)
        d=dict(schema=SCHEMA,total=2,rows=[row,legacy])
        raw=encode(d)
        r=parse_snapshot(raw)
        self.assertFalse(r["issuance_verified"]);self.assertFalse(r["usage_verified"])
        for change in (dict(minimum_key_bits=True),dict(schema_version=2),dict(asymmetric_algorithm="unknown"),dict(request_hash="garbage")):
            with self.assertRaises(ValueError):parse_snapshot(encode(dict(d,total=1,rows=[dict(row,**change)])))
        with self.assertRaises(ValueError):parse_snapshot(encode(dict(d,rows=[row,row])))
        with self.assertRaises(PermissionError):collect("dc.example.test","CN=Configuration,DC=example,DC=test")
        with self.assertRaises(ValueError):collect("dc.example.test","DC=example,DC=test",authorized=True)
        with self.assertRaises(ValueError):collect("ldap://dc.example.test","CN=Configuration,DC=example,DC=test",authorized=True)
        registry=ObservationRegister("lab")
        registry.add("forest-a",raw,authorized=True)
        result=review(registry,datetime(2026,12,8,tzinfo=timezone.utc))
        self.assertEqual(result["risk_counts"]["classical-review"],1)
        self.assertEqual(result["risk_counts"]["unknown-review"],1)
        self.assertEqual(sum(result["validity_counts"].values()),0)
        self.assertEqual(len(registry.snapshot()["rows"]),2)
        print("OFFLINE_ADCS_POLICY_OK synthetic_templates=2 no_directory_access=true policy_not_issuance=true")

    def test_fingerprint_correlation_and_conflicts(self):
        from qryptpath.offline_observation_register import ObservationRegister,encode
        from qryptpath.offline_correlation import correlate
        from qryptpath.offline_ssh_keys import SCHEMA
        fp="a"*64
        row=dict(sha256=fp,public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11")
        raw=encode(dict(schema="qryptpath-public-certificates-1",total=1,rows=[row]))
        r=ObservationRegister("lab")
        r.add("machine-a",raw,authorized=True)
        r.add("machine-b",raw,authorized=True)
        r.add("machine-b",encode(dict(schema="qryptpath-public-certificates-1",total=1,rows=[dict(row,public_key_oid="1.2.840.10045.2.1")])),authorized=True)
        r.add("machine-a",encode(dict(schema=SCHEMA,total=1,rows=[dict(sha256=fp,key_type="ssh-ed25519",algorithm="ED25519",bits=256)])),authorized=True)
        before=r.serialize()
        report=correlate(r)
        self.assertEqual(report["unique_reported_fingerprints"],2)
        self.assertEqual(report["correlated_groups"],1)
        self.assertEqual(report["conflicts"],1)
        g=next(x for x in report["groups"] if x["family"]=="x509-certificate")
        self.assertEqual(g["machines"],["machine-a","machine-b"])
        self.assertEqual(g["observations"],3)
        self.assertEqual(g["conflicts"],["public-key"])
        self.assertEqual(g["status"],"conflicting-metadata")
        self.assertFalse(report["evidence_verified"])
        self.assertEqual(r.serialize(),before)
        print("OFFLINE_CORRELATION_OK exact_fingerprint=true families_separate=true conflicts_detected=true")

    def test_native_fingerprint_correlation(self):
        import tkinter as tk
        from qryptpath.offline_observation_register import encode
        root=tk.Tk()
        try:
            app=build_desktop(root);app.open_editor();e=app.editor
            e.register_button.invoke();a=e.acquisition
            raw=encode(dict(schema="qryptpath-public-certificates-1",total=1,rows=[dict(sha256="a"*64,public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11")]))
            a.model.add("machine-a",raw,authorized=True)
            a.model.add("machine-b",raw,authorized=True)
            a.refresh()
            self.assertEqual(len(a.tree.get_children()),2)
            a.correlation_mode.set(True);a.refresh()
            self.assertEqual(len(a.tree.get_children()),1)
            a.tree.selection_set("group-0");a.detail()
            self.assertIn("machine-b",a.details.get("1.0","end"))
            self.assertEqual(a.correlation["correlated_groups"],1)
            a.correlation_mode.set(False);a.refresh()
            self.assertEqual(len(a.tree.get_children()),2)
            self.assertIsNone(a.correlation)
            a.correlation_mode.set(True);a.refresh()
            app.lock();self.assertTrue(a.revoked);self.assertIsNone(a.correlation)
            print("OFFLINE_CORRELATION_GUI_OK grouping_non_destructive=true lock_revoked=true")
        finally:root.destroy()

    def test_cbom_projection_and_native_export(self):
        import tkinter as tk
        from qryptpath.offline_observation_register import ObservationRegister,encode
        from qryptpath.offline_cbom import build_cbom,export_cbom
        fp="a"*64
        cert=dict(schema="qryptpath-public-certificates-1",total=1,rows=[dict(sha256=fp,public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11")])
        key=dict(schema="qryptpath-ssh-public-keys-1",total=1,rows=[dict(sha256=fp,key_type="ssh-ed25519",algorithm="ED25519",bits=256)])
        r=ObservationRegister("lab")
        for d in (cert,key):r.add("machine-a",encode(d),authorized=True)
        r.add("machine-b",encode(cert),authorized=True)
        b=build_cbom(r)
        self.assertEqual(b["specVersion"],"1.6")
        self.assertNotIn("dependencies",b)
        comps=b["components"];refs={c["bom-ref"] for c in comps}
        self.assertEqual(len(refs),len(comps))
        self.assertEqual(len(comps),4)
        x=next(c for c in comps if c["cryptoProperties"]["assetType"]=="certificate")
        self.assertIn(x["cryptoProperties"]["certificateProperties"]["signatureAlgorithmRef"],refs)
        self.assertNotIn("subjectPublicKeyRef",x["cryptoProperties"]["certificateProperties"])
        self.assertEqual(x["hashes"],[dict(alg="SHA-256",content=fp)])
        self.assertEqual(len(json.loads(next(p["value"] for p in x["properties"] if p["name"]=="qryptpath:observations"))),2)
        p=self.base/"test.cdx.json"
        with self.assertRaises(PermissionError):export_cbom(r,p)
        export_cbom(r,p,plaintext_confirmed=True)
        self.assertEqual(json.loads(p.read_bytes()),b)
        with self.assertRaises(FileExistsError):export_cbom(r,p,plaintext_confirmed=True)
        root=tk.Tk()
        try:
            app=build_desktop(root);app.open_editor();e=app.editor
            e.register_button.invoke();v=e.acquisition
            v.model.add("machine-a",encode(cert),authorized=True)
            v.model.add("machine-a",encode(key),authorized=True)
            v.review_filter.set("Expirés");v.refresh()
            self.assertEqual(len(v.tree.get_children()),0)
            output=self.base/"gui.cdx.json"
            with patch("tkinter.messagebox.askyesno",return_value=True),patch("tkinter.filedialog.asksaveasfilename",return_value=str(output)):
                v.export_cbom()
            self.assertEqual(len(json.loads(output.read_bytes())["components"]),4)
            blocked=self.base/"blocked.cdx.json"
            def revoke(*args,**kwargs):
                app.lock();return str(blocked)
            with patch("tkinter.messagebox.askyesno",return_value=True),patch("tkinter.filedialog.asksaveasfilename",side_effect=revoke):
                v.export_cbom()
            self.assertFalse(blocked.exists())
            print("OFFLINE_CBOM_GUI_OK full_register=true stale_export_refused=true")
        finally:root.destroy()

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
