"""Frozen standalone planner entry point and isolated synthetic self-check."""
import argparse
import json
import tempfile
from pathlib import Path
from qryptpath.offline_planner import build_desktop, run_desktop, write_template
from qryptpath.msp_report_publish import publish_report

def diagnostic(gallery=None):
    import tkinter as tk
    captures={}
    if gallery is not None:
        from qryptpath.offline_gallery_capture import capture
        gallery.mkdir(exist_ok=False)
        def screenshot(name,window):
            captures[name]=capture(window,gallery/(name+'.png'))
    else:
        def screenshot(name,window):pass
    with tempfile.TemporaryDirectory(prefix="qryptpath-synthetic-") as directory:
        base=Path(directory)
        p=base/"inventory.csv"
        write_template(p)
        original=p.read_bytes()
        root=tk.Tk()
        try:
            app=build_desktop(root)
            root.update()
            app.file.set(str(p));app.tenant.set("demo-only");app.authorized.set(True)
            app.analyze_button.invoke();root.update()
            assert app.metrics["size"].get()=="5"
            assert app.metrics["quantum-vulnerable"].get()=="2"
            assert app.metrics["critical_path"].get()=="18"
            app.class_filter.set("Vulnérable au quantique")
            assert len(app.tree.get_children())==2
            app.class_filter.set("Toutes les classifications")
            if gallery is not None:
                root.geometry("1024x740+0+0")
                root.update()
                for widget in (app.warning_label,app.status_label,app.tree):
                    if not widget.winfo_ismapped() or widget.winfo_height()<=15 or widget.winfo_rooty()<root.winfo_rooty() or widget.winfo_rooty()+widget.winfo_height()>root.winfo_rooty()+root.winfo_height():
                        raise ValueError("compact frozen dashboard safety footer not visible")
            screenshot("dashboard",root)
            app.timeline_button.invoke();root.update()
            t=app.timeline_view
            assert len(t.visible)==5
            screenshot("timeline",app.timeline_window)
            t.critical.set(True)
            assert len(t.visible)==3
            t.close()
            app.compare_button.invoke();root.update()
            c=app.comparator;c.asset.set("ca");c.duration.set("2");c.run_button.invoke()
            assert c.result["after_critical_path"]==12
            screenshot("comparison",app.comparison_window)
            c.close()
            if gallery is not None:
                app.open_editor();root.update()
                editor=app.editor;editor.example();root.update()
                assert len(editor.tree.get_children())==5
                screenshot("editor",app.editor_window)
                editor.revoke();app.editor_window.destroy()
            report=base/"report.html"
            app.session.export(report,plaintext_confirmed=True)
            assert "Plan de migration post-quantique" in report.read_text(encoding="utf-8")
            qpp=base/"test.qpp"
            password="synthetic frozen diagnostic passphrase"
            app.session.save_project(qpp,password)
            assert b"synthetic-ca" not in qpp.read_bytes()
            app.lock()
            assert app.dashboard_data is None and not app.authorized.get()
            r=app.session.open_project(qpp,password,authorized=True)
            assert r["inventory_size"]==5 and r["critical_path_months"]==18
            try:app.session.open_project(qpp,"wrong synthetic diagnostic passphrase",authorized=True)
            except PermissionError:pass
            else:raise ValueError("incorrect passphrase accepted")
            assert p.read_bytes()==original
            app.lock()
            if gallery is not None:
                import hashlib
                for name,info in captures.items():
                    info["sha256"]=hashlib.sha256((gallery/(name+".png")).read_bytes()).hexdigest()
                publish_report(gallery/"capture.json",(json.dumps({"synthetic_only":True,"captures":captures},sort_keys=True)+"\n").encode("utf-8"))
            return {"synthetic_only":True,"native_tk":True,"assets":5,"critical_path_months":18,
                    "alternative_months":12,"critical_rows":3,"encrypted_reopen":True,
                    "wrong_password_refused":True,"lock_cleared":True,"original_preserved":True,
                    "production_qualified":False}
        finally:root.destroy()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--synthetic-diagnostic",type=Path,metavar="NEW_JSON_RECEIPT")
    p.add_argument("--synthetic-gallery",type=Path,metavar="NEW_DIRECTORY")
    args=p.parse_args()
    if args.synthetic_gallery is not None and args.synthetic_diagnostic is None:p.error("gallery requires synthetic diagnostic")
    if args.synthetic_diagnostic is None:
        run_desktop()
    else:
        if args.synthetic_diagnostic.suffix.lower()!=".json":p.error("JSON receipt required")
        publish_report(args.synthetic_diagnostic,(json.dumps(diagnostic(args.synthetic_gallery),sort_keys=True)+"\n").encode("utf-8"))

if __name__=="__main__":main()
