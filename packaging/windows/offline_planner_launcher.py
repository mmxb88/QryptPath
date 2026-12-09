"""Frozen standalone planner entry point and isolated synthetic self-check."""
import argparse
import json
import os
import sys
from contextlib import ExitStack
import tempfile
from pathlib import Path
from qryptpath.offline_planner import build_desktop, run_desktop, write_template
from qryptpath.msp_report_publish import publish_report

def frozen_supervisor_diagnostic(base):
    """Exercise the installed executable with synthetic metadata only."""
    if not getattr(sys,"frozen",False):return False
    import subprocess
    from xml.etree import ElementTree as ET
    from qryptpath.offline_inventory_supervisor import (
        _windows_acl_script,protect_windows_secret_acl,verify_windows_private_acl,provision_windows_secret)
    from qryptpath.offline_windows_task import NS
    from qryptpath.offline_observation_register import encode
    from qryptpath.offline_register_crypto import open_register
    source=base/"synthetic-packages"
    source.write_bytes(b"Package: openssl\nStatus: install ok installed\nVersion: 3.0.1\nArchitecture: amd64\n\n")
    manifest=base/"synthetic-scope.json"
    raw=encode(dict(schema="qryptpath-local-collection-1",tenant="frozen-lab",machine="synthetic-machine",
                    tasks=[dict(kind="dpkg",path=str(source.resolve()))]))
    manifest.write_bytes(raw)
    protect_windows_secret_acl(manifest)
    vault=base/"vault";history=base/"history";witness=base/"witness"
    for directory in (vault,history,witness):
        directory.mkdir()
        _windows_acl_script(directory,r"""
$ErrorActionPreference='Stop'
$p=$env:QRYPTPATH_ACL_TARGET
$sid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User
$acl=[System.Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($sid)
$acl.SetAccessRuleProtection($true,$false)
$rule=[System.Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
$acl.AddAccessRule($rule)
[System.IO.Directory]::SetAccessControl($p,$acl)
""")
        verify_windows_private_acl(directory)
    secret=vault/"synthetic.qps";password="synthetic frozen DPAPI passphrase"
    provision_windows_secret(secret,raw,password,authorized=True)
    protect_windows_secret_acl(secret)
    exe=Path(sys.executable).resolve(strict=True)
    env=dict(os.environ,PYINSTALLER_RESET_ENVIRONMENT="1")
    common=[str(manifest),"--history-directory",str(history),"--anchor-directory",str(witness),
            "--windows-secret-file",str(secret),"--interval-seconds","60","--authorized"]
    def launch(args):
        return subprocess.run([str(exe)]+args,cwd=exe.parent,env=env,stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=60).returncode
    output=vault/"task.xml"
    if launch(["--export-logon-task"]+common+["--output",str(output)])!=0:
        raise ValueError("frozen task export failed")
    task=ET.fromstring(output.read_bytes());ns={"t":NS}
    if task.findtext("t:Actions/t:Exec/t:Command",namespaces=ns)!=str(exe):
        raise ValueError("task does not target frozen executable")
    arguments=task.findtext("t:Actions/t:Exec/t:Arguments",namespaces=ns)
    if not arguments.startswith("--inventory-supervisor ") or "--system-lock" not in arguments:
        raise ValueError("frozen task invocation invalid")
    run=["--inventory-supervisor"]+common+["--system-lock","--require-private-windows-acl","--max-cycles","1"]
    for sequence in (1,2):
        if launch(run)!=0:raise ValueError("frozen supervisor cycle failed")
        snapshot=history/f"cycle-{sequence:06d}"/"snapshot-0001.qpr"
        register=open_register(snapshot.read_bytes(),"frozen-lab",password,authorized=True)
        try:
            if len(register.snapshot()["rows"])!=1:raise ValueError("frozen inventory invalid")
        finally:register.clear()
        if not (witness/f"head-{sequence:06d}.sha256").is_file():
            raise ValueError("frozen witness missing")
    return True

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
            app.resource_button.invoke();root.update()
            rv=app.resource_view
            assert rv is not None
            rv.calculate();assert rv.result is None
            rv.team.set("ops");rv.capacity.set("1");rv.set_team();rv.assign_all()
            rv.team.set("security");rv.capacity.set("2");rv.set_team()
            rv.tree.selection_set("gateway");rv.assign_selected()
            rv.calculate()
            assert rv.result is not None and rv.result["scheduled_months"]==18
            assert rv.result["dependency_only_months"]==18 and rv.assignments["gateway"]=="security"
            assert len(rv.tree.get_children())==5
            root.update()
            screenshot("resources",app.resource_window)
            rv.close()
            assert rv.revoked and rv.result is None and not rv.assignments and not rv.capacities
            app.open_editor();root.update()
            editor=app.editor;editor.example();root.update()
            assert len(editor.tree.get_children())==5
            app.editor_window.geometry("1000x650+0+0");root.update()
            for widget in (editor.discover_button,editor.tls_button,editor.batch_button,editor.public_cert_button,
                           editor.components_button,editor.mapping_button,editor.ssh_button,editor.register_button,editor.save_button):
                assert widget.winfo_ismapped() and widget.winfo_width()>15
                assert widget.winfo_rootx()+widget.winfo_width()<=app.editor_window.winfo_rootx()+app.editor_window.winfo_width()
            screenshot("editor",app.editor_window)
            # Open every acquisition view in the actual frozen package.
            for button in (editor.discover_button,editor.tls_button,editor.batch_button,
                           editor.public_cert_button,editor.components_button,editor.mapping_button,editor.ssh_button):
                button.invoke();root.update()
                assert editor.acquisition is not None
                editor.acquisition.revoke();editor.acquisition_window.destroy();root.update()
            editor.register_button.invoke();root.update()
            v=editor.acquisition
            assert v is not None
            from qryptpath.offline_observation_register import encode
            from qryptpath.offline_register_crypto import save_register,open_register
            from qryptpath.offline_cbom import export_cbom
            from qryptpath.offline_collection import parse_manifest
            from qryptpath.offline_adcs import parse_snapshot as parse_adcs
            from qryptpath.offline_pki import parse_snapshot as parse_pki
            # Synthetic metadata only: no network or local store enumeration.
            fp="a"*64
            docs=[
                dict(schema="qryptpath-windows-pki-1",location="LocalMachine",store="Root",total=1,rows=[dict(sha256=fp,public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11",key_bits=2048,not_before="2020-01-01T00:00:00Z",not_after="2099-01-01T00:00:00Z",ca_declared=True,key_usage_mask=6)]),
                dict(schema="qryptpath-ssh-public-keys-1",total=1,rows=[dict(sha256="b"*64,key_type="ssh-ed25519",algorithm="ED25519",bits=256)]),
                dict(schema="qryptpath-crypto-components-1",total=1,rows=[dict(source="debian-dpkg",name="openssl",version="3.0.2",architecture="amd64")]),
                dict(schema="qryptpath-process-crypto-mappings-1",application="app-a",total=1,rows=[dict(library="libssl.so.3",deleted=False)]),
                dict(schema="qryptpath-adcs-templates-1",total=1,rows=[dict(template_id="c"*64,schema_version=3,minimum_key_bits=2048,asymmetric_algorithm="RSA",request_hash="SHA256")])
            ]
            assert parse_manifest(encode(dict(schema="qryptpath-local-collection-1",tenant="demo-only",machine="machine-a",tasks=[dict(kind="python")])))["tenant"]=="demo-only"
            assert parse_pki(encode(docs[0]))["total"]==1
            assert parse_adcs(encode(docs[-1]))["total"]==1
            for doc in docs:v.model.add("machine-a",encode(doc),authorized=True)
            v.model.add("machine-b",encode(docs[0]),authorized=True)
            editor.acquisition_window.geometry("1000x680+0+0")
            v.refresh();root.update()
            assert len(v.tree.get_children())==6
            for widget in (v.warning_label,v.close_button,v.details,v.tree):
                assert widget.winfo_ismapped() and widget.winfo_height()>15
                assert widget.winfo_rooty()>=editor.acquisition_window.winfo_rooty()
                assert widget.winfo_rooty()+widget.winfo_height()<=editor.acquisition_window.winfo_rooty()+editor.acquisition_window.winfo_height()
            assert v.close_button.winfo_rootx()+v.close_button.winfo_width()<=editor.acquisition_window.winfo_rootx()+editor.acquisition_window.winfo_width()
            screenshot("register",editor.acquisition_window)
            v.correlation_mode.set(True);v.refresh();root.update()
            assert v.correlation["unique_reported_fingerprints"]==2 and v.correlation["correlated_groups"]==1
            screenshot("correlation",editor.acquisition_window)
            qpr=base/"test.qpr"
            password="synthetic frozen register passphrase"
            save_register(qpr,v.model,password)
            restored=open_register(qpr.read_bytes(),v.model.tenant,password,authorized=True)
            assert restored.snapshot()==v.model.snapshot()
            assert restored.merge(v.model,authorized=True)==0
            cbom=base/"test.cdx.json"
            export_cbom(restored,cbom,plaintext_confirmed=True)
            bom=json.loads(cbom.read_bytes())
            assert bom["specVersion"]=="1.6" and len(bom["components"])==6
            restored.clear()
            v.dirty=False;v.close();root.update()
            editor.revoke();app.editor_window.destroy();root.update()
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
            frozen_supervisor=frozen_supervisor_diagnostic(base)
            return {"frozen_supervisor_qualified":frozen_supervisor,"synthetic_only":True,"native_tk":True,"assets":5,"critical_path_months":18,
                    "alternative_months":12,"critical_rows":3,"encrypted_reopen":True,
                    "wrong_password_refused":True,"lock_cleared":True,"original_preserved":True,
                    "production_qualified":False,"acquisition_views":7,"register_observations":6,
                    "register_footer_visible":True,"register_encrypted_reopen":True,"register_merge_deduplicated":True,"cbom_components":6,"correlated_groups":1,"resource_view_qualified":True,"resource_view_revoked":True,"resource_schedule_months":18}
        finally:root.destroy()

def main():
    # A windowed frozen executable has no console streams. The scheduler
    # records the actual exit code; do not emit secrets or plaintext receipts.
    mode=sys.argv[1] if len(sys.argv)>1 else None
    if mode in ("--inventory-supervisor","--export-logon-task"):
        args=sys.argv[2:]
        with ExitStack() as stack:
            for name in ("stdout","stderr"):
                if getattr(sys,name) is None:
                    original=getattr(sys,name)
                    stream=stack.enter_context(open(os.devnull,"w",encoding="utf-8"))
                    setattr(sys,name,stream)
                    stack.callback(setattr,sys,name,original)
            if mode=="--inventory-supervisor":
                if not all(flag in args for flag in ("--authorized","--system-lock","--require-private-windows-acl","--windows-secret-file","--anchor-directory")):
                    return 2
                from qryptpath.offline_inventory_supervisor import main as supervisor_main
                return supervisor_main(args)
            from qryptpath.offline_windows_task import main as export_main
            return export_main(args)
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

if __name__=="__main__":raise SystemExit(main())
