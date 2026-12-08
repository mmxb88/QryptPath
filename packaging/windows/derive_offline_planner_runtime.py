"""Derive a standalone portable candidate without bundled Microsoft runtime DLLs.

Hosted Windows lab only. No original modification, publication or legal clearance.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from derive_local_suite_runtime import inventory,OMIT,restricted_environment

def require(ok,message):
    if not ok:raise ValueError(message)

def derive(original,receipt,diagnostic,destination,report):
    original=Path(original).resolve()
    receipt=Path(receipt);diagnostic=Path(diagnostic)
    destination=Path(destination).absolute();report=Path(report).absolute()
    r=json.loads(receipt.read_text(encoding="utf-8-sig"))
    expected={x["path"]:dict(size=x["bytes"],sha256=x["sha256"]) for x in r["files"]}
    require(r["native_window"] is True and r["redistribution_authorized"] is False and len(expected)==len(r["files"]),"qualified original required")
    require(inventory(original)==expected and expected["QryptPath.exe"]["sha256"]==r["exe_sha256"],"original digest mismatch")
    omitted={n for n in expected if Path(n).name.lower().startswith(("api-ms-win-","vcruntime","ucrtbase"))}
    require(omitted==OMIT and len(omitted)==45,"unexpected Microsoft runtime layout")
    retained={n:v for n,v in expected.items() if n not in omitted}
    require(original!=destination and original not in destination.parents and destination not in original.parents and original not in report.parents and destination not in report.parents,"separate paths required")
    require(not report.exists(),"new report required")
    destination.mkdir(exist_ok=False)
    for n in sorted(retained):
        p=destination/n;p.parent.mkdir(parents=True,exist_ok=True)
        with (original/n).open("rb") as src,p.open("xb") as dst:shutil.copyfileobj(src,dst)
    require(inventory(destination)==retained and inventory(original)==expected,"derivative mismatch")
    check=report.with_name("portable-diagnostic.json")
    require(not check.exists(),"new diagnostic required")
    env=restricted_environment()
    subprocess.run([str(destination/"QryptPath.exe"),"--synthetic-diagnostic",str(check)],cwd=destination,env=env,check=True,timeout=120)
    d=json.loads(check.read_bytes())
    require(d==json.loads(diagnostic.read_bytes()) and d["synthetic_only"] is True and d["production_qualified"] is False,"portable diagnostic mismatch")
    require(inventory(destination)==retained and inventory(original)==expected,"runtime changed")
    result=dict(schema="qryptpath-offline-planner-system-runtime-1",source=r["source_commit"],
                source_receipt_sha256=hashlib.sha256(receipt.read_bytes()).hexdigest(),
                retained=retained,omitted={n:expected[n] for n in sorted(omitted)},
                diagnostic=d,system_path_only=True,requires_system_vc_x64=True,
                clean_workstation_verified=False,license_review_complete=False,redistribution_authorized=False)
    with report.open("x",encoding="utf-8") as f:json.dump(result,f,sort_keys=True,indent=2)
    print("OFFLINE_PORTABLE_RUNTIME_OK retained="+str(len(retained))+" omitted="+str(len(omitted))+" redistribution_authorized=false")

if __name__=="__main__":
    require(os.name=="nt" and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted","disposable hosted Windows required")
    derive(*sys.argv[1:])
