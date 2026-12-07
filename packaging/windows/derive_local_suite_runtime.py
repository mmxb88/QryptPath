"""Derive a system-runtime local suite from an exact fresh frozen build.

No deletion of original files, installation, or redistribution permission.
The caller must use the disposable exclusive Windows qualification environment.
"""
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path, PurePosixPath
from importlib import metadata

EXE="QryptPath-MSP-Local.exe"
OMIT=frozenset(["_internal/VCRUNTIME140.dll","_internal/api-ms-win-core-console-l1-1-0.dll","_internal/api-ms-win-core-datetime-l1-1-0.dll","_internal/api-ms-win-core-debug-l1-1-0.dll","_internal/api-ms-win-core-errorhandling-l1-1-0.dll","_internal/api-ms-win-core-fibers-l1-1-0.dll","_internal/api-ms-win-core-fibers-l1-1-1.dll","_internal/api-ms-win-core-file-l1-1-0.dll","_internal/api-ms-win-core-file-l1-2-0.dll","_internal/api-ms-win-core-file-l2-1-0.dll","_internal/api-ms-win-core-handle-l1-1-0.dll","_internal/api-ms-win-core-heap-l1-1-0.dll","_internal/api-ms-win-core-interlocked-l1-1-0.dll","_internal/api-ms-win-core-kernel32-legacy-l1-1-1.dll","_internal/api-ms-win-core-libraryloader-l1-1-0.dll","_internal/api-ms-win-core-localization-l1-2-0.dll","_internal/api-ms-win-core-memory-l1-1-0.dll","_internal/api-ms-win-core-namedpipe-l1-1-0.dll","_internal/api-ms-win-core-processenvironment-l1-1-0.dll","_internal/api-ms-win-core-processthreads-l1-1-0.dll","_internal/api-ms-win-core-processthreads-l1-1-1.dll","_internal/api-ms-win-core-profile-l1-1-0.dll","_internal/api-ms-win-core-rtlsupport-l1-1-0.dll","_internal/api-ms-win-core-string-l1-1-0.dll","_internal/api-ms-win-core-synch-l1-1-0.dll","_internal/api-ms-win-core-synch-l1-2-0.dll","_internal/api-ms-win-core-sysinfo-l1-1-0.dll","_internal/api-ms-win-core-sysinfo-l1-2-0.dll","_internal/api-ms-win-core-timezone-l1-1-0.dll","_internal/api-ms-win-core-util-l1-1-0.dll","_internal/api-ms-win-crt-conio-l1-1-0.dll","_internal/api-ms-win-crt-convert-l1-1-0.dll","_internal/api-ms-win-crt-environment-l1-1-0.dll","_internal/api-ms-win-crt-filesystem-l1-1-0.dll","_internal/api-ms-win-crt-heap-l1-1-0.dll","_internal/api-ms-win-crt-locale-l1-1-0.dll","_internal/api-ms-win-crt-math-l1-1-0.dll","_internal/api-ms-win-crt-process-l1-1-0.dll","_internal/api-ms-win-crt-runtime-l1-1-0.dll","_internal/api-ms-win-crt-stdio-l1-1-0.dll","_internal/api-ms-win-crt-string-l1-1-0.dll","_internal/api-ms-win-crt-time-l1-1-0.dll","_internal/api-ms-win-crt-utility-l1-1-0.dll","_internal/ucrtbase.dll"])|{"_internal/api-ms-win-crt-private-l1-1-0.dll"}
NATIVE={".exe",".dll",".pyd"}

def regular(p):
    s=p.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or getattr(s,"st_file_attributes",0)&0x400:
        raise ValueError("ordinary file required")
    return s

def inventory(root):
    result={}
    for base,dirs,files in os.walk(root,followlinks=False):
        for name in dirs:
            p=Path(base)/name
            if p.is_symlink() or getattr(p.lstat(),"st_file_attributes",0)&0x400:
                raise ValueError("linked directory refused")
        for name in files:
            p=Path(base)/name
            s=regular(p)
            if s.st_size>512*1024*1024 or len(result)>=1000:
                raise ValueError("inventory capacity")
            with p.open("rb") as f:h=hashlib.file_digest(f,"sha256").hexdigest()
            result[p.relative_to(root).as_posix()]=dict(size=s.st_size,sha256=h)
    return result

def restricted_environment():
    env={k.upper():v for k,v in os.environ.items()}
    root=Path(env["SYSTEMROOT"])
    if not root.is_absolute() or not (root/"System32").is_dir():
        raise ValueError("system runtime unavailable")
    env["PATH"]=str(root/"System32")+";"+str(root)
    for k in list(env):
        if k.startswith(("PYTHON","_PYI")):env.pop(k)
    return env

def derive(original,evidence,destination,report):
    original=Path(original).resolve()
    evidence=Path(evidence)
    d=json.loads(evidence.read_text(encoding="utf-8"))
    if d["diagnostic"]["complete"] is not True or d["redistribution_authorized"] is not False:
        raise ValueError("qualified original evidence required")
    rows=d["files"]
    expected={r["path"]:{k:r[k] for k in ("size","sha256")} for r in rows}
    if len(expected)!=len(rows) or inventory(original)!=expected:
        raise ValueError("original evidence mismatch")
    observed={n for n in expected if PurePosixPath(n).name.lower().startswith(("api-ms-win-","vcruntime","ucrtbase"))}
    if observed!=OMIT:
        raise ValueError("runtime layout differs from exact reviewed names")
    retained={n:r for n,r in expected.items() if n not in OMIT}
    destination=Path(destination).absolute()
    report=Path(report).absolute()
    if original==destination or original in destination.parents or destination in original.parents:
        raise ValueError("separate derivative required")
    if report==destination or destination in report.parents or original in report.parents:
        raise ValueError("separate report required")
    destination.mkdir(exist_ok=False)
    for name in retained:
        src=original/name
        dst=destination/name
        dst.parent.mkdir(parents=True,exist_ok=True)
        with src.open("rb") as a,dst.open("xb") as b:
            shutil.copyfileobj(a,b)
            b.flush()
            os.fsync(b.fileno())
    if inventory(destination)!=retained or inventory(original)!=expected:
        raise ValueError("derivative mismatch")
    env=restricted_environment()
    exe=destination/EXE
    subprocess.run([str(exe),"--help"],cwd=destination,env=env,check=True,timeout=30)
    p=subprocess.run([str(exe),"--synthetic-only","--diagnostics"],cwd=destination,env=env,check=True,capture_output=True,text=True,timeout=90)
    if json.loads(p.stdout)!=d["diagnostic"]:
        raise ValueError("derivative diagnostic mismatch")
    if inventory(destination)!=retained or inventory(original)!=expected:
        raise ValueError("package changed during diagnostic")
    result=dict(schema="qryptpath-local-system-runtime-1",source=d["source"],
        original_evidence_sha256=hashlib.sha256(evidence.read_bytes()).hexdigest(),
        retained=retained,omitted={n:expected[n] for n in sorted(OMIT)},
        diagnostic=d["diagnostic"],system_path_only=True,
        installed_distributions=sorted(({"name":x.metadata["Name"],"version":x.version} for x in metadata.distributions()),key=lambda x:x["name"].lower()),
        requires_system_vc_x64=True,clean_workstation_verified=False,
        license_review_complete=False,redistribution_authorized=False)
    with report.open("x",encoding="utf-8") as f:json.dump(result,f,sort_keys=True,indent=2)
    print("LOCAL_SYSTEM_RUNTIME_OK retained="+str(len(retained))+" omitted="+str(len(OMIT))+" redistribution_authorized=false")

if __name__=="__main__":
    if os.name!="nt" or os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted":
        raise SystemExit("disposable hosted Windows only")
    derive(*sys.argv[1:])
