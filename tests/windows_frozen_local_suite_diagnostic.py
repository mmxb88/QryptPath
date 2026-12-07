"""Verify the exact frozen runtime diagnostic and record nonbinary build evidence."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

def main(root,out,source):
    root=Path(root).resolve()
    exe=root/"QryptPath-MSP-Local.exe"
    p=subprocess.run([str(exe),"--synthetic-only","--diagnostics"],capture_output=True,text=True,timeout=90,check=True)
    report=json.loads(p.stdout)
    expected=dict(schema="qryptpath-runtime-diagnostic-1",complete=True,synthetic_only=True,
                  restored_revisions=2,temporary_directory_removed=True,service_started=False,production_authorized=False)
    if report!=expected:raise ValueError("diagnostic report refused")
    files=[]
    for f in sorted(root.rglob("*")):
        if f.is_file():
            with f.open("rb") as stream:
                digest=hashlib.file_digest(stream,"sha256").hexdigest()
            files.append(dict(path=f.relative_to(root).as_posix(),size=f.stat().st_size,sha256=digest))
    if not files or not any(f["path"]==exe.name for f in files):
        raise ValueError("frozen inventory refused")
    output=Path(out)
    output.mkdir(exist_ok=False)
    evidence=dict(source=source,diagnostic=report,files=files,redistribution_authorized=False)
    (output/"build-evidence.json").write_text(json.dumps(evidence,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    print("FROZEN_LOCAL_LIFECYCLE_OK restored_revisions=2 files="+str(len(files))+" binaries_uploaded=false")

if __name__=="__main__":main(*sys.argv[1:])
