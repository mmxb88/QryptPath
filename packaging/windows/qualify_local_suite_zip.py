"""Prepare and exercise an exact portable ZIP candidate on hosted Windows.

No binary upload or legal approval. The archive is a laboratory candidate only.
"""
import hashlib
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path
from derive_local_suite_runtime import inventory, restricted_environment

def digest(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def main(package,report_path,output):
    package=Path(package).absolute()
    report_path=Path(report_path).absolute()
    output=Path(output).absolute()
    report=json.loads(report_path.read_text(encoding="utf-8"))
    expected=report["retained"]
    if report["redistribution_authorized"] is not False or inventory(package)!=expected:
        raise ValueError("system-runtime receipt mismatch")
    output.mkdir(exist_ok=False)
    archive=output/"QryptPath-MSP-Local-Windows-Preview.zip"
    with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for name in sorted(expected):
            z.write(package/name,name)
    extracted=output/"extracted"
    extracted.mkdir()
    with zipfile.ZipFile(archive) as z:
        rows=z.infolist()
        if len(rows)!=len(expected) or set(x.filename for x in rows)!=set(expected):
            raise ValueError("ZIP inventory mismatch")
        for row in rows:
            if row.file_size!=expected[row.filename]["size"]:
                raise ValueError("ZIP size mismatch")
            # Names originate from the verified generated package, not external input.
            target=extracted/row.filename
            target.parent.mkdir(parents=True,exist_ok=True)
            with z.open(row) as src,target.open("xb") as dst:
                for block in iter(lambda:src.read(1024*1024),b""):dst.write(block)
    if inventory(extracted)!=expected or inventory(package)!=expected:
        raise ValueError("portable ZIP roundtrip mismatch")
    exe=extracted/"QryptPath-MSP-Local.exe"
    p=subprocess.run([str(exe),"--synthetic-only","--diagnostics"],cwd=extracted,
                     env=restricted_environment(),capture_output=True,text=True,check=True,timeout=90)
    if json.loads(p.stdout)!=report["diagnostic"]:
        raise ValueError("extracted candidate diagnostic mismatch")
    if inventory(extracted)!=expected or inventory(package)!=expected:
        raise ValueError("portable files changed")
    result=dict(schema="qryptpath-local-portable-preview-candidate-1",
                source=report["source"],system_runtime_report_sha256=digest(report_path),
                archive=dict(name=archive.name,bytes=archive.stat().st_size,sha256=digest(archive)),
                files=len(expected),uncompressed_bytes=sum(x["size"] for x in expected.values()),
                diagnostic=report["diagnostic"],clean_workstation_verified=False,
                notices_included=False,license_review_complete=False,redistribution_authorized=False,
                binaries_uploaded=False)
    (output/"portable-candidate.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    print("LOCAL_PORTABLE_ZIP_OK files="+str(len(expected))+" bytes="+str(archive.stat().st_size)+" sha256="+digest(archive)+" redistribution_authorized=false")

if __name__=="__main__":
    if os.name!="nt" or os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted":
        raise SystemExit("hosted Windows only")
    main(*sys.argv[1:])
