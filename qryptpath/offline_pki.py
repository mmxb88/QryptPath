"""Extended local Windows PKI observations; no trust or private-key assertion."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from .__main__ import unique_pairs
from .cert_evidence import parse_certificate_metadata
from .msp_discovery_session import MAX_BYTES
from .offline_planner import read_selected_file
from .msp_report_publish import publish_report

SCHEMA="qryptpath-windows-pki-1"
TIME=re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
FIELDS={"sha256","public_key_oid","signature_oid","key_bits","not_before","not_after","ca_declared","key_usage_mask"}

def parse_snapshot(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_BYTES:raise ValueError("invalid PKI snapshot size")
    encoding="utf-16" if raw.startswith((b"\xff\xfe",b"\xfe\xff")) else "utf-8-sig"
    d=json.loads(raw.decode(encoding),object_pairs_hook=unique_pairs)
    if type(d) is not dict or set(d)!={"schema","location","store","total","rows"} or d["schema"]!=SCHEMA:raise ValueError("invalid PKI snapshot")
    if d["location"] not in ("CurrentUser","LocalMachine") or d["store"] not in ("My","CA","Root"):raise ValueError("invalid store")
    if type(d["total"]) is not int or not 0<=d["total"]<=4096 or type(d["rows"]) is not list or len(d["rows"])!=d["total"]:raise ValueError("invalid count")
    seen=set()
    for row in d["rows"]:
        if type(row) is not dict or set(row)!=FIELDS:raise ValueError("invalid PKI row")
        fp=row["sha256"]
        if type(fp) is not str or not re.fullmatch("[0-9a-f]{64}",fp) or fp in seen:raise ValueError("invalid fingerprint")
        seen.add(fp)
        parse_certificate_metadata({k:row[k] for k in ("public_key_oid","signature_oid")})
        n=row["key_bits"]
        if n is not None and (type(n) is not int or not 1<=n<=32768 or row["public_key_oid"] not in ("1.2.840.113549.1.1.1","1.2.840.10045.2.1")):raise ValueError("invalid size")
        for k in ("not_before","not_after"):
            if type(row[k]) is not str or not TIME.fullmatch(row[k]):raise ValueError("invalid validity")
            datetime.strptime(row[k],"%Y-%m-%dT%H:%M:%SZ")
        if row["not_before"]>row["not_after"]:raise ValueError("reversed validity")
        if row["ca_declared"] is not None and type(row["ca_declared"]) is not bool:raise ValueError("invalid CA flag")
        mask=row["key_usage_mask"]
        if mask is not None and (type(mask) is not int or mask<0 or mask&~0x80ff):raise ValueError("invalid key usage mask")
    return dict(d,source_sha256=hashlib.sha256(raw).hexdigest(),coverage="selected-local-store-only",
                evidence_verified=False,chain_verified=False,usage_verified=False,migration_authorized=False)

def collect(location,store,*,authorized=False):
    if authorized is not True:raise PermissionError("explicit authorization required")
    if sys.platform!="win32":raise OSError("Windows required")
    if location not in ("CurrentUser","LocalMachine") or store not in ("My","CA","Root"):raise ValueError("invalid scope")
    root=Path(os.environ["SystemRoot"])
    exe=root/"System32"/"WindowsPowerShell"/"v1.0"/"powershell.exe"
    base=Path(sys._MEIPASS) if getattr(sys,"frozen",False) else Path(__file__).resolve().parents[1]
    script=base/"collectors"/"msp_windows_certificates_v2.ps1"
    if not root.is_absolute() or not exe.is_file() or not script.is_file():raise OSError("collector unavailable")
    r=subprocess.run([str(exe),"-NoLogo","-NoProfile","-NonInteractive","-File",str(script),"-Location",location,"-Store",store,"-AuthorizeReadOnly","-ExtendedMetadata"],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,shell=False,timeout=25,check=False)
    if r.returncode:raise ValueError("collection refused")
    d=parse_snapshot(r.stdout)
    if (d["location"],d["store"])!=(location,store):raise ValueError("scope mismatch")
    return {k:d[k] for k in ("schema","location","store","total","rows")}

def encode(d):
    return (json.dumps(d,sort_keys=True,indent=2)+"\n").encode()

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--location",choices=("CurrentUser","LocalMachine"),required=True)
    p.add_argument("--store",choices=("My","CA","Root"),required=True)
    p.add_argument("--authorized",action="store_true")
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args(argv)
    try:
        if a.output.suffix.lower()!=".json" or os.path.lexists(a.output):raise ValueError("new JSON required")
        d=collect(a.location,a.store,authorized=a.authorized)
        publish_report(a.output,encode(d))
        print("PKI certificates:",d["total"])
        return 0
    except (OSError,ValueError,TypeError,subprocess.SubprocessError,RecursionError):
        print("PKI collection refused: verify store, permissions and output.")
        return 2

if __name__=="__main__":raise SystemExit(main())
