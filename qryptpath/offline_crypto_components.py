"""Read-only inventory of installed crypto-related packages in explicitly selected environments.

Presence is not proof of loaded code, application usage, vulnerability or PQC support.
No subprocess, package installation, network, application import or recursive scanning.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from importlib import metadata
from .offline_planner import read_selected_file
from .msp_report_publish import publish_report
from .__main__ import unique_pairs

SCHEMA="qryptpath-crypto-components-1"
MAX_ROWS=512
MAX_BYTES=16_000_000
NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}")
VERSION=re.compile(r"[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,127}")
PYTHON_NAMES=frozenset(("cryptography","pyopenssl","pycryptodome","pycryptodomex","pynacl","pyjwt","bcrypt","argon2-cffi","argon2-cffi-bindings","liboqs-python","pqcrypto","m2crypto","paramiko"))
DEBIAN_NAMES=re.compile(r"(?:openssl|libssl[0-9][a-z0-9.+-]*|gnutls-bin|libgnutls[0-9][a-z0-9.+-]*|libcrypto[0-9][a-z0-9.+-]*|libgcrypt[0-9][a-z0-9.+-]*|libsodium[0-9][a-z0-9.+-]*|libnettle[0-9][a-z0-9.+-]*|libhogweed[0-9][a-z0-9.+-]*|libnss3|liboqs[0-9a-z.+-]*|openssh-client|openssh-server|python3-cryptography)")

def normalized_name(s):
    return re.sub(r"[-_.]+","-",s).lower()

def row(source,name,version,architecture):
    if source not in ("python-distribution","debian-dpkg"):raise ValueError("unsupported source")
    for value,pattern in ((name,NAME),(version,VERSION),(architecture,NAME)):
        if type(value) is not str or not pattern.fullmatch(value):raise ValueError("invalid component metadata")
    if source=="python-distribution" and (name not in PYTHON_NAMES or architecture!="unknown"):raise ValueError("unsupported Python distribution")
    if source=="debian-dpkg" and not DEBIAN_NAMES.fullmatch(name):raise ValueError("unsupported Debian package")
    return dict(source=source,name=name,version=version,architecture=architecture)

def snapshot(rows):
    found={}
    for r in rows:
        r=row(**r)
        key=(r["source"],r["name"],r["architecture"])
        if key in found and found[key]!=r:raise ValueError("ambiguous installed version")
        found[key]=r
        if len(found)>MAX_ROWS:raise ValueError("component limit")
    return dict(schema=SCHEMA,total=len(found),rows=[found[k] for k in sorted(found)])

def python_inventory(*,authorized=False):
    if authorized is not True:raise PermissionError("explicit consent required")
    rows=[]
    for dist in metadata.distributions():
        name=dist.metadata.get("Name")
        if not isinstance(name,str):continue
        name=normalized_name(name)
        if name in PYTHON_NAMES:rows.append(row("python-distribution",name,dist.version,"unknown"))
    return snapshot(rows)

def debian_inventory(raw,*,authorized=False):
    if authorized is not True:raise PermissionError("explicit consent required")
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_BYTES:raise ValueError("invalid package database size")
    rows=[]
    for para in raw.decode("utf-8").replace("\r\n","\n").split("\n\n"):
        fields={}
        for line in para.splitlines():
            if not line or line.startswith((" ","\t")):continue
            if ":" not in line:raise ValueError("invalid package record")
            key,value=line.split(":",1)
            if key in ("Package","Status","Version","Architecture"):
                if key in fields:raise ValueError("duplicate package field")
                fields[key]=value.strip()
        name=fields.get("Package","")
        if fields.get("Status")!="install ok installed" or not DEBIAN_NAMES.fullmatch(name):continue
        rows.append(row("debian-dpkg",name,fields.get("Version"),fields.get("Architecture")))
    return snapshot(rows)

def parse_snapshot(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=1_000_000:raise ValueError("invalid snapshot size")
    d=json.loads(raw.decode("utf-8-sig"),object_pairs_hook=unique_pairs)
    if type(d) is not dict or set(d)!={"schema","total","rows"} or d["schema"]!=SCHEMA:raise ValueError("invalid snapshot")
    if type(d["total"]) is not int or not 0<=d["total"]<=MAX_ROWS or type(d["rows"]) is not list or len(d["rows"])!=d["total"]:raise ValueError("invalid count")
    if any(type(r) is not dict or set(r)!={"source","name","version","architecture"} for r in d["rows"]):raise ValueError("invalid row")
    result=snapshot(d["rows"])
    if result["total"]!=d["total"]:raise ValueError("duplicate component")
    return dict(result,source_sha256=hashlib.sha256(raw).hexdigest(),coverage="selected-package-metadata-only",evidence_verified=False,usage_verified=False,vulnerability_assessed=False,migration_authorized=False)

def read_dpkg(path,*,authorized=False):
    if authorized is not True:raise PermissionError("explicit consent required")
    # The shared reader caps at 6 MB. A larger database must be exported
    # through an approved package-manager inventory, not silently truncated.
    return debian_inventory(read_selected_file(path,limit=6_000_000),authorized=True)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--python",action="store_true",help="inspect current Python environment distribution metadata")
    g.add_argument("--dpkg-status",type=Path,help="explicitly selected Debian package status file")
    p.add_argument("--authorized",action="store_true")
    p.add_argument("--output",required=True,type=Path)
    a=p.parse_args(argv)
    try:
        if a.output.suffix.lower()!=".json" or a.output.exists():raise ValueError("new JSON output required")
        d=python_inventory(authorized=a.authorized) if a.python else read_dpkg(a.dpkg_status,authorized=a.authorized)
        raw=(json.dumps(d,sort_keys=True,indent=2)+"\n").encode()
        parse_snapshot(raw)
        publish_report(a.output,raw)
        print("Crypto-related installed components:",d["total"])
        return 0
    except (OSError,ValueError,TypeError,RecursionError):
        print("Collection refused: verify authorization, input format, size and new output path.")
        return 2

if __name__=="__main__":raise SystemExit(main())
