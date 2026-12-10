"""One-shot authorized local inventory collection; no persistent agent or remote execution."""
import argparse
import getpass
import json
import os
import sys
import warnings
from pathlib import Path
from .__main__ import unique_pairs
from .core import identifier
from .offline_planner import read_selected_file
from .offline_observation_register import ObservationRegister,encode
from .offline_register_crypto import save_register
from .offline_crypto_components import python_inventory,read_dpkg,read_rpm,windows_system_inventory
from .offline_public_certificates import collect_file as collect_cert
from .offline_ssh_keys import collect_file as collect_ssh
from .offline_acquisition import CertificateAcquisition
from .offline_tls_batch import acquire_list,MAX_ENDPOINTS
from .msp_tls_discovery import validate_endpoint

SCHEMA="qryptpath-local-collection-1"
MAX_TASKS=32
MAX_MANIFEST=65536
FIELDS={
    "python":set(),
    "windows-system-components":set(),
    "windows-application-mappings":{"path","alias"},
    "dpkg":{"path"},
    "rpm-tsv":{"path"},
    "tls-endpoints":{"endpoints"},
    "public-certificates":{"path"},
    "ssh-public-keys":{"path"},
    "windows-certificates":{"location","store"},
    "windows-pki":{"location","store"},
}

def parse_manifest(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_MANIFEST:raise ValueError("manifest size")
    d=json.loads(raw.decode("utf-8-sig"),object_pairs_hook=unique_pairs)
    if type(d) is not dict or set(d)!={"schema","tenant","machine","tasks"} or d["schema"]!=SCHEMA:raise ValueError("invalid manifest")
    identifier(d["tenant"]);identifier(d["machine"])
    tasks=d["tasks"]
    if type(tasks) is not list or not 1<=len(tasks)<=MAX_TASKS:raise ValueError("task count")
    seen=set()
    tls_seen=set()
    application_aliases=set()
    for t in tasks:
        if type(t) is not dict or type(t.get("kind")) is not str or t["kind"] not in FIELDS or set(t)!={"kind"}|FIELDS[t["kind"]]:raise ValueError("unsupported task")
        if "path" in t:
            p=t["path"]
            if type(p) is not str or not 1<=len(p)<=1024 or any(ord(c)<32 for c in p) or not Path(p).is_absolute() or p.startswith(("//","\\\\")):
                raise ValueError("explicit absolute local path required")
            if ".." in Path(p).parts:raise ValueError("parent traversal refused")
        if t["kind"] in ("windows-certificates","windows-pki") and (t["location"] not in ("CurrentUser","LocalMachine") or t["store"] not in ("My","CA","Root")):raise ValueError("unsupported store")
        if t["kind"]=="windows-application-mappings":
            from pathlib import PureWindowsPath
            import re
            p=PureWindowsPath(t["path"])
            if not p.is_absolute() or not re.fullmatch("[A-Za-z]:",p.drive) or p.suffix.lower()!=".exe":
                raise ValueError("explicit Windows executable required")
            alias=identifier(t["alias"])
            if alias.casefold() in application_aliases:raise ValueError("duplicate application alias")
            application_aliases.add(alias.casefold())
        if t["kind"]=="tls-endpoints":
            endpoints=t["endpoints"]
            if type(endpoints) is not list or not 1<=len(endpoints)<=MAX_ENDPOINTS:raise ValueError("bounded explicit TLS list required")
            for e in endpoints:
                if type(e) is not dict or set(e)!={"host","port"}:raise ValueError("invalid endpoint")
                ep=validate_endpoint(e["host"],e["port"])
                if ep!=(e["host"],e["port"]) or ep in tls_seen:raise ValueError("canonical unique endpoint required")
                tls_seen.add(ep)
                if len(tls_seen)>MAX_ENDPOINTS:raise ValueError("global endpoint limit")
        key=encode(t)
        if key in seen:raise ValueError("duplicate task")
        seen.add(key)
    return d

def collect_manifest(raw,*,authorized=False):
    if authorized is not True:raise PermissionError("explicit collection authorization required")
    d=parse_manifest(raw)
    # Validate all platform-specific tasks before any collection.
    if any(t["kind"] in ("windows-certificates","windows-pki","windows-system-components","windows-application-mappings") for t in d["tasks"]) and sys.platform!="win32":raise ValueError("Windows collector unavailable")
    register=ObservationRegister(d["tenant"])
    try:
        for t in d["tasks"]:
            kind=t["kind"]
            if kind=="python":result=python_inventory(authorized=True)
            elif kind=="windows-system-components":result=windows_system_inventory(authorized=True)
            elif kind=="windows-application-mappings":
                from .offline_windows_mappings import collect_windows_application,ApplicationUnavailable
                try:result=collect_windows_application(t["path"],t["alias"],authorized=True)
                except ApplicationUnavailable:
                    result=dict(schema="qryptpath-windows-application-availability-1",application=t["alias"],status="not-running")
            elif kind=="dpkg":result=read_dpkg(t["path"],authorized=True)
            elif kind=="rpm-tsv":result=read_rpm(t["path"],authorized=True)
            elif kind=="tls-endpoints":
                result=acquire_list(tuple((e["host"],e["port"]) for e in t["endpoints"]),authorized=True)
                if result["complete"] is not True:raise ValueError("incomplete TLS list")
            elif kind=="public-certificates":result=collect_cert(t["path"],authorized=True)
            elif kind=="ssh-public-keys":result=collect_ssh(t["path"],authorized=True)
            elif kind=="windows-pki":
                from .offline_pki import collect
                result=collect(t["location"],t["store"],authorized=True)
            else:result=CertificateAcquisition().collect(t["location"],t["store"],authorized=True)
            register.add(d["machine"],encode(result),authorized=True)
        return register
    except Exception:
        register.clear()
        raise

def run(raw,destination,password,*,authorized=False):
    if authorized is not True:raise PermissionError("explicit collection authorization required")
    path=Path(destination)
    if path.suffix.lower()!=".qpr" or os.path.lexists(path):raise ValueError("new QPR required")
    # Reject weak/invalid passphrases before collecting anything.
    if type(password) is not str or not 16<=len(password)<=1024 or len(password.encode("utf-8"))>4096:raise ValueError("invalid passphrase")
    r=collect_manifest(raw,authorized=True)
    try:
        save_register(path,r,password)
        return dict(sources=r.snapshot()["sources"],observations=len(r.snapshot()["rows"]))
    finally:r.clear()

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("manifest",type=Path)
    p.add_argument("--authorized",action="store_true")
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args(argv)
    try:
        if not a.authorized:raise PermissionError("explicit authorization required")
        raw=read_selected_file(a.manifest,limit=MAX_MANIFEST)
        parse_manifest(raw)
        if not sys.stdin.isatty():raise ValueError("interactive terminal required")
        with warnings.catch_warnings():
            warnings.simplefilter("error",getpass.GetPassWarning)
            password=getpass.getpass("Register passphrase (minimum 16 characters): ")
            confirm=getpass.getpass("Confirm passphrase: ")
        if password!=confirm:raise ValueError("passphrase mismatch")
        try:r=run(raw,a.output,password,authorized=True)
        finally:password=confirm=None
        print("Collection complete: sources="+str(r["sources"])+" observations="+str(r["observations"]))
        return 0
    except (OSError,ValueError,TypeError,ImportError,RecursionError,EOFError,KeyboardInterrupt,getpass.GetPassWarning):
        print("Collection refused or incomplete; verify manifest, permissions, platform, passphrase and output.")
        return 2

if __name__=="__main__":raise SystemExit(main())
