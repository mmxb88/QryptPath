"""Bounded foreground periodic collection of an explicitly authorized local scope.

No daemon, network discovery, credential persistence or automatic migration.
Snapshots are encrypted separately. Absence means not observed in the next
complete collection, never proof of deletion. Collection failure stops the run.
"""
import argparse
import getpass
import os
import sys
import stat
import time
import warnings
from datetime import datetime,timezone
from .offline_inventory_alerts import alert_summary
from .offline_collection_checkpoint import save_checkpoint,load_checkpoint
from pathlib import Path
from .core import integer
from .offline_collection import collect_manifest,parse_manifest,MAX_MANIFEST
from .offline_observation_register import ObservationRegister,encode
from .offline_register_crypto import save_register
from .offline_planner import read_selected_file

MAX_CYCLES=96
MIN_INTERVAL=60
MAX_INTERVAL=86400

def compare(previous,current):
    if not isinstance(previous,ObservationRegister) or not isinstance(current,ObservationRegister) or previous.tenant!=current.tenant:
        raise ValueError("register scope mismatch")
    def index(reg):
        out={}
        for r in reg.snapshot()["rows"]:
            k=(r["machine"],r["kind"],r["identity"])
            detail=dict(r["detail"])
            if r["kind"]=="tls":detail.pop("observed_at",None)
            out.setdefault(k,set()).add(encode(detail))
        return out
    a=index(previous);b=index(current)
    unavailable={(r["machine"],r["identity"]) for reg in (previous,current)
                 for r in reg.snapshot()["rows"] if r["kind"]=="application-unavailable"}
    # A coverage gap is neither removal nor a newly observed dependency
    # upon resumption. Compare only mappings observed on both sides.
    def comparable(key):
        machine,kind,identity=key
        if kind=="application-unavailable":return False
        if kind=="mapping" and (machine,identity.rsplit(":",1)[0]) in unavailable:return False
        return True
    a={k:v for k,v in a.items() if comparable(k)}
    b={k:v for k,v in b.items() if comparable(k)}
    return dict(newly_observed=len(b.keys()-a.keys()),not_reobserved=len(a.keys()-b.keys()),
                changed=sum(a[k]!=b[k] for k in a.keys()&b.keys()),
                unchanged=sum(a[k]==b[k] for k in a.keys()&b.keys()),
                deletion_verified=False,migration_authorized=False)

def run(raw,destination,password,*,cycles,interval_seconds,authorized=False,checkpoint=False,resume_from=None):
    """Yield aggregate counts only after each completed encrypted snapshot."""
    if authorized is not True:raise PermissionError("explicit recurring collection authorization required")
    cycles=integer(cycles,1,MAX_CYCLES)
    interval_seconds=integer(interval_seconds,MIN_INTERVAL,MAX_INTERVAL)
    parse_manifest(raw)
    if type(password) is not str or not 16<=len(password)<=1024 or len(password.encode("utf-8"))>4096:
        raise ValueError("invalid passphrase")
    path=Path(destination).absolute()
    if os.path.lexists(path) or not path.parent.is_dir():
        raise ValueError("new run directory in trusted private parent required")
    if type(checkpoint) is not bool or resume_from is not None and not checkpoint:
        raise ValueError("resume requires checkpoint mode")
    previous=None
    previous_as_of=None
    current=None
    try:
        if resume_from is not None:
            previous,previous_as_of=load_checkpoint(resume_from,raw,password,authorized=True)
        # Never reuse an earlier output directory.
        path.mkdir(mode=0o700,exist_ok=False)
        for i in range(1,cycles+1):
            if i>1:time.sleep(interval_seconds)
            current=collect_manifest(raw,authorized=True)
            diff=None if previous is None else compare(previous,current)
            as_of=datetime.now(timezone.utc)
            alerts=alert_summary(current,as_of,previous=previous,previous_as_of=previous_as_of)
            snap=current.snapshot()
            target=path/f"snapshot-{i:04d}.qpr"
            save_register(target,current,password)
            if checkpoint:save_checkpoint(path/f"checkpoint-{i:04d}.qpc",raw,current,as_of,password)
            receipt=dict(cycle=i,sources=snap["sources"],observations=len(snap["rows"]),changes=diff,alerts=alerts,checkpoint_saved=checkpoint)
            if previous is not None:previous.clear()
            previous=current;current=None;previous_as_of=as_of
            yield receipt
    finally:
        if previous is not None:previous.clear()
        if current is not None:current.clear()

def read_supervisor_secret(stream):
    """Read one UTF-8 passphrase from an explicitly selected anonymous/named pipe.

    The trusted supervisor must close the writer after the single line.
    No environment variables, command arguments or regular-file input.
    """
    if stream.isatty() or not stat.S_ISFIFO(os.fstat(stream.fileno()).st_mode):
        raise ValueError("supervisor pipe required")
    raw=stream.buffer.read(4099)
    if not raw.endswith(b"\n") or len(raw)>4098:
        raise ValueError("one bounded secret line required")
    raw=raw[:-1]
    if raw.endswith(b"\r"):raw=raw[:-1]
    if b"\n" in raw or b"\r" in raw or b"\x00" in raw or len(raw)>4096:
        raise ValueError("invalid secret line")
    password=raw.decode("utf-8")
    if not 16<=len(password)<=1024:raise ValueError("invalid passphrase")
    return password

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("manifest",type=Path)
    p.add_argument("--new-run-directory",required=True,type=Path)
    p.add_argument("--cycles",required=True,type=int)
    p.add_argument("--interval-seconds",required=True,type=int)
    p.add_argument("--authorized",action="store_true")
    p.add_argument("--checkpoint",action="store_true")
    p.add_argument("--supervisor-secret-pipe",action="store_true",help="explicitly accept a single passphrase line from a trusted supervisor pipe")
    p.add_argument("--resume-from",type=Path)
    a=p.parse_args(argv)
    try:
        if not a.authorized:raise PermissionError("explicit authorization required")
        raw=read_selected_file(a.manifest,limit=MAX_MANIFEST)
        parse_manifest(raw)
        integer(a.cycles,1,MAX_CYCLES);integer(a.interval_seconds,MIN_INTERVAL,MAX_INTERVAL)
        if a.supervisor_secret_pipe:
            if not a.checkpoint:raise ValueError("supervised execution requires checkpoint mode")
            password=read_supervisor_secret(sys.stdin)
            confirm=None
        else:
            if not sys.stdin.isatty():raise ValueError("interactive terminal required")
            with warnings.catch_warnings():
                warnings.simplefilter("error",getpass.GetPassWarning)
                password=getpass.getpass("Register passphrase (minimum 16 characters): ")
                confirm=getpass.getpass("Confirm passphrase: ")
            if password!=confirm:raise ValueError("passphrase mismatch")
        try:
            for receipt in run(raw,a.new_run_directory,password,cycles=a.cycles,interval_seconds=a.interval_seconds,authorized=True,checkpoint=a.checkpoint,resume_from=a.resume_from):
                print(encode(receipt).decode("ascii"),flush=True)
        finally:password=confirm=None
        return 0
    except (OSError,ValueError,TypeError,ImportError,RecursionError,EOFError,KeyboardInterrupt,getpass.GetPassWarning):
        print("Collection stopped or refused. Earlier complete encrypted snapshots are retained.",file=sys.stderr)
        return 2

if __name__=="__main__":raise SystemExit(main())
