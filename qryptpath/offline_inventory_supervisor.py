"""Foreground recurring inventory supervisor for a dedicated private directory.

Single writer, bounded history, authenticated scope-bound resume. The trusted
directory and credential provider are external prerequisites. No remote
execution, OS service installation, automatic deletion or rollback guarantee.
"""
import argparse
import hashlib
import os
import re
import signal
import stat
import sys
import threading
from pathlib import Path
from .core import integer
from .offline_collection import parse_manifest,MAX_MANIFEST
from .offline_collection_checkpoint import load_checkpoint
from .offline_register_crypto import open_register,MAX_ENVELOPE
from .offline_observation_register import encode
from .offline_periodic_collection import run,read_supervisor_secret,MIN_INTERVAL,MAX_INTERVAL
from .offline_planner import read_selected_file

MAX_HISTORY=10000
LOCK=".supervisor-lock"
PATTERN=re.compile(r"cycle-([0-9]{6})")
ANCHOR_PATTERN=re.compile(r"[0-9]{6}:[0-9a-f]{64}")

def ordinary(path,mode):
    s=path.lstat()
    if getattr(s,"st_file_attributes",0)&0x400 or not mode(s.st_mode):
        raise ValueError("ordinary local path required")
    return s

def history(root):
    entries={}
    for p in root.iterdir():
        if p.name==LOCK:continue
        m=PATTERN.fullmatch(p.name)
        if not m:raise ValueError("unexpected history entry")
        n=int(m[1])
        if not 1<=n<=MAX_HISTORY:raise ValueError("history bound")
        ordinary(p,stat.S_ISDIR)
        if {x.name for x in p.iterdir()}!={"snapshot-0001.qpr","checkpoint-0001.qpc"}:
            raise ValueError("incomplete cycle; operator review required")
        for name in ("snapshot-0001.qpr","checkpoint-0001.qpc"):
            s=ordinary(p/name,stat.S_ISREG)
            if not 1<=s.st_size<=6_000_000:raise ValueError("history file size")
        entries[n]=p
    if set(entries)!=set(range(1,len(entries)+1)):
        raise ValueError("history gap; operator review required")
    return entries

def verify_cycle(directory,raw,password):
    """Authenticate both artifacts and compare canonical register contents.

    This checks pair consistency, not freshness of a consistently restored pair.
    """
    tenant=parse_manifest(raw)["tenant"]
    checkpoint=snapshot=None
    try:
        checkpoint,_=load_checkpoint(directory/"checkpoint-0001.qpc",raw,password,authorized=True)
        snapshot=open_register(read_selected_file(directory/"snapshot-0001.qpr",limit=MAX_ENVELOPE),
                               tenant,password,authorized=True)
        if checkpoint.serialize()!=snapshot.serialize():
            raise ValueError("checkpoint and snapshot mismatch; operator review required")
    finally:
        if checkpoint is not None:checkpoint.clear()
        if snapshot is not None:snapshot.clear()

def head_anchor(sequence,directory=None):
    """Fingerprint the exact encrypted head, for independent trusted retention."""
    integer(sequence,0,MAX_HISTORY)
    if (sequence==0)!=(directory is None):
        raise ValueError("invalid head anchor inputs")
    digest=hashlib.sha256(b"qryptpath-supervisor-head-v1\x00"+sequence.to_bytes(4,"big"))
    if directory is not None:
        for name in ("snapshot-0001.qpr","checkpoint-0001.qpc"):
            digest.update(hashlib.sha256(read_selected_file(directory/name,limit=6_000_000)).digest())
    return f"{sequence:06d}:{digest.hexdigest()}"

def supervise(raw,root,password,*,interval_seconds,max_cycles=None,authorized=False,stop=None,expected_head=None):
    if authorized is not True:raise PermissionError("explicit supervisor authorization required")
    parse_manifest(raw)
    interval_seconds=integer(interval_seconds,MIN_INTERVAL,MAX_INTERVAL)
    if max_cycles is not None:integer(max_cycles,1,MAX_HISTORY)
    if type(password) is not str or not 16<=len(password)<=1024 or len(password.encode("utf-8"))>4096:
        raise ValueError("invalid passphrase")
    if expected_head is not None and (type(expected_head) is not str or not ANCHOR_PATTERN.fullmatch(expected_head)):
        raise ValueError("invalid expected head anchor")
    root=Path(root).absolute()
    s=ordinary(root,stat.S_ISDIR)
    if os.name=="posix" and (s.st_uid!=os.geteuid() or s.st_mode&0o077):
        raise PermissionError("private owner-only history directory required")
    if stop is None:stop=threading.Event()
    lock=root/LOCK
    # Atomic exclusive acquisition; stale lock never removed automatically.
    lock.mkdir(mode=0o700,exist_ok=False)
    try:
        entries=history(root)
        n=len(entries)
        previous=entries[n]/"checkpoint-0001.qpc" if n else None
        if expected_head is not None and head_anchor(n,previous.parent if previous else None)!=expected_head:
            raise ValueError("history head differs from independent anchor; operator review required")
        completed=0
        while not stop.is_set() and (max_cycles is None or completed<max_cycles):
            if n>=MAX_HISTORY:raise ValueError("history capacity reached; no automatic deletion")
            if previous is not None:verify_cycle(previous.parent,raw,password)
            target=root/f"cycle-{n+1:06d}"
            with _closing_run(run(raw,target,password,cycles=1,interval_seconds=interval_seconds,
                                  authorized=True,checkpoint=True,resume_from=previous)) as one:
                receipt=next(one)
                if next(one,None) is not None:raise RuntimeError("unexpected extra cycle")
            n+=1;completed+=1
            previous=target/"checkpoint-0001.qpc"
            yield dict(receipt,sequence=n,head_anchor=head_anchor(n,target),
                       initial_head_anchor_matched=expected_head is not None,rollback_protection=False)
            if max_cycles is not None and completed>=max_cycles:break
            if stop.wait(interval_seconds):break
    finally:
        lock.rmdir()

from contextlib import closing as _closing_run

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("manifest",type=Path)
    p.add_argument("--history-directory",type=Path,required=True)
    p.add_argument("--interval-seconds",type=int,required=True)
    p.add_argument("--max-cycles",type=int)
    p.add_argument("--expected-head",help="independently retained latest head anchor; refuse mismatch")
    p.add_argument("--authorized",action="store_true")
    p.add_argument("--supervisor-secret-pipe",action="store_true")
    a=p.parse_args(argv)
    stop=threading.Event()
    try:
        if not a.authorized or not a.supervisor_secret_pipe:raise PermissionError("explicit scope and secret pipe required")
        raw=read_selected_file(a.manifest,limit=MAX_MANIFEST)
        parse_manifest(raw)
        integer(a.interval_seconds,MIN_INTERVAL,MAX_INTERVAL)
        if a.max_cycles is not None:integer(a.max_cycles,1,MAX_HISTORY)
        password=read_supervisor_secret(sys.stdin)
        handlers={}
        try:
            for sig in (signal.SIGINT,signal.SIGTERM):
                handlers[sig]=signal.signal(sig,lambda *_:stop.set())
            for receipt in supervise(raw,a.history_directory,password,interval_seconds=a.interval_seconds,
                                     max_cycles=a.max_cycles,authorized=True,stop=stop,expected_head=a.expected_head):
                print(encode(receipt).decode("ascii"),flush=True)
        finally:
            password=None
            for sig,handler in handlers.items():signal.signal(sig,handler)
        return 0
    except (OSError,ValueError,TypeError,ImportError,RecursionError,EOFError,KeyboardInterrupt):
        print("Supervisor stopped or refused; review private history and authorization.",file=sys.stderr)
        return 2

if __name__=="__main__":raise SystemExit(main())
