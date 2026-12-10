"""Explicit Linux-only private workspace and foreground sandbox launcher.

The operator must provision a trusted parent and a private directory owned
by the service UID. This is not isolation against the same UID or root.
No secrets are accepted on the command line, printed, or committed.
No installation, public listener or live account activation is performed.
"""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import stat
import sys
import threading
from .entitlements import Binding
from .local_service import run_local
from .reconciliation import scope
from .reconciliation_dispatch import MAX_BINDINGS
from .stripe_reader import RestrictedReader, SandboxAdapter
from .webhook_inbox import pairs, reject_constant

def private_file(directory_fd,name,*,create=False):
    flags=os.O_RDWR|os.O_CREAT if create else os.O_RDONLY
    fd=os.open(name,flags|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,0o600,dir_fd=directory_fd)
    try:
        s=os.fstat(fd)
        if (not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid()
                or stat.S_IMODE(s.st_mode)!=0o600 or s.st_nlink!=1):
            raise ValueError("private regular file required")
        return fd
    except BaseException:
        os.close(fd)
        raise

def read_private(directory_fd,name,limit):
    fd=private_file(directory_fd,name)
    try:
        with os.fdopen(fd,"rb",closefd=False) as f:
            raw=f.read(limit+1)
        if not 1<=len(raw)<=limit:
            raise ValueError("invalid private file length")
        return raw
    finally:
        os.close(fd)

def config(raw):
    d=json.loads(raw.decode("utf-8"),object_pairs_hook=pairs,parse_constant=reject_constant)
    if (type(d) is not dict or set(d)!={"account","prices","bindings","port"}
            or type(d["bindings"]) is not list or not 1<=len(d["bindings"])<=MAX_BINDINGS
            or type(d["port"]) is not int or not 1024<=d["port"]<=65535):
        raise ValueError("invalid sandbox configuration")
    bindings=[]
    for entry in d["bindings"]:
        if type(entry) is not dict or set(entry)!={"tenant","customer","subscription","price"}:
            raise ValueError("invalid binding entry")
        b=Binding(account=d["account"],**entry)
        scope(b,0)
        bindings.append(b)
    return d,bindings

@contextmanager
def workspace(path, *, require_webhook=True, include_prices=False):
    if not sys.platform.startswith("linux"):
        raise ValueError("private launcher requires Linux")
    import fcntl
    root=Path(path)
    if not root.is_absolute() or root.resolve()!=root:
        raise ValueError("absolute canonical workspace required")
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    lock=None
    try:
        s=os.fstat(fd)
        if s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o700:
            raise ValueError("private workspace required")
        lock=private_file(fd,"service.lock",create=True)
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        d,bindings=config(read_private(fd,"config.json",65536))
        key=read_private(fd,"stripe-read.key",512).decode("ascii").strip()
        secret=None
        if require_webhook:
            secret=read_private(fd,"webhook.secret",512).strip()
            if not secret.startswith(b"whsec_") or not 24<=len(secret)<=256:
                raise ValueError("test webhook signing secret required")
        reader=RestrictedReader(key)
        adapter=SandboxAdapter(reader=reader,account=d["account"],prices=d["prices"])
        if any(b.price not in d["prices"].values() for b in bindings):
            raise ValueError("unknown binding price")
        for name in ("billing.sqlite","billing.sqlite-journal","billing.sqlite-wal","billing.sqlite-shm"):
            try:
                check=private_file(fd,name,create=(name=="billing.sqlite"))
            except FileNotFoundError:
                if name=="billing.sqlite":raise
            else:
                os.close(check)
        result=dict(database=root/"billing.sqlite",secret=secret,account=d["account"],
                    bindings=bindings,adapter=adapter,port=d["port"])
        if include_prices:result["prices"]=dict(d["prices"])
        yield result
    finally:
        if lock is not None:os.close(lock)
        os.close(fd)

def main(argv=None):
    p=argparse.ArgumentParser(description="QryptPath local sandbox laboratory")
    p.add_argument("--workspace",required=True)
    modes=p.add_mutually_exclusive_group()
    modes.add_argument("--check-only",action="store_true",help="Verify sandbox bindings without opening an HTTP listener")
    modes.add_argument("--probe-only",action="store_true",help="Read full sandbox payment chains without opening a listener")
    args=p.parse_args(argv)
    stop=threading.Event()
    def request_stop(signum,frame):
        stop.set()
    previous={}
    try:
        for sig in (signal.SIGINT,signal.SIGTERM):
            previous[sig]=signal.signal(sig,request_stop)
        with workspace(args.workspace,require_webhook=not (args.check_only or args.probe_only)) as cfg:
            if args.probe_only:
                result=cfg["adapter"].probe(cfg["bindings"])
                print(json.dumps(result,sort_keys=True),flush=True)
                return 3 if result["unresolved"] else 0
            cfg["adapter"].preflight(cfg["bindings"])
            print("QRYPTPATH_TEST_PREFLIGHT_OK",flush=True)
            if not args.check_only and not stop.is_set():
                run_local(**cfg,stop=stop,on_ready=lambda address:print("QRYPTPATH_TEST_LOOPBACK_READY",flush=True))
        return 0
    except (OSError,ValueError,RuntimeError,TypeError):
        print("QRYPTPATH_TEST_SERVICE_REFUSED",file=sys.stderr)
        return 2
    finally:
        for sig,handler in previous.items():signal.signal(sig,handler)

if __name__=="__main__":
    raise SystemExit(main())
