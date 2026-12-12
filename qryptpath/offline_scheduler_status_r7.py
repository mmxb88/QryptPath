"""Status from the exact installed task; absent configuration is not a provider failure."""
import datetime as dt
import json
import os
import subprocess
from pathlib import Path

LAB = "QryptPath-Installer-R3-Status-Lab2"
KEYS = frozenset(("state","last_collection_utc","next_utc","interval_minutes","exit_code","elapsed_ms","error_category","running"))
STATES = frozenset(("not_configured","ready","running","disabled","queued","ownership_mismatch","unavailable"))
ERRORS = frozenset((None,"collection_incomplete","collector_failed","receipt_invalid","status_unavailable"))

def bare(state,error=None):
    return dict.fromkeys(KEYS) | dict(state=state,error_category=error,
                                     running=False if state=="not_configured" else None)

def validated(r):
    if type(r) is not dict or set(r)!=KEYS or r["state"] not in STATES or r["error_category"] not in ERRORS:
        raise ValueError("status shape")
    if r["running"] is not None and type(r["running"]) is not bool:raise ValueError("running shape")
    q=r["interval_minutes"]
    if q is not None and (type(q) is not int or q not in (30,60,1440)):raise ValueError("schedule cadence")
    q=r["exit_code"]
    if q is not None and (type(q) is not int or not 0<=q<2**32):raise ValueError("exit code")
    q=r["elapsed_ms"]
    if q is not None and (type(q) not in (int,float) or not 0<=q<=180000):raise ValueError("duration")
    for n in ("last_collection_utc","next_utc"):
        v=r[n]
        if v is not None and (type(v) is not str or len(v)>50 or dt.datetime.fromisoformat(v).utcoffset()!=dt.timedelta(0)):
            raise ValueError("UTC time")
    return r

def status(root):
    if root.parent.name!=LAB:return bare("not_configured")
    if not (root.parent/"scheduler-owner.json").is_file():return bare("not_configured")
    try:
        ps=Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
        script=(root/"scheduler/Schedule.ps1").resolve(strict=True)
        if script.parent!=root/"scheduler":raise ValueError("redirected status probe")
        p=subprocess.run([str(ps),"-NoLogo","-NoProfile","-NonInteractive","-File",str(script),"-Mode","Status","-Lab"],
                         capture_output=True,timeout=9,creationflags=subprocess.CREATE_NO_WINDOW)
        if p.returncode or not 0<len(p.stdout)<=4096:raise ValueError("task status unavailable")
        return validated(json.loads(p.stdout))
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        return bare("unavailable","status_unavailable")
