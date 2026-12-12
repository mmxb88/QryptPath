"""Local-only QryptPath native dashboard projection. No certificate identities leave the reader."""
import datetime as dt
import hmac
import json
import os
import re
import sqlite3
import subprocess
import sys
from collections import Counter
from contextlib import closing
from pathlib import Path

from .msp_windows_dpapi import load_protected_key
from .offline_inventory_dashboard_r3 import aggregate
from .offline_inventory_ledger_r3 import Ledger, historical_tls, summarize_tls

TASK = "QryptPath UB - qualification locale 30 min"
OID = {"1.2.840.113549.1.1.1":"RSA", "1.2.840.113549.1.1.10":"RSA-PSS",
       "1.2.840.10045.2.1":"EC", "1.2.840.10040.4.1":"DSA", "1.3.101.112":"Ed25519",
       "1.3.101.113":"Ed448", "1.3.101.110":"X25519", "1.3.101.111":"X448"}
PQ_PLAN = frozenset(OID.values())
LEGACY_SIGNATURE = frozenset({"1.2.840.113549.1.1.2", "1.2.840.113549.1.1.4",
                              "1.2.840.113549.1.1.5", "1.2.840.10040.4.3",
                              "1.2.840.10045.4.1", "1.3.14.3.2.29"})
PS = r"""
$ErrorActionPreference='Stop'
$t=Get-ScheduledTask -TaskName 'QryptPath UB - qualification locale 30 min' -TaskPath '\'
$i=$t|Get-ScheduledTaskInfo
$n=$null;$l=$null
if($i.NextRunTime.Year -ge 2000){$n=$i.NextRunTime.ToUniversalTime().ToString('o')}
if($i.LastRunTime.Year -ge 2000){$l=$i.LastRunTime.ToUniversalTime().ToString('o')}
[ordered]@{state=[string]$t.State;next_utc=$n;last_utc=$l;last_result=[uint32]$i.LastTaskResult}|ConvertTo-Json -Compress
"""

def projection(state, now):
    core = aggregate(state, now)
    scope, head = next(iter(state["head"].items()))
    groups = Counter()
    signature_legacy = small_rsa = invalid_serial = serial_coverage = 0
    for row in head["snapshot"]["evidence"]["rows"]:
        algo = OID.get(row.get("public_key_oid"), "Other/unknown")
        bits = row.get("key_bits")
        bits = bits if type(bits) is int and 0 < bits <= 65536 else None
        groups[algo,bits] += 1
        signature_legacy += row.get("signature_oid") in LEGACY_SIGNATURE
        small_rsa += algo in {"RSA","RSA-PSS"} and bits is not None and bits < 2048
        serial_coverage += row.get("serial_class") in {"positive","zero","negative"}
        invalid_serial += row.get("serial_class") in {"zero","negative"}
    core["groups"] = [dict(algorithm=a, bits=b, count=c, pq_review=a in PQ_PLAN)
                      for (a,b),c in sorted(groups.items(), key=lambda it:(it[0][0],it[0][1] or 0))]
    core["anomalies"] = {"legacy_signature":signature_legacy,"rsa_lt_2048":small_rsa,
                         "atypical_serial_observed":invalid_serial if serial_coverage else None}
    core["pq_review"] = sum(x["count"] for x in core["groups"] if x["pq_review"])
    observations=head["snapshot"]["evidence"].get("crypto_observations")
    if (isinstance(observations,dict) and observations.get("schema")=="qryptpath-local-crypto-observations-r7"
        and len(json.dumps(observations))<24576):core["crypto_observations"]=observations
    tls=summarize_tls(head["snapshot"]["evidence"].get("tls_loopback_verified"))
    if tls:
        core["tls_loopback_verified"]=tls   # only the current generation, as before
    previous=historical_tls(head,scope,state["history"])
    if previous is not None:
        core["last_tls_loopback"]=dict(previous,not_reobserved=previous["sequence"]!=head["sequence"])
    return core

def load(root, now):
    folder = root.resolve(strict=True)
    db = (folder/"inventory-r3.sqlite3").resolve(strict=True)
    key_file = (folder/"secure-key.dpapi").resolve(strict=True)
    if db.parent != folder or key_file.parent != folder:
        raise ValueError("unexpected inventory location")
    key = hmac.digest(load_protected_key(key_file), b"qryptpath-r3/ledger", "sha256")
    ledger = Ledger(db,key,authorized=True)
    with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True,timeout=1)) as con:
        con.execute("PRAGMA query_only=ON")
        return projection(ledger._open(con),now)

def scheduler(*, portable_lab=False):
    try:
        ps = Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
        code = PS.replace(TASK,"QryptPath Installer R2 - laboratoire") if portable_lab else PS
        p = subprocess.run([str(ps),"-NoLogo","-NoProfile","-NonInteractive","-Command",code],
            capture_output=True,timeout=8,creationflags=subprocess.CREATE_NO_WINDOW)
        if p.returncode or len(p.stdout)>1200:raise ValueError
        r=json.loads(p.stdout)
        if set(r)!={"state","next_utc","last_utc","last_result"} or r["state"] not in {"Ready","Running","Disabled","Queued","Unknown"}:raise ValueError
        for n in ("next_utc","last_utc"):
            if r[n] is not None and (not isinstance(r[n],str) or len(r[n])>50 or dt.datetime.fromisoformat(r[n]).tzinfo is None):raise ValueError
        if type(r["last_result"]) is not int:raise ValueError
        return r
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        return dict(state="Unavailable",next_utc=None,last_utc=None,last_result=None)

def main():
    if sys.platform!="win32" or sys.prefix==sys.base_prefix:return 4
    root=Path.home()/"QryptPath-UB-Cycle-20261211"/"R3-shadow-qualification"
    try:
        data=load(root,dt.datetime.now(dt.timezone.utc))
    except Exception:
        print('{"state":"inventory_unavailable"}')
        return 4
    data["scheduler"]=scheduler()
    print(json.dumps(data,ensure_ascii=True,separators=(",",":")))
    return 0

if __name__=="__main__":raise SystemExit(main())
