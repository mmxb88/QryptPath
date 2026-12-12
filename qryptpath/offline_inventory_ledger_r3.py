"""Inventory R3: authenticated, encrypted state with transactional collection tickets."""
from contextlib import closing
from datetime import datetime, timezone
import json
import os
import re
import secrets
import sqlite3

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .offline_inventory_scope import compare_scoped

AAD=b"QryptPath Inventory R3 sealed ledger v1"
MAX_BYTES=12_000_000
HEX=re.compile(r"[0-9a-f]{64}\Z")


TLS_CIPHER=re.compile(r"[A-Z0-9_-]{1,80}\Z",re.ASCII)
TLS_PROTOCOL=frozenset(("TLSv1.2","TLSv1.3"))


def summarize_tls(rows):
    """Return only bounded loopback negotiation facts, no certificate identities."""
    if type(rows) is not list or not 1<=len(rows)<=2:
        return None
    out=[]
    for row in rows:
        if (type(row) is not dict or row.get("schema")!="qryptpath-loopback-tls-r8"
                or row.get("state")!="observed"):
            return None
        proto,suite,chain=(row.get(k) for k in ("protocol","cipher_suite","verified_chain_sha256"))
        if (type(proto) is not str or proto not in TLS_PROTOCOL
            or type(suite) is not str or not TLS_CIPHER.fullmatch(suite)
            or type(chain) is not list or not 1<=len(chain)<=10
            or any(type(x) is not str or not HEX.fullmatch(x) for x in chain)):
            return None
        out.append(dict(protocol=proto,cipher_suite=suite,verified_chain_length=len(chain)))
    if len({x["protocol"] for x in out})!=len(out):
        return None
    return out


def historical_tls(head,scope,history):
    """Only the authenticated head for the same scope can supply history."""
    if not head:
        return None
    rows=summarize_tls(head["snapshot"]["evidence"].get("tls_loopback_verified"))
    if rows:
        when=next((e["observed_utc"] for e in reversed(history)
                   if e["scope"]==scope and e["sequence"]==head["sequence"] and e["complete"]),None)
        if when is not None:
            return dict(sequence=head["sequence"],observed_utc=when,observations=rows)
    cached=head.get("last_tls_loopback")
    if (type(cached) is not dict or set(cached)!={"sequence","observed_utc","observations"}
        or type(cached["sequence"]) is not int or not 1<=cached["sequence"]<=head["sequence"]
        or type(cached["observed_utc"]) is not str or not 1<=len(cached["observed_utc"])<=40):
        return None
    try:
        if datetime.fromisoformat(cached["observed_utc"]).utcoffset() is None:
            return None
    except ValueError:
        return None
    items=cached["observations"]
    if type(items) is not list or not 1<=len(items)<=2:
        return None
    for v in items:
        if (type(v) is not dict or set(v)!={"protocol","cipher_suite","verified_chain_length"}
            or type(v["protocol"]) is not str or v["protocol"] not in TLS_PROTOCOL
            or type(v["cipher_suite"]) is not str or not TLS_CIPHER.fullmatch(v["cipher_suite"])
            or type(v["verified_chain_length"]) is not int or not 1<=v["verified_chain_length"]<=10):
            return None
    if len({x["protocol"] for x in items})!=len(items):
        return None
    return cached


class StaleCollection(ValueError):
    pass


class Ledger:
    def __init__(self, path, key, *, authorized=False, timeout=2):
        if authorized is not True:
            raise PermissionError("explicit inventory authorization required")
        if type(key) is not bytes or len(key)!=32:
            raise ValueError("protected local ledger key required")
        self.path=path
        self.aes=AESGCM(key)
        self.timeout=timeout

    def _seal(self, value):
        payload=json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
        if len(payload)>MAX_BYTES:raise ValueError("ledger exceeds capacity")
        nonce=os.urandom(12)
        return nonce+self.aes.encrypt(nonce,payload,AAD)

    def _open(self, con):
        row=con.execute("SELECT payload FROM sealed WHERE slot=1").fetchone()
        if row is None or not 28<=len(row[0])<=MAX_BYTES+28:
            raise ValueError("missing or oversized authenticated ledger")
        blob=row[0]
        state=json.loads(self.aes.decrypt(blob[:12],blob[12:],AAD))
        if state.get("version")!=1 or set(state)!={"version","issued","pending","head","history","fence"}:
            raise ValueError("unrecognized authenticated ledger")
        return state

    def initialize(self):
        # Explicit initialization only. An existing database can never be silently reset.
        fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_RDWR,0o600)
        os.close(fd)
        with closing(sqlite3.connect(self.path,timeout=self.timeout)) as con:
            con.execute("PRAGMA synchronous=FULL")
            with con:
                con.execute("BEGIN IMMEDIATE")
                con.execute("CREATE TABLE sealed(slot INTEGER PRIMARY KEY CHECK(slot=1), payload BLOB NOT NULL)")
                con.execute("INSERT INTO sealed VALUES(1,?)",(self._seal(
                    {"version":1,"issued":0,"pending":{},"head":{},"history":[],"fence":{}}),))

    def _change(self, fn):
        from pathlib import Path
        uri=Path(self.path).resolve(strict=True).as_uri()+"?mode=rw"
        with closing(sqlite3.connect(uri,uri=True,timeout=self.timeout)) as con:
            con.execute("PRAGMA synchronous=FULL")
            with con:
                con.execute("BEGIN IMMEDIATE")
                state=self._open(con)
                result=fn(state)
                con.execute("UPDATE sealed SET payload=? WHERE slot=1",(self._seal(state),))
        return result

    def observe(self):
        from pathlib import Path
        uri=Path(self.path).resolve(strict=True).as_uri()+"?mode=ro"
        with closing(sqlite3.connect(uri,uri=True,timeout=self.timeout)) as con:
            s=self._open(con)
        return {"issued":s["issued"],"heads":{k:v["sequence"] for k,v in s["head"].items()},
                "history":s["history"]}

    def begin(self, scope):
        if not isinstance(scope,str) or HEX.fullmatch(scope) is None:
            raise ValueError("verified scope required")
        def reserve(s):
            if s["issued"]>=2**63-2:
                raise ValueError("collection counter exhausted")
            n=s["issued"]=s["issued"]+1
            ticket=secrets.token_hex(32)
            pending=s["pending"]
            if len(pending)>=32:
                del pending[min(pending,key=lambda k:pending[k]["sequence"])]
            pending[ticket]={"sequence":n,"scope":scope}
            return ticket
        return self._change(reserve)

    def publish(self, ticket, snapshot):
        if not isinstance(ticket,str) or HEX.fullmatch(ticket) is None:
            raise ValueError("invalid collection ticket")
        scope=snapshot.get("scope_id")
        value=snapshot["evidence"]
        rows=value["rows"]
        if not isinstance(rows,list) or len(rows)>4096 or any(not isinstance(r,dict) for r in rows):
            raise ValueError("invalid inventory")
        if value.get("complete") is True and (not rows or any(r.get("status")!="parsed" for r in rows)):
            raise ValueError("contradictory completeness")
        def finish(s):
            valid=s["pending"].get(ticket)
            if valid is None or valid["scope"]!=scope:
                raise StaleCollection("unknown, expired or wrong-scope ticket")
            n=valid["sequence"]
            if n<=s["fence"].get(scope,0):
                raise StaleCollection("older than a published observation")
            previous=s["head"].get(scope)
            complete=value.get("complete") is True
            diff=compare_scoped(previous["snapshot"],snapshot) if previous and complete else {}
            event={"scope":scope,"sequence":n,"complete":complete,"added":diff.get("added"),
                   "not_reobserved":diff.get("not_reobserved"),"deletion_verified":False,
                   "observed_utc":datetime.now(timezone.utc).isoformat()}
            s["fence"][scope]=n
            if complete:
                if scope not in s["head"] and len(s["head"])>=32:
                    raise ValueError("scope capacity")
                next_head={"sequence":n,"snapshot":snapshot}
                observed=summarize_tls(value.get("tls_loopback_verified"))
                note=(dict(sequence=n,observed_utc=event["observed_utc"],observations=observed)
                      if observed else historical_tls(previous,scope,s["history"]))
                if note is not None:
                    next_head["last_tls_loopback"]=note
                s["head"][scope]=next_head
            if len(s["fence"])>64:raise ValueError("scope capacity")
            del s["pending"][ticket]
            s["history"]=(s["history"]+[event])[-256:]
            return event
        return self._change(finish)
