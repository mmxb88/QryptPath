"""Bounded, encrypted-index observations by scope; absence is not removal."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import re

from .core import identifier
from .scan_history_ux04 import _retention

_CAP=512
_SCOPES=16
_BYTES=180000
_SHA=re.compile(r"[a-f0-9]{64}\Z")
_AT=re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
_TABLE="consol04_asset_snapshots"
_DDL=("CREATE TABLE "+_TABLE+" (scope TEXT NOT NULL, seq INTEGER NOT NULL CHECK(seq>0), "
      "observed_utc TEXT NOT NULL, manifest TEXT NOT NULL, PRIMARY KEY(scope,seq)) WITHOUT ROWID")

def _canonical(x):
    return json.dumps(x,ensure_ascii=True,sort_keys=True,separators=(",",":"))

def _hash(value):
    return sha256(b"QryptPath-asset-history-v1\x00"+_canonical(value).encode()).hexdigest()

def _scope(tenant,fleet,machine):
    return _hash([identifier(tenant),identifier(fleet),identifier(machine)])

def _table(db,create=False):
    row=db.execute("SELECT sql FROM main.sqlite_schema WHERE name=? COLLATE NOCASE",(_TABLE,)).fetchall()
    if not row and create:
        db.execute(_DDL)
        return True
    if row and row!=[(_DDL,)]: raise ValueError("asset snapshot table not recognized")
    return bool(row)

def _known(db,scope,fleet,machine,check):
    # SELECT LIMIT plus byte caps; when scope is truncated refuse persistence
    # rather than converting unseen entries into confirmed removals.
    cur=db.execute("SELECT oid,kind,identity,detail FROM main.observation "
                   "WHERE fleet=? AND machine=? ORDER BY oid LIMIT ?",(fleet,machine,_CAP+1))
    observed={}
    try:
        for i,(oid,kind,identity,detail) in enumerate(cur):
            if i>=_CAP: raise ValueError("asset evidence scope exceeds laboratory limit")
            if i%16==0: check()
            if (type(kind) is not str or type(identity) is not str or type(detail) is not str
                or not 1<=len(kind)<=64 or not 1<=len(identity)<=512 or len(detail)>65536):
                raise ValueError("invalid bounded asset row")
            refs=[r[0] for r in db.execute(
                "SELECT digest FROM main.provenance WHERE oid=? ORDER BY digest LIMIT 33",(oid,))]
            if not refs or len(refs)>32 or any(not isinstance(ref,str) or not _SHA.fullmatch(ref) for ref in refs):
                raise ValueError("asset without bounded provenance")
            # A duplicate identity may carry distinct facts. Neither evidence
            # digest nor rowid is part of the stable ID.
            row=observed.setdefault(_hash([scope,kind,identity]),[set(),set()])
            row[0].add(_hash([kind,detail]))
            row[1].update(refs)
            if len(row[1])>64: raise ValueError("too many asset evidence links")
    finally:
        cur.close()
    return {k:{"facts":_hash(sorted(v[0])),"evidence":sorted(v[1])} for k,v in observed.items()}

def _validate(doc):
    if type(doc) is not dict or len(doc)>_CAP:
        raise ValueError("asset manifest outside bounds")
    for k,v in doc.items():
        if (not _SHA.fullmatch(k) or type(v) is not dict or set(v)!={"facts","evidence"}
            or type(v["facts"]) is not str or not _SHA.fullmatch(v["facts"])
            or type(v["evidence"]) is not list or not 1<=len(v["evidence"])<=64
            or any(type(x) is not str or not _SHA.fullmatch(x) for x in v["evidence"])
            or v["evidence"]!=sorted(set(v["evidence"]))):
            raise ValueError("bad asset manifest evidence")
    return doc

def _snapshots(db,scope,keep):
    out=[]
    if not _table(db):
        return out
    for seq,when,raw in db.execute("SELECT seq,observed_utc,manifest FROM main."+_TABLE+
                                   " WHERE scope=? ORDER BY seq DESC LIMIT ?",(scope,keep+1)):
        if type(seq) is not int or seq<=0 or not isinstance(when,str) or not _AT.fullmatch(when) or len(raw)>_BYTES:
            raise ValueError("invalid asset snapshot")
        datetime.strptime(when,"%Y-%m-%dT%H:%M:%SZ")
        x=_validate(json.loads(raw))
        if _canonical(x)!=raw: raise ValueError("asset snapshot not canonical")
        out.append((seq,when,x))
    if len(out)>keep: raise ValueError("asset retention policy exceeded")
    return out

def difference(current,previous):
    """Report newly observed, changed, unknown; never infer removal from silence."""
    _validate(current);_validate(previous)
    out=[]
    for k in sorted(set(current)|set(previous)):
        old=previous.get(k);new=current.get(k)
        if old is None: state="newly_observed"
        elif new is None: state="unknown"
        elif old["facts"]!=new["facts"]: state="confirmed_change"
        elif old["evidence"]!=new["evidence"]: state="provenance_changed"
        else: state="unchanged"
        out.append({"asset_id":k,"state":state,"before_evidence":old["evidence"] if old else [],
                    "after_evidence":new["evidence"] if new else []})
    return out

def _prune_scope(db,scope,keep):
    db.execute("DELETE FROM main."+_TABLE+" WHERE scope=? AND seq NOT IN "
               "(SELECT seq FROM main."+_TABLE+" WHERE scope=? ORDER BY seq DESC LIMIT ?)",
               (scope,scope,keep))

def prune_to_retention(db,keep):
    if not _table(db): return
    rows=db.execute("SELECT DISTINCT scope FROM main."+_TABLE+" LIMIT ?",(_SCOPES+1,)).fetchall()
    if len(rows)>_SCOPES: raise ValueError("too many stored scopes")
    for (scope,) in rows:
        _prune_scope(db,scope,keep)

class AssetHistoryReview:
    """Add to WindowsRevocableReview; share authenticated SQLCipher and retention.

    Not a scan and not a product GUI action yet. Capture admitted index evidence
    only; this module cannot create observation rows or assert deletions.
    """
    def save_asset_snapshot(self,grant,fleet,machine,*,consent=False):
        if consent is not True:raise PermissionError("explicit asset history consent required")
        self._check(grant)
        scope=_scope(grant.tenant,fleet,machine)
        def save(db):
            keep=_retention(db)
            prior=_snapshots(db,scope,keep)
            _table(db,create=True)
            if not prior:
                total=db.execute("SELECT COUNT(DISTINCT scope) FROM main."+_TABLE).fetchone()[0]
                if total>=_SCOPES: raise ValueError("too many asset history scopes")
            view=_known(db,scope,fleet,machine,lambda:self._check(grant))
            raw=_canonical(view)
            if len(raw)>_BYTES:raise ValueError("asset evidence manifest exceeds limit")
            seq=prior[0][0]+1 if prior else 1
            when=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            db.execute("INSERT INTO main."+_TABLE+" VALUES (?,?,?,?)",(scope,seq,when,raw))
            _prune_scope(db,scope,keep)
            return {"sequence":seq,"observed_utc":when,"assets":len(view),
                    "changes":difference(view,prior[0][2]) if prior else []}
        return self._summary_transaction(grant,save,write=True)

    def read_asset_history(self,grant,fleet,machine):
        self._check(grant)
        scope=_scope(grant.tenant,fleet,machine)
        def read(db):
            rows=_snapshots(db,scope,_retention(db))
            meta=[{"sequence":i,"observed_utc":when,"assets":len(data)} for i,when,data in rows]
            return {"snapshots":meta,"changes":difference(rows[0][2],rows[1][2]) if len(rows)>1 else []}
        return self._summary_transaction(grant,read,write=False)
