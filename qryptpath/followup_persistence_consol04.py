"""Encrypted, tenant-scoped follow-up snapshots; verification remains live-only."""
from dataclasses import asdict,fields
import json
from .decision_actions_consol03 import (Action,PlanSession,Target,MAX_ACTIONS,TEXT,
                                        _day,_digest,_string,_time,_key)

TABLE="qp_followup_consol04"
MAX_PAYLOAD=1024*1024
VERIFY=("verification_ref","verification_at","verification_valid_until")

def decode(raw,tenant):
    if type(raw) is not str or len(raw.encode())>MAX_PAYLOAD: raise ValueError("invalid saved plan size")
    data=json.loads(raw)
    if type(data) is not list or len(data)>MAX_ACTIONS: raise ValueError("invalid saved plan")
    rows={}
    keys={f.name for f in fields(Action)}-set(VERIFY)
    for item in data:
        if type(item) is not dict or set(item)!=keys: raise ValueError("invalid saved action")
        _digest(item["id"])
        if item["id"] in rows: raise ValueError("duplicate action")
        item["target"]=Target(**item["target"])
        if item["recommendation"] not in TEXT["en"] or not item["recommendation"].startswith("VERIFY_"):
            raise ValueError("unknown recommendation")
        if item["id"]!=_key([tenant,asdict(item["target"]),item["recommendation"]]):
            raise ValueError("action scope mismatch")
        _string(item["rationale"],400)
        _string(item["owner"],empty=True)
        _day(item["due"])
        if item["declared_at"] is not None: _time(item["declared_at"])
        if type(item["priority"]) is not int or not 1<=item["priority"]<=5: raise ValueError("invalid priority")
        for k,cap in (("depends_on",20),("source_refs",30)):
            a=item[k]
            if type(a) is not list or len(a)>cap or len(set(a))!=len(a): raise ValueError("invalid references")
            item[k]=tuple(_digest(x) for x in a)
        row=Action(**item)
        rows[row.id]=row
    done=set()
    def walk(ident,stack):
        if ident in stack or ident not in rows: raise ValueError("invalid dependency graph")
        if ident in done: return
        for dep in rows[ident].depends_on: walk(dep,stack|{ident})
        done.add(ident)
    for ident in rows: walk(ident,set())
    return rows

class EncryptedPlanSession(PlanSession):
    persists_confirmed_actions = True
    def __init__(self,backend,guard,*,verifier=None):
        from .desktop_cipher_backend_04 import CipherReviewBackend
        if not isinstance(backend,CipherReviewBackend): raise PermissionError("encrypted review required")
        self._backend=backend
        super().__init__(guard,verifier=verifier)
        scope,db=self._bound()
        self._saved=self._read(db,scope.tenant)
        if self._saved: self._rows=decode(self._saved[1],scope.tenant)
        self._bound()

    def _bound(self,admin=False):
        scope=self._check(admin=admin)
        backend=self._backend
        if backend.scope()!=scope or backend.encrypted() is not True: raise PermissionError("encrypted review revoked")
        index=backend.index
        if hasattr(index,"attest_storage") and index.attest_storage() is not True:
            raise PermissionError("storage admission failed")
        db=index.db
        if (db.execute("PRAGMA cipher_version").fetchone() is None
            or db.execute("SELECT value FROM main.meta WHERE name='tenant'").fetchall()!=[(scope.tenant,)]):
            raise PermissionError("incorrect encrypted tenant")
        return scope,db

    @staticmethod
    def _read(db,tenant):
        if db.execute("SELECT 1 FROM main.sqlite_schema WHERE name=? AND type='table'",(TABLE,)).fetchone() is None:
            return None
        return db.execute(f"SELECT revision,payload FROM main.{TABLE} WHERE tenant=?",(tenant,)).fetchone()

    def _commit(self,old):
        scope,db=self._bound(admin=True)
        if db.in_transaction: raise RuntimeError("review transaction already active")
        payload=[]
        for row in self._rows.values():
            obj=asdict(row)
            for k in VERIFY: obj.pop(k)
            payload.append(obj)
        raw=json.dumps(payload,ensure_ascii=True,sort_keys=True,separators=(",",":"))
        decode(raw,scope.tenant)
        if old==self._rows: return
        try:
            db.execute("BEGIN IMMEDIATE")
            if self._read(db,scope.tenant)!=self._saved: raise ValueError("plan changed in another session; reopen")
            db.execute(f"CREATE TABLE IF NOT EXISTS main.{TABLE}(tenant TEXT PRIMARY KEY,revision INTEGER NOT NULL CHECK(revision>0),payload TEXT NOT NULL) WITHOUT ROWID")
            rev=self._saved[0]+1 if self._saved else 1
            db.execute(f"INSERT INTO main.{TABLE} VALUES (?,?,?) ON CONFLICT(tenant) DO UPDATE SET revision=excluded.revision,payload=excluded.payload",(scope.tenant,rev,raw))
            if self._bound(admin=True)!=(scope,db): raise PermissionError("scope changed before commit")
            db.commit()
            self._saved=(rev,raw)
        except BaseException:
            if self._backend.index.db is db: db.rollback()
            raise
        self._bound(admin=True)

    def _change(self,call,*args,**kwargs):
        old=dict(self._rows)
        try:
            result=call(*args,**kwargs)
            self._commit(old)
            return result
        except BaseException:
            if not self._closed: self._rows=old
            raise

    def update(self,*args,**kwargs):
        return self._change(super().update,*args,**kwargs)

    def declare(self,*args,**kwargs):
        return self._change(super().declare,*args,**kwargs)

