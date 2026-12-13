"""Local SQLite index for reported observations. No authority or tenant ACL."""
from base64 import b64decode
from contextlib import contextmanager
from datetime import datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from datetime import timedelta
import zlib

from .core import identifier
from .offline_observation_register import ObservationRegister, encode, normalize, MAX_SOURCE, MAX_REGISTER
from .__main__ import unique_pairs
from .cert_evidence import classify_oid
from .ssh_evidence_v1 import timestamp

SCHEMA = """
CREATE TABLE meta (name TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE source (digest TEXT PRIMARY KEY, payload BLOB NOT NULL, size INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE observation (
  oid INTEGER PRIMARY KEY, fleet TEXT NOT NULL, machine TEXT NOT NULL, kind TEXT NOT NULL,
  identity TEXT NOT NULL, fingerprint TEXT, libname TEXT, detail TEXT NOT NULL,
  UNIQUE(fleet,machine,kind,identity,detail));
CREATE INDEX locate_observation ON observation(kind,identity,oid);
CREATE INDEX locate_certificate ON observation(fingerprint,oid) WHERE fingerprint IS NOT NULL;
CREATE INDEX locate_mapping ON observation(libname,oid) WHERE libname IS NOT NULL;
CREATE TABLE provenance (oid INTEGER NOT NULL REFERENCES observation, digest TEXT NOT NULL REFERENCES source,
  PRIMARY KEY(oid,digest)) WITHOUT ROWID;
CREATE TABLE imported (fleet TEXT NOT NULL, machine TEXT NOT NULL, digest TEXT NOT NULL REFERENCES source,
  PRIMARY KEY(fleet,machine,digest)) WITHOUT ROWID;
"""
Q = """SELECT o.oid,o.fleet,o.machine,o.kind,o.identity,o.fingerprint,o.detail,
  (SELECT group_concat(digest,',') FROM (
     SELECT digest FROM provenance AS p WHERE p.oid=o.oid ORDER BY digest)
  ) AS origins FROM observation AS o """
SHA = re.compile(r"[0-9a-f]{64}")

def _entity(row):
    if row["kind"] in ("certificate","pki"):
        return row["identity"]
    if row["kind"] in ("tls","tls-lab-report"):
        return row["detail"]["certificate_sha256"]
    return None

def _decoded(row):
    oid,fleet,machine,kind,identity,fp,detail,origins=row
    return dict(oid=oid,fleet=fleet,machine=machine,kind=kind,identity=identity,
                fingerprint=fp,detail=json.loads(detail),sources=origins.split(",") if origins else [])

class QualityIndex:
    """Use only a trusted local directory, one tenant per database; not for customer data.
    Opening a file is not tamper detection; no SQLCipher or hostile-host boundary.
    Only finite existing register/source schemas are imported; identities are reporter labels.
    """
    def __init__(self, path, tenant, *, create=False, authorized=False):
        if authorized is not True:
            raise PermissionError("explicit laboratory authorization required")
        self.tenant = identifier(tenant)
        path = Path(path)
        self.db = None
        if create:
            fd = os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            os.close(fd)
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError("regular index file required")
        if os.name == "posix" and path.stat().st_mode & 0o077:
            raise PermissionError("local index permissions too broad")
        db = sqlite3.connect(path.absolute().as_uri()+"?mode=rw",uri=True,timeout=4)
        try:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA foreign_keys=ON")
            if create:
                db.executescript(SCHEMA)
                db.executemany("INSERT INTO meta VALUES (?,?)",
                    [("tenant",self.tenant),("format","quality-index-03")])
                db.commit()
            if dict(db.execute("SELECT name,value FROM meta")) != {"tenant":self.tenant,"format":"quality-index-03"}:
                raise ValueError("index version or tenant mismatch")
            if db.execute("PRAGMA journal_mode=WAL").fetchone()[0]!="wal":
                raise ValueError("durable local WAL unavailable")
            db.execute("PRAGMA synchronous=FULL")
            self.db = db
        except BaseException:
            db.close()
            raise

    def close(self):
        if self.db is not None:
            self.db.close()
            self.db = None

    def __enter__(self):
        return self

    def __exit__(self,*_):
        self.close()

    def _ingest(self,fleet, machine, raw, rows):
        digest=sha256(raw).hexdigest()
        db=self.db
        if db.execute("SELECT 1 FROM imported WHERE fleet=? AND machine=? AND digest=?",(fleet,machine,digest)).fetchone():
            return 0
        db.execute("INSERT OR IGNORE INTO source VALUES (?,?,?)",(digest,zlib.compress(raw,3),len(raw)))
        db.execute("INSERT INTO imported VALUES (?,?,?)",(fleet,machine,digest))
        n=0
        for row in rows:
            kind,identity,detail=(row[k] for k in ("kind","identity","detail"))
            payload=encode(detail).decode("ascii")
            cursor=db.execute("""INSERT INTO observation(fleet,machine,kind,identity,fingerprint,libname,detail)
                VALUES(?,?,?,?,?,?,?) ON CONFLICT(fleet,machine,kind,identity,detail) DO NOTHING
                RETURNING oid""",(fleet,machine,kind,identity,_entity(row),identity.rsplit(":",1)[1] if kind=="mapping" else None,payload))
            inserted=cursor.fetchone()
            if inserted:
                oid=inserted[0]
                n+=1
            else:
                oid=db.execute("SELECT oid FROM observation WHERE fleet=? AND machine=? AND kind=? AND identity=? AND detail=?",
                               (fleet,machine,kind,identity,payload)).fetchone()[0]
            db.execute("INSERT OR IGNORE INTO provenance VALUES (?,?)",(oid,digest))
        return n

    @contextmanager
    def _write_scope(self):
        if getattr(self,"_quality_batch_open",False):
            yield
        else:
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                yield

    def add_validated_batch(self, operations, *, authorized=False):
        """Import up to 32 existing source operations in one FULL durability transaction."""
        if authorized is not True:
            raise PermissionError("explicit batch import required")
        if getattr(self,"_quality_batch_open",False):
            raise ValueError("nested import batch refused")
        if type(operations) not in (tuple,list) or not 1<=len(operations)<=32:
            raise ValueError("bounded batch required")
        total=0
        for job in operations:
            if type(job) is not tuple or len(job)!=4 or job[0] not in ("source","tls","ssh"):
                raise ValueError("invalid batched source")
            _,fleet,machine,raw=job
            identifier(fleet);identifier(machine)
            if type(raw) is not tuple or len(raw)!=2 or type(raw[0]) is not bytes or type(raw[1]) is not str:
                raise ValueError("invalid batched source bytes/scope")
            total+=len(raw[0])
        if total>3_500_000:
            raise ValueError("batch bytes limit")
        results=[]
        with self._write_scope():
            self._quality_batch_open=True
            try:
                for kind,fleet,machine,(raw,scope) in operations:
                    if kind=="source":
                        results.append(self.add_source(fleet,machine,raw,tenant=scope,authorized=True))
                    elif kind=="tls":
                        results.append(self.add_tls_capture(fleet,machine,raw,as_of=scope,authorized=True))
                    else:
                        results.append(self.add_ssh_batch(fleet,machine,raw,as_of=scope,authorized=True))
            finally:
                self._quality_batch_open=False
        return results

    def add_source(self, fleet, machine, raw, *, tenant, authorized=False):
        if authorized is not True:
            raise PermissionError("explicit import consent required")
        if tenant!=self.tenant:
            raise ValueError("source tenant mismatch")
        fleet,machine=identifier(fleet),identifier(machine)
        rows=normalize(raw)
        with self._write_scope():
            return self._ingest(fleet,machine,raw,rows)

    def add_register(self, fleet, raw, *, authorized=False):
        if authorized is not True:
            raise PermissionError("explicit register consent required")
        fleet=identifier(fleet)
        if not isinstance(raw,bytes) or not 1<=len(raw)<=MAX_REGISTER:
            raise ValueError("bounded register required")
        # Existing bounded loader checks tenant, source schema, hashes and row limits.
        register=ObservationRegister.restore(raw,self.tenant,authorized=True)
        grouped={}
        for row in register.snapshot()["rows"]:
            for digest in row["sources"]:
                grouped.setdefault((row["machine"],digest),[]).append(row)
        sources=json.loads(register.serialize())["sources"]
        with self._write_scope():
            added=0
            for s in sources:
                key=(s["machine"],s["sha256"])
                added+=self._ingest(fleet,s["machine"],b64decode(s["data"],validate=True),grouped.get(key,[]))
            return added

    def add_tls_capture(self,fleet,machine,raw,*,as_of,authorized=False):
        """Import *reported* loopback capture. The digest does not make it trusted."""
        if authorized is not True:
            raise PermissionError("explicit capture consent required")
        fleet,machine=identifier(fleet),identifier(machine)
        if type(raw) is not bytes or not 1<=len(raw)<=65536:
            raise ValueError("capture size")
        from .tls_session_comparison_06 import compare
        observed=json.loads(raw,object_pairs_hook=unique_pairs)
        validated=compare(self.tenant,[observed],as_of=as_of,max_age_seconds=86400)["rows"][0]
        fp=observed.get("leaf_sha256")
        if type(fp) is not str or not SHA.fullmatch(fp):
            raise ValueError("invalid leaf fingerprint")
        oid=validated["leaf_certificate_signature_oid"]
        if oid is not None:
            classify_oid(oid,"certificate-signature")
        # Keep temporal observation, not freshness computed at ingestion.
        record={k:v for k,v in validated.items() if k!="freshness"}
        record.update(observed_at=observed["observed_at"],certificate_sha256=fp,
                      provenance="reported-loopback-digest-not-attestation")
        with self._write_scope():
            return self._ingest(fleet,machine,raw,[dict(kind="tls-lab-report",
                 identity=validated["asset"],detail=record)])

    def add_ssh_batch(self,fleet,machine,raw,*,as_of,authorized=False):
        """Validate SSH claim shape; do not persist an aging classification."""
        if authorized is not True:
            raise PermissionError("explicit SSH consent required")
        fleet,machine=identifier(fleet),identifier(machine)
        if type(raw) is not bytes or not 1<=len(raw)<=1_000_000:
            raise ValueError("SSH evidence size")
        from .ssh_evidence_v1 import review
        data=json.loads(raw,object_pairs_hook=unique_pairs)
        observations=review(self.tenant,data,as_of=as_of,max_age_seconds=86400)["evidence"]
        if not observations:
            raise ValueError("empty SSH batch")
        records=[dict(kind="ssh-import",identity=r["asset"],
                      detail={k:v for k,v in r.items() if k!="freshness"}) for r in observations]
        with self._write_scope():
            return self._ingest(fleet,machine,raw,records)

    def source_bytes(self,digest,*,authorized=False):
        if authorized is not True:
            raise PermissionError("explicit evidence consent required")
        if not isinstance(digest,str) or not SHA.fullmatch(digest):
            raise ValueError("invalid source fingerprint")
        r=self.db.execute("SELECT payload,size FROM source WHERE digest=?",(digest,)).fetchone()
        if r is None:
            raise KeyError(digest)
        payload,size=r
        if not 1<=size<=MAX_SOURCE:
            raise ValueError("source size invalid")
        d=zlib.decompressobj()
        raw=d.decompress(payload,size+1)
        if len(raw)!=size or not d.eof or d.unused_data or sha256(raw).hexdigest()!=digest:
            raise ValueError("stored source integrity check failed")
        return raw

    def find(self, kind, identity, *, limit=200, after=0):
        if type(kind) is not str or type(identity) is not str or not 1<=len(identity)<=512:
            raise ValueError("bounded lookup required")
        if type(limit) is not int or not 1<=limit<=1000 or type(after) is not int or after<0:
            raise ValueError("page bounds")
        return [_decoded(row) for row in self.db.execute(
            Q+"WHERE kind=? AND identity=? AND oid>? ORDER BY oid LIMIT ?",(kind,identity,after,limit))]

    def related_certificate(self,fingerprint,*,limit=200,after=0):
        if type(fingerprint) is not str or not SHA.fullmatch(fingerprint):
            raise ValueError("invalid certificate fingerprint")
        if type(limit) is not int or not 1<=limit<=1000 or type(after) is not int or after<0:
            raise ValueError("page bounds")
        return [_decoded(row) for row in self.db.execute(
            Q+"WHERE fingerprint=? AND oid>? ORDER BY oid LIMIT ?",(fingerprint,after,limit))]

    def shared_library_name(self,name,*,limit=200):
        """Query equal mapped names, not a shared binary version or dependency."""
        if type(name) is not str or not 1<=len(name)<=128 or type(limit) is not int or not 1<=limit<=1000:
            raise ValueError("bounded mapping query required")
        return [_decoded(row) for row in self.db.execute(Q+"WHERE libname=? ORDER BY oid LIMIT ?",(name,limit))]

    def certificate_decisions(self,fingerprint,*,as_of,max_age=86400,
                              fleet=None,machine=None,service=None):
        """Select exact reported scope; findings are evidence gaps, not asset approvals.

        A service is the reporter's TLS asset label, not a scanned endpoint or ACL.
        A structurally verified lab capture does not prove any production deployment.
        """
        now=timestamp(as_of)
        if type(max_age) is not int or not 1<=max_age<=86400:
            raise ValueError("bounded freshness window required")
        scoped = fleet is not None or machine is not None or service is not None
        if scoped:
            if type(fingerprint) is not str or not SHA.fullmatch(fingerprint):
                raise ValueError("invalid certificate fingerprint")
            fleet,machine=identifier(fleet),identifier(machine)
            params = [fingerprint,fleet,machine]
            predicate = "WHERE fingerprint=? AND fleet=? AND machine=? "
            if service is not None:
                service=identifier(service)
                predicate += "AND kind IN ('tls','tls-lab-report') AND identity=? "
                params.append(service)
            rows=[_decoded(row) for row in self.db.execute(Q+predicate+"ORDER BY oid LIMIT 1000",params)]
        else:
            rows=self.related_certificate(fingerprint,limit=1000)
        if len(rows)==1000:
            raise ValueError("too many observations for bounded decision; review paged evidence")
        if not rows:
            raise ValueError("no matching reported evidence")
        result=[]
        selector = dict(fingerprint=fingerprint,fleet=fleet,machine=machine,service=service)
        scoped_key = sha256(encode(selector)).hexdigest() if scoped else fingerprint
        def origin(r, digest):
            record = dict(machine=r["fleet"]+"/"+r["machine"], kind=r["kind"],
                          identity=r["identity"], source=digest)
            if not scoped:
                return record
            date = r["detail"].get("observed_at") if r["kind"] in ("tls","tls-lab-report") else None
            when = timestamp(date) if date is not None else None
            state = ("unknown" if when is None else "future" if when>now else
                     "stale" if now-when>timedelta(seconds=max_age) else "current")
            body = {k:r[k] for k in ("fleet","machine","kind","identity","fingerprint","detail")}
            record.update(evidence_id=sha256(encode(body)).hexdigest(), reported_at=date,
                          freshness=state, basis=("reported-validated-loopback" if r["kind"]=="tls-lab-report"
                                                 else "reported-unattested"),
                          deployment_verified=False)
            return record
        def add(priority,state,why,action,verification,related):
            evidence=[]
            count=0
            for r in related:
                count += len(r["sources"])
                evidence.extend(origin(r,digest) for digest in r["sources"][:max(0,30-len(evidence))])
            result.append(dict(key=scoped_key+":"+why,priority=priority,state=state,why=why,action=action,
                       verification=verification,evidence=evidence,evidence_count=count))
        algorithms={}
        for r in rows:
            d=r["detail"]
            observed=[(a["field"],a["oid"]) for a in d.get("algorithms",[])]
            if r["kind"]=="pki":
                observed += [("public-key",d["public_key_oid"]),("certificate-signature",d["signature_oid"])]
            if r["kind"]=="tls-lab-report" and d["leaf_certificate_signature_oid"] is not None:
                observed.append(("certificate-signature",d["leaf_certificate_signature_oid"]))
            for field,oid in observed:
                algorithms.setdefault(field,{}).setdefault(oid,[]).append(r)
        for v in algorithms.values():
            if len(v)>1:
                add(1,"conflict","OID_CONFLICT","RECOLLECT_CERT","MATCH_FINGERPRINT_AND_OIDS",
                    list({r["oid"]:r for vv in v.values() for r in vv}.values()))
                break
        historical=[]
        incomplete=[]
        partial=[]
        for r in rows:
            d=r["detail"]
            if r["kind"] not in ("tls","tls-lab-report"):
                continue
            when=timestamp(d["observed_at"])
            if when>now or now-when>timedelta(seconds=max_age):
                historical.append(r)
                continue
            group=d.get("group_classification",d.get("key_exchange_classification"))
            auth=d.get("handshake_signature_classification")
            # Legacy aggregate remains compatible; scoped product decisions
            # cannot promote an unauthenticated import into a validated capture.
            if scoped and r["kind"] != "tls-lab-report":
                incomplete.append(r)
                continue
            if group=="hybrid-pqc-group-observed" and auth=="classical-signature-observed":
                partial.append(r)
            if group in (None,"unknown","not-observed") or auth in (None,"unknown"):
                incomplete.append(r)
        if historical:add(1,"stale","STALE_TLS","REPEAT_AUTHENTICATED_SESSION","FRESH_SIGNED_SCOPE",historical)
        if partial:add(2,"partial","HYBRID_CLASSICAL","PLAN_AUTHENTICATION","VERIFY_AUTH_AND_CHAIN",partial)
        if incomplete:add(2,"verify","MISSING_TLS_DIMENSIONS","COLLECT_GROUP_SIGNATURE","CHECK_BOTH_PROVIDER_FIELDS",incomplete)
        add(3,"verify","REPORTED_ONLY","CONFIRM_DEPLOYMENT","CHECK_REAL_SERVICE_SCOPE",rows)
        report = dict(schema="qryptpath-quality03-decisions-1",tenant=self.tenant,scope="reported-local-evidence-only",
                      decisions=sorted(result,key=lambda r:(r["priority"],r["key"])))
        if scoped:
            report.update(selection=selector,as_of=as_of,max_age_seconds=max_age,
                          deployment_verified=False)
        return report

    def counts(self):
        return {n:self.db.execute("SELECT count(*) FROM "+n).fetchone()[0]
                 for n in ("observation","source","imported","provenance")}

    def export_evidence(self, stream, *, authorized=False):
        """Incremental NDJSON; contains reported observations and provenance digests.
        Raw blobs remain locally retrievable; no CBOM schema or stand-alone archive claim.
        The caller must stage/write/publish safely and protect the output.
        """
        if authorized is not True:
            raise PermissionError("explicit plaintext export consent required")
        n=0
        # One consistent read transaction despite independent commits by another connection.
        with self.db:
            self.db.execute("BEGIN")
            stream.write(encode(dict(schema="qryptpath-quality-index-evidence-03",tenant=self.tenant,
                assurance="reported-only",provenance="retrieve-exact-source-from-index-by-sha256"))+b"\n")
            for row in self.db.execute(Q+"ORDER BY oid"):
                stream.write(encode(_decoded(row))+b"\n")
                n+=1
            stream.write(encode(dict(complete=True,rows=n))+b"\n")
        return n
