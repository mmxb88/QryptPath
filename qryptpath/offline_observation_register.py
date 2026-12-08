"""Bounded offline, single-tenant evidence register. No automatic asset admission."""
import base64
import copy
import hashlib
import json
import re
from pathlib import Path
from .core import identifier
from .__main__ import unique_pairs
from .offline_planner import read_selected_file
from .msp_report_publish import publish_report
from .offline_public_certificates import parse_snapshot as public_certificates
from .offline_crypto_components import parse_snapshot as components
from .offline_process_mappings import parse_snapshot as mappings
from .msp_certificate_review import review_queue
from .offline_tls_acquisition import TLSAcquisition

SCHEMA="qryptpath-observation-register-1"
MAX_SOURCE=2_000_000
MAX_TOTAL=3_500_000
MAX_REGISTER=6_000_000
MAX_SOURCES=64
MAX_ROWS=10000
SHA=re.compile("[0-9a-f]{64}")

def encode(d):
    return json.dumps(d,sort_keys=True,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode()

def tls_rows(d):
    # Validate the supplied report through the existing adapter with a
    # local data-only callback; never open a connection while importing.
    required={"schema","host","port","observed_at","protocol","cipher_suite","certificate_sha256",
              "trust_profile","certificate_hostname_verified","handshake_completed","cipher_classification",
              "negotiated_key_exchange","server_handshake_signature","key_exchange_classification",
              "certificate_signature_algorithm","pqc_status","migration_authorized","coverage","limitations"}
    if type(d) is not dict or set(d)!=required:raise ValueError("unsupported TLS observation fields")
    m=TLSAcquisition(lambda *a,**kw:d)
    ca=None if d["trust_profile"]=="runtime-default-trust" else "declared-ca"
    m.collect(d["host"],d["port"],authorized=True,cafile=ca)
    if d["certificate_signature_algorithm"]!="not-observed" or type(d["limitations"]) is not str or len(d["limitations"])>512:
        raise ValueError("invalid TLS limitations")
    return {"kind":"tls","identity":d["host"]+":"+str(d["port"]),
            "detail":{k:d[k] for k in ("protocol","cipher_suite","certificate_sha256","negotiated_key_exchange","key_exchange_classification","server_handshake_signature","trust_profile","observed_at")}}

def normalize(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_SOURCE:raise ValueError("invalid source size")
    d=json.loads(raw.decode("utf-8-sig"),object_pairs_hook=unique_pairs)
    if type(d) is not dict:raise ValueError("invalid source")
    schema=d.get("schema")
    if schema=="qryptpath-public-certificates-1":
        r=public_certificates(raw)
        return [dict(kind="certificate",identity=x["sha256"],detail={"algorithms":x["algorithms"]}) for x in r["rows"]]
    if schema in ("qryptpath-windows-certificates-2","qryptpath-certificate-review-1"):
        if schema=="qryptpath-windows-certificates-2":r=review_queue(raw)
        else:
            required={"schema","location","store","total","rows","source_sha256","coverage","evidence_verified","chain_verified","migration_authorized","limitation"}
            if set(d)!=required or type(d["rows"]) is not list or not isinstance(d["source_sha256"],str) or not SHA.fullmatch(d["source_sha256"]):raise ValueError("invalid Windows report")
            rows=[]
            for x in d["rows"]:
                if type(x) is not dict or type(x.get("algorithms")) is not list or len(x["algorithms"])!=2:raise ValueError("invalid certificate row")
                a,b=x["algorithms"]
                if not isinstance(a,dict) or not isinstance(b,dict):raise ValueError("invalid algorithms")
                rows.append(dict(sha256=x.get("sha256"),public_key_oid=a.get("oid"),signature_oid=b.get("oid")))
            r=review_queue(encode(dict(schema="qryptpath-windows-certificates-2",location=d["location"],store=d["store"],total=d["total"],rows=rows)))
            r["source_sha256"]=d["source_sha256"]
            if r!=d:raise ValueError("inconsistent Windows report")
        return [dict(kind="certificate",identity=x["sha256"],detail={"algorithms":x["algorithms"],"location":r["location"],"store":r["store"]}) for x in r["rows"]]
    if schema=="qryptpath-crypto-components-1":
        r=components(raw)
        return [dict(kind="component",identity=x["source"]+":"+x["name"]+":"+x["architecture"],detail={"version":x["version"]}) for x in r["rows"]]
    if schema in ("qryptpath-process-crypto-mappings-1","qryptpath-windows-process-crypto-mappings-1"):
        r=mappings(raw)
        return [dict(kind="mapping",identity=r["application"]+":"+x["library"],detail={"deleted":x["deleted"],"platform":"windows" if schema.startswith("qryptpath-windows") else "linux"}) for x in r["rows"]]
    if schema=="qryptpath-msp-tls-observation-1":return [tls_rows(d)]
    if schema=="qryptpath-tls-list-observations-1":
        from .msp_tls_discovery import validate_endpoint
        from .offline_tls_batch import MAX_ENDPOINTS
        if set(d)!={"schema","requested","attempted","completed","complete","rows","migration_authorized","coverage"} or d["complete"] is not True or d["migration_authorized"] is not False or d["coverage"]!="explicit-list-only":raise ValueError("invalid batch")
        n=d["requested"]
        if type(n) is not int or not 1<=n<=MAX_ENDPOINTS or type(d["attempted"]) is not int or type(d["completed"]) is not int or d["attempted"]!=n or d["completed"]!=n or type(d["rows"]) is not list or len(d["rows"])!=n:raise ValueError("invalid batch count")
        seen=set();out=[]
        for x in d["rows"]:
            if type(x) is not dict or set(x)!={"host","port","status","observation","draft"}:raise ValueError("invalid batch row")
            ep=validate_endpoint(x["host"],x["port"])
            if ep!=(x["host"],x["port"]) or ep in seen:raise ValueError("invalid endpoint")
            seen.add(ep)
            if x["status"]=="refused" and x["observation"] is None and x["draft"] is None:
                out.append(dict(kind="tls-refused",identity=ep[0]+":"+str(ep[1]),detail={}))
            elif x["status"]=="observed":
                obs=x["observation"]
                row=tls_rows(obs)
                if (obs["host"],obs["port"])!=ep:raise ValueError("endpoint mismatch")
                m=TLSAcquisition(lambda *a,**kw:obs)
                m.collect(*ep,authorized=True,cafile=None if obs["trust_profile"]=="runtime-default-trust" else "declared-ca")
                if x["draft"]!=m.draft():raise ValueError("inconsistent batch draft")
                out.append(row)
            else:raise ValueError("invalid batch status")
        return out
    raise ValueError("unsupported observation source")

class ObservationRegister:
    def __init__(self,tenant):
        self.tenant=identifier(tenant)
        self._sources={}
        self._rows={}

    def clear(self):self._sources.clear();self._rows.clear()

    def add(self,machine,raw,*,authorized=False):
        if authorized is not True:raise PermissionError("explicit import consent required")
        machine=identifier(machine)
        rows=normalize(raw)
        digest=hashlib.sha256(raw).hexdigest()
        key=(machine,digest)
        if key in self._sources:return False
        if len(self._sources)>=MAX_SOURCES or sum(len(x) for x in self._sources.values())+len(raw)>MAX_TOTAL:raise ValueError("register source limit")
        new={}
        for x in rows:
            row=dict(machine=machine,**x)
            k=encode(row)
            new[k]=row
        if len(self._rows.keys()|new.keys())>MAX_ROWS:raise ValueError("register row limit")
        self._sources[key]=raw
        for k,row in new.items():
            if k not in self._rows:self._rows[k]=dict(row,sources=[])
            self._rows[k]["sources"].append(digest)
            self._rows[k]["sources"].sort()
        return True

    def snapshot(self):
        return dict(tenant=self.tenant,sources=len(self._sources),rows=copy.deepcopy([self._rows[k] for k in sorted(self._rows)]),
                    evidence_verified=False,migration_authorized=False)

    def serialize(self):
        d=dict(schema=SCHEMA,tenant=self.tenant,sources=[dict(machine=k[0],sha256=k[1],data=base64.b64encode(self._sources[k]).decode("ascii")) for k in sorted(self._sources)])
        raw=encode(d)
        if len(raw)>MAX_REGISTER:raise ValueError("register size limit")
        return raw

    def save(self,path,*,plaintext_confirmed=False):
        if plaintext_confirmed is not True:raise PermissionError("explicit plaintext consent required")
        if Path(path).suffix.lower()!=".json":raise ValueError("JSON required")
        publish_report(Path(path),self.serialize())

    @classmethod
    def restore(cls,raw,tenant,*,authorized=False):
        if authorized is not True:raise PermissionError("explicit import consent required")
        if type(raw) is not bytes or not 1<=len(raw)<=MAX_REGISTER:raise ValueError("invalid register size")
        d=json.loads(raw.decode("utf-8-sig"),object_pairs_hook=unique_pairs)
        if type(d) is not dict or set(d)!={"schema","tenant","sources"} or d["schema"]!=SCHEMA or d["tenant"]!=tenant or type(d["sources"]) is not list or len(d["sources"])>MAX_SOURCES:raise ValueError("register scope mismatch")
        r=cls(tenant)
        for x in d["sources"]:
            if type(x) is not dict or set(x)!={"machine","sha256","data"} or type(x["data"]) is not str:raise ValueError("invalid source record")
            payload=base64.b64decode(x["data"],validate=True)
            if base64.b64encode(payload).decode("ascii")!=x["data"] or hashlib.sha256(payload).hexdigest()!=x["sha256"]:raise ValueError("source digest mismatch")
            if not r.add(x["machine"],payload,authorized=True):raise ValueError("duplicate source")
        return r
