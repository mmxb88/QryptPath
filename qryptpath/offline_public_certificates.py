"""Bounded public X.509 bundle acquisition and metadata-only interchange.

No recursive filesystem scan, private key parsing, network or trust assertion.
Use an explicitly selected public certificate file on an authorized machine.
"""
import argparse
import base64
import copy
import hashlib
import json
import re
from pathlib import Path
from .cert_evidence import parse_certificate_metadata
from .msp_discovery_draft import compatible
from .msp_report_publish import publish_report
from .offline_planner import read_selected_file
from .__main__ import unique_pairs

MAX_INPUT=2_000_000
MAX_ROWS=1024
SCHEMA="qryptpath-public-certificates-1"
PEM=re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END CERTIFICATE-----")

def collect_file(path,*,authorized=False):
    if authorized is not True:raise PermissionError("explicit authorization required")
    path=Path(path)
    if path.suffix.lower() not in (".pem",".crt",".cer",".der"):raise ValueError("public certificate file required")
    raw=read_selected_file(path,limit=MAX_INPUT)
    # Accept only complete certificate blocks and whitespace. Never parse a
    # private key, mixed key/certificate PEM, PKCS#12 or arbitrary ASN.1 file.
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    if b"-----BEGIN" in raw:
        certs=[]
        cursor=0
        for match in PEM.finditer(raw):
            if raw[cursor:match.start()].strip() or len(certs)>=MAX_ROWS:raise ValueError("unsupported PEM content")
            body=b"".join(match.group(1).splitlines())
            der=base64.b64decode(body,validate=True)
            if base64.b64encode(der)!=body:raise ValueError("noncanonical certificate encoding")
            certs.append(x509.load_der_x509_certificate(der))
            cursor=match.end()
        if not certs or raw[cursor:].strip():raise ValueError("certificate-only PEM required")
    else:
        certs=[x509.load_der_x509_certificate(raw)]
    from cryptography.hazmat.primitives import serialization
    if b"-----BEGIN" not in raw and certs[0].public_bytes(serialization.Encoding.DER)!=raw:
        raise ValueError("exact DER certificate required")
    rows={}
    for cert in certs:
        fp=cert.fingerprint(hashes.SHA256()).hex()
        key_oid=cert.public_key_algorithm_oid.dotted_string
        sig_oid=cert.signature_algorithm_oid.dotted_string
        parse_certificate_metadata(dict(public_key_oid=key_oid,signature_oid=sig_oid))
        row=dict(sha256=fp,public_key_oid=key_oid,signature_oid=sig_oid)
        if fp in rows and rows[fp]!=row:raise ValueError("inconsistent certificate metadata")
        rows[fp]=row
    return dict(schema=SCHEMA,total=len(rows),rows=[rows[k] for k in sorted(rows)])

def parse_snapshot(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_INPUT:raise ValueError("invalid snapshot size")
    d=json.loads(raw.decode("utf-8-sig"),object_pairs_hook=unique_pairs)
    if type(d) is not dict or set(d)!={"schema","total","rows"} or d["schema"]!=SCHEMA:raise ValueError("invalid certificate snapshot")
    if type(d["total"]) is not int or not 1<=d["total"]<=MAX_ROWS or type(d["rows"]) is not list or len(d["rows"])!=d["total"]:raise ValueError("invalid count")
    by={}
    for r in d["rows"]:
        if type(r) is not dict or set(r)!={"sha256","public_key_oid","signature_oid"}:raise ValueError("invalid row")
        fp=r["sha256"]
        if type(fp) is not str or not re.fullmatch("[0-9a-f]{64}",fp) or fp in by:raise ValueError("invalid fingerprint")
        meta=parse_certificate_metadata({k:r[k] for k in ("public_key_oid","signature_oid")})
        by[fp]=dict(sha256=fp,algorithms=meta["algorithms"])
    return dict(total=d["total"],rows=[by[k] for k in sorted(by)],coverage="selected-public-certificate-files-only",
                evidence_verified=False,chain_verified=False,migration_authorized=False,
                source_sha256=hashlib.sha256(raw).hexdigest())

class PublicCertificateAcquisition:
    def __init__(self):
        self.report=None

    def load(self,path,*,authorized=False):
        self.report=None
        if authorized is not True:raise PermissionError("explicit authorization required")
        p=Path(path)
        raw=read_selected_file(p,limit=MAX_INPUT) if p.suffix.lower()==".json" else json.dumps(collect_file(p,authorized=True),sort_keys=True,separators=(",",":")).encode()
        self.report=parse_snapshot(raw)
        return copy.deepcopy(self.report)

    def clear(self):self.report=None

    def draft(self,fp,role):
        if self.report is None:raise ValueError("fresh observation required")
        matches=[r for r in self.report["rows"] if r["sha256"]==fp]
        if len(matches)!=1:raise ValueError("observation unavailable")
        alg=compatible(matches[0]["algorithms"][0]["algorithm"],role)
        return dict(id="cert-"+fp,role=role,algorithm=alg,duration_months="",confidentiality_months="",
                    criticality="",depends_on="",evidence="cert-"+fp+"-key")

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("certificate",type=Path)
    p.add_argument("--authorized",action="store_true")
    p.add_argument("--output",required=True,type=Path)
    args=p.parse_args(argv)
    try:
        if args.output.suffix.lower()!=".json":raise ValueError("JSON output required")
        if args.output.exists():raise FileExistsError("new output required")
        d=collect_file(args.certificate,authorized=args.authorized)
        raw=(json.dumps(d,sort_keys=True,indent=2)+"\n").encode()
        parse_snapshot(raw)
        publish_report(args.output,raw)
        print("Public certificate metadata rows:",d["total"])
        return 0
    except (OSError,ValueError,TypeError,ImportError,RecursionError):
        print("Collection refused: verify public certificate file, consent, dependencies and new output path.")
        return 2

if __name__=="__main__":raise SystemExit(main())
