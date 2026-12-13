"""CycloneDX 1.6 CBOM projection of unverified observations.

No inferred application dependencies, private keys, vulnerabilities or assurance.
"""
import hashlib
import json
from pathlib import Path
from .offline_observation_register import ObservationRegister,encode
from .offline_correlation import correlate
from .cert_evidence import classify_oid
from .msp_report_publish import publish_report

SCHEMA="http://cyclonedx.org/schema/bom-1.6.schema.json"
PREFIX="qryptpath:"

def ref(kind,identity):
    return "qp-"+kind+"-"+hashlib.sha256(encode(identity)).hexdigest()

def prop(name,value):
    return {"name":PREFIX+name,"value":value if isinstance(value,str) else encode(value).decode("ascii")}

def props_for(rows):
    return [prop("provenance","reported-unverified"),prop("observations",rows)]

def build_cbom(register, *, ssh_records=None, ssh_as_of=None, ssh_max_age_seconds=None, tls_records=None, tls_as_of=None, tls_max_age_seconds=None):
    if not isinstance(register,ObservationRegister):raise ValueError("validated register required")
    snapshot=register.snapshot()
    groups=correlate(register)["groups"]
    out={}
    def algorithm(name,oid=None,primitive=None):
        r=ref("algorithm",[name,oid,primitive])
        crypto={"assetType":"algorithm"}
        if oid is not None:crypto["oid"]=oid
        if primitive is not None:crypto["algorithmProperties"]={"primitive":primitive}
        out[r]={"type":"cryptographic-asset","bom-ref":r,"name":name,"cryptoProperties":crypto,
                "properties":[prop("provenance","reported-algorithm-not-implementation")]}
        return r
    for g in groups:
        fp=g["fingerprint"];a=g["attributes"];family=g["family"]
        r=ref(family,fp)
        properties=props_for(g["occurrences"])+[prop("fingerprint-sha256",fp),prop("correlation-status",g["status"]),prop("conflicting-fields",g["conflicts"])]
        if family=="x509-certificate":
            cp={"certificateFormat":"X.509"}
            fingerprint_only=any(x["detail"].get("status")=="nonpositive-serial-fingerprint-only" for x in g["occurrences"])
            if fingerprint_only:
                properties.append(prop("certificate-metadata","nonpositive-serial-fingerprint-only"))
            if not g["conflicts"] and not fingerprint_only:
                for src,dst in (("not_before","notValidBefore"),("not_after","notValidAfter")):
                    if src in a:cp[dst]=a[src][0]
                if "certificate-signature" in a:
                    oid=a["certificate-signature"][0]
                    name=classify_oid(oid,"certificate-signature")["algorithm"] or oid
                    cp["signatureAlgorithmRef"]=algorithm(name,oid)
                # The public-key OID is not the identity of the actual key.
                # Preserve it as metadata rather than inventing a key reference.
            crypto={"assetType":"certificate","certificateProperties":cp}
            name="X.509 certificate "+fp[:16]
            component={"hashes":[{"alg":"SHA-256","content":fp}]}
        else:
            material={"type":"public-key","format":"OpenSSH"}
            if not g["conflicts"]:
                material["size"]=a["bits"][0]
                material["algorithmRef"]=algorithm(a["algorithm"][0],primitive="signature")
            crypto={"assetType":"related-crypto-material","relatedCryptoMaterialProperties":material}
            name="SSH public key "+fp[:16]
            component={}
        out[r]=dict(component,**{"type":"cryptographic-asset","bom-ref":r,"name":name,"cryptoProperties":crypto,"properties":properties})
    for row in snapshot["rows"]:
        kind=row["kind"];d=row["detail"]
        if kind in ("certificate","pki","ssh-key"):continue
        r=ref("observation",row)
        properties=props_for([row])
        if kind=="component":
            out[r]={"type":"library","bom-ref":r,"name":row["identity"].split(":")[1],"version":d["version"],"properties":properties}
        elif kind=="mapping":
            out[r]={"type":"library","bom-ref":r,"name":row["identity"].rsplit(":",1)[1],"properties":properties}
        elif kind=="tls":
            cp={"assetType":"protocol","protocolProperties":{"type":"tls","version":d["protocol"].removeprefix("TLSv"),"cipherSuites":[{"name":d["cipher_suite"]}]}}
            out[r]={"type":"cryptographic-asset","bom-ref":r,"name":"TLS observation "+row["identity"],"cryptoProperties":cp,
                    "properties":properties+[prop("reported-certificate-ref",ref("x509-certificate",d["certificate_sha256"]))]}
        # Failed observations and AD CS policy declarations are metadata, not
        # cryptographic assets; retain in metadata, not fabricated components.
    declarations=[r for r in snapshot["rows"] if r["kind"] in ("adcs-template","tls-refused","application-unavailable")]
    ssh_properties=[]
    if ssh_records is not None:
        from .ssh_evidence_v1 import review
        ssh_properties.append(prop("ssh-evidence-v1",review(register.tenant,ssh_records,
                                  as_of=ssh_as_of,max_age_seconds=ssh_max_age_seconds)))
    tls_properties=[]
    if tls_records is not None:
        from .tls_evidence_v2 import review
        tls_properties.append(prop("tls-evidence-v2",review(register.tenant,tls_records,
                                  as_of=tls_as_of,max_age_seconds=tls_max_age_seconds)))
    return {"$schema":SCHEMA,"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
            "metadata":{"tools":{"components":[{"type":"application","name":"QryptPath"}]},
                        "properties":[prop("tenant",register.tenant),prop("coverage","partial-reported-observations"),
                                      prop("evidence-verified","false"),prop("migration-authorized","false"),
                                      prop("non-asset-observations",declarations)]+ssh_properties+tls_properties},
            "components":[out[k] for k in sorted(out)]}

def export_cbom(register,path,*,plaintext_confirmed=False,ssh_records=None,ssh_as_of=None,ssh_max_age_seconds=None,tls_records=None,tls_as_of=None,tls_max_age_seconds=None):
    if plaintext_confirmed is not True:raise PermissionError("explicit plaintext export consent required")
    path=Path(path)
    if path.suffix.lower()!=".json":raise ValueError("JSON output required")
    publish_report(path,(json.dumps(build_cbom(register,ssh_records=ssh_records,ssh_as_of=ssh_as_of,ssh_max_age_seconds=ssh_max_age_seconds,tls_records=tls_records,tls_as_of=tls_as_of,tls_max_age_seconds=tls_max_age_seconds),ensure_ascii=True,sort_keys=True,indent=2)+"\n").encode())
