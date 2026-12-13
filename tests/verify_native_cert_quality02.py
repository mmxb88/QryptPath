"""Independent OpenSSL reference for the selected public trust bundle; aggregate only."""
import argparse, collections, hashlib, json, re, subprocess, tempfile
from pathlib import Path
from qryptpath.offline_public_certificates import collect_file, parse_snapshot, LEGACY_SERIAL
from qryptpath.offline_observation_register import ObservationRegister, encode
from qryptpath.offline_cbom import build_cbom

def openssl(data, *args):
    return subprocess.run(["/usr/bin/openssl","x509",*args], input=data, capture_output=True, check=True, timeout=3).stdout

def measure(source):
    if source.stat().st_size>2_000_000:
        raise ValueError("reference input limit exceeded")
    bundle=source.read_bytes()
    if len(bundle)>2_000_000:
        raise ValueError("reference input limit exceeded")
    blocks=list(re.finditer(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",bundle,re.S))
    wanted={}
    if not blocks or len(blocks)>1024:
        raise ValueError("reference bundle count outside bounds")
    for block in blocks:
        der=openssl(block.group(0),"-outform","DER")
        sn=openssl(der,"-inform","DER","-serial","-noout").decode("ascii").strip()
        if not re.fullmatch(r"serial=-?[0-9A-Fa-f]+",sn):raise ValueError("unexpected reference serial")
        wanted[hashlib.sha256(der).hexdigest()]=int(sn.split("=")[1],16)<=0
    with tempfile.TemporaryDirectory(prefix="qrypt-native-cert-") as root:
        p=Path(root)/"bundle.crt"
        p.write_bytes(bundle)
        snapshot=collect_file(p,authorized=True)
    observed={r["sha256"]:r.get("status")==LEGACY_SERIAL for r in snapshot["rows"]}
    assert observed==wanted
    register=ObservationRegister("quality02")
    assert register.add("cloud-linux",encode(snapshot),authorized=True)
    bom=build_cbom(register)
    cdx={c["hashes"][0]["content"]:c for c in bom["components"] if "hashes" in c}
    assert set(cdx)==set(wanted)
    for fp in (x for x,v in wanted.items() if v):
        record=cdx[fp]
        assert "signatureAlgorithmRef" not in record["cryptoProperties"]["certificateProperties"]
        assert any(p["name"]=="qryptpath:certificate-metadata" and p["value"]==LEGACY_SERIAL for p in record["properties"])
    checks=parse_snapshot(encode(snapshot))
    unknown_oids=sum(a["algorithm"] is None for r in checks["rows"] for a in r["algorithms"])
    return dict(source="one-authorized-public-ca-bundle",openssl_certificate_count=len(wanted),
                fingerprints_preserved=len(observed),metadata_coverage=checks["metadata_coverage"],
                unrecognized_oids_in_readable_metadata=unknown_oids,missing_fingerprints=0,
                extra_fingerprints=0,legacy_status_mismatches=0,verified_chains=0,revocation="unknown",
                migration_authorized=False, observations_are_trust_proof=False)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("public_bundle",type=Path)
    p.add_argument("--authorized",action="store_true",required=True)
    a=p.parse_args()
    if not a.authorized:raise PermissionError("explicit consent needed")
    print(json.dumps(measure(a.public_bundle),indent=2,sort_keys=True))
