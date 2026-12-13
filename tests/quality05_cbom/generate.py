"""Two fictitious complete snapshots built through the actual QryptPath CBOM exporter."""
import json
from pathlib import Path
import sys

from qryptpath.offline_cbom import build_cbom
from qryptpath.offline_observation_register import ObservationRegister, encode


def build(revision):
    register = ObservationRegister("qp05-fictitious")
    def source(machine, schema, rows, **extra):
        register.add(machine, encode(dict(schema=schema, total=len(rows), rows=rows, **extra)), authorized=True)
    source("host-a", "qryptpath-public-certificates-2", [
        dict(sha256="a"*64, public_key_oid="1.2.840.10045.2.1",
             signature_oid="1.2.840.10045.4.3.2", status="metadata-read"),
        dict(sha256="b"*64, public_key_oid=None, signature_oid=None,
             status="nonpositive-serial-fingerprint-only")])
    source("host-b", "qryptpath-ssh-public-keys-1", [
        dict(sha256="c"*64, key_type="ssh-ed25519", algorithm="ED25519", bits=256)])
    source("host-b", "qryptpath-crypto-components-1", [
        dict(source="debian-dpkg", name="libssl3", architecture="amd64", version=("3.0.17-1" if revision == 1 else "3.0.18-1")),
        *([dict(source="rpm-query", name="openssl-libs", architecture="x86_64", version="0:3.5.1-1.fc43")] if revision == 2 else [])])
    source("host-a", "qryptpath-process-crypto-mappings-1", [
        dict(library=("libcrypto.so.3" if revision == 1 else "libssl.so.3"), deleted=False)],
        application="fictitious-daemon")
    bom = build_cbom(register)
    bom["version"] = revision
    # Harness augments the native export: explicit edges for algorithm refs already
    # emitted by QryptPath. Never infer app/library relationships.
    by_ref = {c["bom-ref"]:c for c in bom["components"]}
    edges = []
    for r, c in sorted(by_ref.items()):
        crypto = c.get("cryptoProperties", {})
        target = crypto.get("certificateProperties", {}).get("signatureAlgorithmRef")
        target = target or crypto.get("relatedCryptoMaterialProperties", {}).get("algorithmRef")
        if target:
            assert by_ref[target]["cryptoProperties"]["assetType"] == "algorithm"
            edges.append({"ref": r, "dependsOn": [target]})
    assert len(edges) == 2
    bom["dependencies"] = edges
    return bom


if __name__ == "__main__":
    output = Path(sys.argv[1])
    for revision in (1, 2):
        with (output / f"revision-{revision}.cdx.json").open("x", encoding="utf-8") as stream:
            json.dump(build(revision), stream, sort_keys=True, indent=2)
            stream.write("\n")
