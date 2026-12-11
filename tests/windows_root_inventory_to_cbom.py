"""Native Windows QryptPath PKI to review and CBOM, aggregate-only evidence."""
from datetime import datetime, timezone
import argparse
import json
import platform
from time import perf_counter

from qryptpath.offline_pki import collect, encode
from qryptpath.offline_observation_register import ObservationRegister
from qryptpath.offline_observation_review import review
from qryptpath.offline_cbom import build_cbom

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorize-read-only", action="store_true")
    if not parser.parse_args().authorize_read_only:
        parser.error("explicit read-only authorization is required")
    if platform.system() != "Windows":
        raise SystemExit("requires native Windows")
    t = perf_counter()
    as_of = datetime.now(timezone.utc)
    snapshot = collect("LocalMachine", "Root", authorized=True)
    raw = encode(snapshot)
    reg = ObservationRegister("local-fixture")
    if not reg.add("windows-root", raw, authorized=True) or reg.add("windows-root", raw, authorized=True):
        raise SystemExit("unexpected duplicate admission")
    r = review(reg, as_of)
    bom = build_cbom(reg)
    certs = [c for c in bom["components"] if c.get("cryptoProperties", {}).get("assetType") == "certificate"]
    algorithms = {c["bom-ref"] for c in bom["components"] if c.get("cryptoProperties", {}).get("assetType") == "algorithm"}
    refs = [c["cryptoProperties"]["certificateProperties"]["signatureAlgorithmRef"] for c in certs]
    if not (snapshot["total"] == len(certs) == len(r["rows"]) > 0 and set(refs) <= algorithms):
        raise SystemExit("unexpected cert counts or broken algorithm references")
    if any(r[name] for name in ("evidence_verified", "migration_authorized")):
        raise SystemExit("observation incorrectly promoted to an assurance")
    print(json.dumps({
        "platform": platform.system(), "python": platform.python_version(),
        "at": as_of.isoformat(), "certificate_count": snapshot["total"],
        "validity": r["validity_counts"], "key_size_coverage": r["pki_size_counts"],
        "cbom_declared_version": bom["specVersion"], "cbom_certificates": len(certs),
        "algorithm_types": len(algorithms),
        "unresolved_signature_refs": sum(ref not in algorithms for ref in refs),
        "duplicate_admission": False, "evidence_verified": r["evidence_verified"],
        "migration_authorized": r["migration_authorized"], "elapsed_ms": round((perf_counter() - t) * 1000),
    },sort_keys=True))

if __name__ == "__main__":
    main()
