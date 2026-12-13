"""Compare a real queried RPM manifest with a separate targeted openssl-libs query."""
import hashlib,json,sys,time
from pathlib import Path
from qryptpath.offline_crypto_components import NAME,RPM_NAMES,RPM_VERSION,rpm_inventory
raw=Path(sys.argv[1]).read_bytes()
control=Path(sys.argv[2]).read_text(encoding="utf-8").splitlines()
expected={tuple(x.split("\t")) for x in raw.decode("utf-8").splitlines() if RPM_NAMES.fullmatch(x.split("\t")[0])}
t=time.perf_counter()
try:
    report=rpm_inventory(raw,authorized=True)
except ValueError:
    for line in raw.decode("utf-8").splitlines():
        parts=line.split("\t")
        if len(parts)==3 and (not NAME.fullmatch(parts[0]) or not RPM_VERSION.fullmatch(parts[1]) or not NAME.fullmatch(parts[2])):
            # Public distro image package information only; never use this diagnostic on a customer database.
            print("noncanonical public fixture RPM record:",repr(tuple(parts)),file=sys.stderr,flush=True)
    raise
seconds=time.perf_counter()-t
actual={(r["name"],r["version"],r["architecture"]) for r in report["rows"]}
assert actual==expected and len(actual)>0 and control and {tuple(s.split("\t")) for s in control}.issubset(actual)
print(json.dumps(dict(data="rpm-query-from-running-Fedora-image",rows=len(actual),whole_database=len(raw.decode("utf-8").splitlines()),
  sha256=hashlib.sha256(raw).hexdigest(),comparison="selected query result with independent openssl-libs lookup",
  elapsed_ms=round(seconds*1000,3),installed_not_loaded=True),sort_keys=True))
