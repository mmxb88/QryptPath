import json
import sys
from hashlib import sha256
from pathlib import Path

def flat(doc):
    if not isinstance(doc,dict) or not all(isinstance(k,str) and isinstance(v,str) and len(v)==64 for k,v in doc.items()):
        raise ValueError("Unexpected payload manifest schema")
    return doc

def main(paths):
    ma,mb,ba,bb,ea,eb=map(Path,paths)
    a,b=(flat(json.loads(p.read_text(encoding="utf-8-sig"))) for p in (ma,mb))
    delta=sorted(k for k in a.keys()|b.keys() if a.get(k)!=b.get(k))
    exe=[p.read_bytes() for p in (ea,eb)]
    first=next((i for i,(x,y) in enumerate(zip(*exe)) if x!=y),min(map(len,exe))) if exe[0]!=exe[1] else None
    report={"payload_differences":delta,"manifest_sha256":[sha256(p.read_bytes()).hexdigest() for p in (ma,mb)],
        "sbom_sha256":[sha256(p.read_bytes()).hexdigest() for p in (ba,bb)],
        "setup_sha256":[sha256(p).hexdigest() for p in exe],"first_setup_difference":first,
        "setup_lengths":[len(x) for x in exe]}
    print("C10_REPRO "+json.dumps(report,sort_keys=True))
    if delta or first is not None or any(len(set(report[k]))!=1 for k in ("manifest_sha256","sbom_sha256")):
        raise SystemExit(1)

if __name__=="__main__":
    main(sys.argv[1:])
