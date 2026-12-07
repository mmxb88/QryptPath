"""Read exact upstream SBOMs from the locked wheel; no installation or rebuild."""
import hashlib
import json
import sys
import zipfile
from pathlib import Path
WHEEL_SHA="4cff43c6fde29acf0466adca952a9be5832e08fc4486d2e2bc500578b15c4854"
PREFIX="cryptography-51.0.1.dist-info/sboms/"
def digest(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def main(wheelhouse,output):
    wheels=list(Path(wheelhouse).glob("*.whl"))
    if len(wheels)!=1 or digest(wheels[0])!=WHEEL_SHA:raise ValueError("exact wheel required")
    output=Path(output)
    output.mkdir(exist_ok=False)
    reports=[]
    with zipfile.ZipFile(wheels[0]) as z:
        for name in ("cryptography-rust.cyclonedx.json","sbom.json"):
            entry=z.getinfo(PREFIX+name)
            if not 0<entry.file_size<=8*1024*1024:raise ValueError("SBOM capacity")
            raw=z.read(entry)
            d=json.loads(raw)
            if d.get("bomFormat")!="CycloneDX":raise ValueError("unexpected SBOM format")
            components=d.get("components",[])
            if not isinstance(components,list) or not 0<len(components)<=1000:raise ValueError("component capacity")
            rows=[]
            for c in components:
                if not isinstance(c.get("name"),str):raise ValueError("missing component identity")
                rows.append({k:c[k] for k in ("name","version","purl","licenses","type","bom-ref") if k in c})
            (output/name).write_bytes(raw)
            reports.append(dict(name=name,sha256=hashlib.sha256(raw).hexdigest(),components=rows,missing_license_metadata=sum(not x.get("licenses") for x in rows)))
            print("UPSTREAM_SBOM",name,"components="+str(len(rows)),"sha256="+hashlib.sha256(raw).hexdigest(),flush=True)
    (output/"component-review.json").write_text(json.dumps(dict(wheel_sha256=WHEEL_SHA,reports=reports,license_review_complete=False,redistribution_authorized=False),indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print("UPSTREAM_SBOM_REVIEW_OK no_install=true no_binary_upload=true",flush=True)
if __name__=="__main__":main(*sys.argv[1:])
