"""Make static constituents visible in the exact installed payload SBOM."""
from pathlib import Path
from hashlib import sha256
import json,sys

base,inputs,target=sys.argv[1:]
p=Path(base);root=Path(inputs)
d=json.loads(p.read_text(encoding="utf-8"))
x=[c for c in d["components"] if c.get("name","").endswith(".pyd") and
   any(h.get("content","").lower()==target.lower() for h in c.get("hashes",[]))]
if len(x)!=1:
    raise SystemExit("SBOM does not identify exact SQLCipher extension")
ext=x[0]["bom-ref"]
refs=[]
for label,version,license,part,origin in [
 ("SQLCipher","4.21.0","BSD-3-Clause","C/LICENSE.md","https://github.com/sqlcipher/sqlcipher/tree/367f8d64f4252a7c1dd478a56ebe4b31c66b1867"),
 ("OpenSSL","3.5.10","Apache-2.0","openssl/LICENSE.txt","https://www.openssl.org/source/openssl-3.5.10.tar.gz"),
]:
    ref=f"static-{label.lower()}-{version}";refs.append(ref)
    h=sha256((root/part).read_bytes()).hexdigest()
    if not any(c.get("name","").startswith("notices/") and any(a.get("content","")==h for a in c.get("hashes",[]))
               for c in d["components"]):
        raise SystemExit("Static licence missing from payload manifest")
    d["components"].append({"type":"library","name":label,"version":version,"bom-ref":ref,
                            "licenses":[{"license":{"id":license}}],
                            "properties":[{"name":"qp:linkage","value":"static embedded in "+ext},
                                          {"name":"qp:source","value":origin},
                                          {"name":"qp:licence-sha256","value":h}]})
edges={e["ref"]:set(e["dependsOn"]) for e in d["dependencies"]}
edges.setdefault(ext,set()).update(refs)
for ref in refs: edges.setdefault(ref,set())
d["dependencies"]=[{"ref":ref,"dependsOn":sorted(values)} for ref,values in sorted(edges.items())]
out=p.with_name("payload-c09.cdx.json")
raw=(json.dumps(d,sort_keys=True,indent=2)+"\n").encode()
out.write_bytes(raw)
print("C09_SBOM_STATIC",len(d["components"]),sha256(raw).hexdigest(),ext)
