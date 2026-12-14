"""Review Setup build input and CycloneDX file inventory for a sealed Windows payload."""
import argparse
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re
from importlib.metadata import distributions
from native_imports_consol06 import relations

VER=re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
FILE=re.compile(r"[A-Za-z0-9_. +@(),!-]+(?:/[A-Za-z0-9_. +@(),!-]+)*")
def digest(p):
    return sha256(p.read_bytes()).hexdigest()
def normalized(path):
    return re.sub(r"[-_.]+", "-",path).lower()
def generate(payload, out, version):
    if not VER.fullmatch(version):
        raise ValueError("invalid reviewed build version")
    payload=payload.resolve(strict=True)
    if payload.is_symlink() or any(ch in str(payload) for ch in '"{}\n\r'):
        raise ValueError("invalid reviewed build root")
    seal=payload/"payload-sha256.json"
    signed=json.loads(seal.read_text(encoding="utf-8"))
    if type(signed) is not dict or not signed or len(signed)>8000:
        raise ValueError("payload needs a bounded C05-manifest seal")
    actual={}
    names=set()
    for p in payload.rglob("*"):
        if p.is_symlink() or getattr(p.stat(), "st_file_attributes", 0) & 0x400:
            raise ValueError("redirected payload file")
        if p.is_file():
            rel=p.relative_to(payload).as_posix()
            if not FILE.fullmatch(rel) or any(s.endswith(('.', ' ')) or s in ('.','..') for s in rel.split('/')):
                raise ValueError(f"ambiguous payload name: {rel}")
            if rel.casefold() in names: raise ValueError("case-equivalent file collision")
            names.add(rel.casefold())
            actual[rel]=digest(p)
    if set(actual)!=(set(signed)|{"payload-sha256.json"}) or any(actual[k]!=v for k,v in signed.items()):
        raise ValueError("payload drift (including unrelated files)")
    for required in ["runtime/pythonw.exe", "runtime/python312._pth", "qryptpath/main.py"]:
        if required not in actual: raise ValueError(f"missing {required}")
    # Vendor wheel runtime summary; hashes are per shipped file, not wheel hashes.
    dists=sorted(distributions(path=[str(payload/"vendor")]),key=lambda x:x.metadata['Name'].lower())
    libraries=[]
    ownership={}
    deps={}
    available={normalized(x.metadata["Name"]):f"wheel-{normalized(x.metadata['Name'])}" for x in dists}
    for d in dists:
        name=d.metadata["Name"]
        ref=available[normalized(name)]
        libraries.append(dict(type="library",name=name,version=d.version,**{"bom-ref":ref},
                              properties=[dict(name="qp:license-expression",value=d.metadata.get("License-Expression") or "unverified")]))
        record=[]
        for f in d.files or ():
            located=Path(d.locate_file(f)).resolve()
            if located.is_relative_to(payload):
                rel=located.relative_to(payload).as_posix()
                if rel in actual: ownership[rel]=ref
        for dep in d.requires or ():
            # Preserve exact declared requirements (including markers and extras)
            # separately. Only unconditional installed-wheel names become edges.
            if ";" in dep: continue
            match=re.match(r"[\w.\-]+",dep)
            if match and (k:=normalized(match[0])) in available: record.append(available[k])
        deps[ref]=sorted(set(record))
        libraries[-1]["properties"].extend(dict(name="qp:declared-requirement",value=d) for d in d.requires or ())
    app="qryptpath-consol08-review"
    crt="microsoft-vc-x64-external-prerequisite"
    refs=[app,crt,"windows-cpython-runtime"]
    files=[]; iss=[]; pas=[]; owned=[]
    for rel,value in sorted(actual.items()):
        win=rel.replace("/","\\")
        parent=PurePosixPath(rel).parent.as_posix()
        folder="" if parent=="." else "\\"+parent.replace("/","\\")
        iss.append(f'Source: "{payload / rel}"; DestDir: "{{code:PayloadSlot}}{folder}"; Flags: ignoreversion uninsneveruninstall notimestamp')
        if len(iss) == 1:
            iss[-1] += "; AfterInstall: AfterFirstPayloadFile"
        pas.append(f"  CheckFile('{win}', '{value}');")
        owned.append(f"  Rows.Add('{value}|{win}');")
        ref="file:"+rel
        files.append(dict(type="file",name=rel,**{"bom-ref":ref},hashes=[dict(alg="SHA-256",content=value)]))
        owner=ownership.get(rel,"windows-cpython-runtime" if rel.startswith("runtime/") else app)
        deps.setdefault(owner,[]).append(ref)
    native, unparsed = relations(payload, actual)
    external = {}
    for rel, loads in native.items():
        for library, resolved in loads.items():
            if resolved:
                dep = "file:"+resolved
            else:
                dep = "external-pe:"+library
                external[dep]=dict(type="library",name=library,**{"bom-ref":dep},
                    properties=[dict(name="qp:resolution",value="runtime resolution not verified")])
            deps.setdefault("file:"+rel,[]).append(dep)
    print(f"PE headers inspected: {len(native)}; files not parsed: {len(unparsed)}.")
    dependencies=[dict(ref=ref,dependsOn=sorted(set(targets))) for ref,targets in sorted(deps.items())]
    target=next(row for row in dependencies if row["ref"]==app)
    target["dependsOn"]=sorted(set(target["dependsOn"]+list(available.values())+refs[1:]))
    out.mkdir(parents=True,exist_ok=False)
    (out/"payload-files.inc").write_text("\n".join(iss)+"\n",encoding="utf-8")
    groups=[pas[i:i+150] for i in range(0,len(pas),150)]
    checks=[]
    for i, group in enumerate(groups):
        checks.extend([f"procedure CheckPart{i};","begin",*group,"end;"])
    checks.extend(["procedure CheckAll;","begin",
                   *[f"  CheckPart{i};" for i in range(len(groups))],
                   "  if CountInstalled(PayloadSlot('')) <> "
                   + str(len(actual)) + " then",
                   "    RaiseException('Unexpected files in the review payload');","end;"])
    (out/"payload-hashes.inc").write_text("\n".join(checks)+"\n",encoding="utf-8")
    chunks = [owned[i:i+150] for i in range(0,len(owned),150)]
    record = []
    for i, group in enumerate(chunks):
        record.extend([f"procedure OwnedPart{i}(Rows: TStringList);","begin",*group,"end;"])
    record.extend(["procedure OwnedRows(Rows: TStringList);","begin",
                   *[f"  OwnedPart{i}(Rows);" for i in range(len(chunks))],"end;"])
    (out/"owned-entries.inc").write_text("\n".join(record)+"\n",encoding="utf-8")

    (out/"payload.cdx.json").write_text(json.dumps(dict(
        bomFormat="CycloneDX",specVersion="1.6",version=1,
        metadata=dict(properties=[dict(name="qp:pe-analysis",value="declared normal and delay imports, not runtime loads"),
                                  dict(name="qp:unparsed-pe",value=";".join(unparsed))],component=dict(type="application",name="QryptPath Desktop (review)",version=version,**{"bom-ref":app})),
        components=[*libraries,*files,*external.values(),dict(type="framework",name="CPython 3.12 + Tcl/Tk",**{"bom-ref":refs[2]}),
                    dict(type="library",name="Microsoft Visual C++ x64 Redistributable (external)",**{"bom-ref":crt})],
        dependencies=dependencies),sort_keys=True,indent=2)+"\n",encoding="utf-8")
    print(f"Setup inputs: {len(actual)} files, {len(libraries)} wheels. Native linkage/licensing review still required.")
if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("payload",type=Path); parser.add_argument("out",type=Path)
    parser.add_argument("version"); a=parser.parse_args()
    generate(a.payload,a.out,a.version)
