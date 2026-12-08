"""Review the exact retained local suite against its locked input wheels.

Nonbinary evidence only. Byte matches and module names are not legal clearance.
"""
import hashlib
import json
import re
import sys
import zipfile
from pathlib import Path
from importlib import metadata
from derive_local_suite_runtime import inventory, regular, NATIVE

def digest(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def member_hash(z,m):
    if m.file_size>128*1024*1024:raise ValueError("member capacity")
    with z.open(m) as f:return hashlib.file_digest(f,"sha256").hexdigest()

def main(package,receipt,wheels,lock,out,profile="local-suite"):
    if profile not in ("local-suite","offline-planner"):raise ValueError("unsupported review profile")
    package=Path(package).absolute()
    receipt=Path(receipt)
    report=json.loads(receipt.read_text(encoding="utf-8-sig"))
    if profile=="offline-planner":
        if report["native_window"] is not True or type(report["files"]) is not list:raise ValueError("frozen evidence required")
        expected={r["path"]:dict(size=r["bytes"],sha256=r["sha256"]) for r in report["files"]}
        if len(expected)!=len(report["files"]) or expected["QryptPath.exe"]["sha256"]!=report["exe_sha256"]:raise ValueError("runtime receipt mismatch")
        source=report["source_commit"]
        executable="QryptPath.exe"
    else:
        expected=report["retained"]
        source=report["source"]
        executable="QryptPath-MSP-Local.exe"
    if report["redistribution_authorized"] is not False or inventory(package)!=expected:
        raise ValueError("retained package mismatch")
    lock=Path(lock)
    pins={}
    for line in lock.read_text(encoding="ascii").splitlines():
        if not line or line.startswith("#"):continue
        m=re.fullmatch(r"([a-z0-9-]+)==([0-9.]+) --hash=sha256:([0-9a-f]{64})",line)
        if not m or m[1] in pins:raise ValueError("lock syntax refused")
        pins[m[1]]=(m[2],m[3])
    if len(pins)!=(10 if profile=="offline-planner" else 11):raise ValueError("locked wheel count mismatch")
    out=Path(out)
    out.mkdir(exist_ok=False)
    notices=out/"notice-candidates";notices.mkdir()
    native={}
    wheel_rows={}
    for p in sorted(Path(wheels).iterdir()):
        regular(p)
        h=digest(p)
        match=[(name,version) for name,(version,sha) in pins.items() if sha==h]
        if len(match)!=1:raise ValueError("unlocked wheel")
        name,version=match[0]
        if name in wheel_rows:raise ValueError("duplicate wheel")
        rows=[]
        with zipfile.ZipFile(p) as z:
            members=z.infolist()
            if len(members)>20000 or len(set(m.filename for m in members))!=len(members):
                raise ValueError("wheel inventory refused")
            for m in members:
                if m.is_dir():continue
                parts=m.filename.lower().split("/")
                is_notice=any(x.endswith(".dist-info") for x in parts) and ("licenses" in parts or parts[-1].startswith(("license","copying","notice","copyright")))
                is_native=Path(m.filename).suffix.lower() in NATIVE
                if not(is_notice or is_native):continue
                mh=member_hash(z,m)
                record=dict(distribution=name,version=version,member=m.filename,sha256=mh,bytes=m.file_size)
                if is_native:native.setdefault(mh,[]).append(record)
                if is_notice:
                    if m.file_size>2097152 or len(rows)>=128:raise ValueError("notice capacity")
                    target=notices/(name+"-"+str(len(rows)+1)+".txt")
                    with target.open("xb") as f:f.write(z.read(m))
                    if digest(target)!=mh:raise ValueError("notice copy mismatch")
                    rows.append(dict(record,file=target.name))
        wheel_rows[name]=dict(version=version,sha256=h,notices=rows)
    if set(wheel_rows)!=set(pins):raise ValueError("wheel coverage incomplete")
    runtime={}
    runtime_exclusions=[]
    base=Path(sys.base_prefix).absolute()
    for folder in (base,base/"DLLs"):
        if not folder.is_dir() or folder.is_symlink() or getattr(folder.lstat(),"st_file_attributes",0)&0x400:
            raise ValueError("runtime reference directory refused")
        for p in sorted(folder.iterdir()):
            if p.suffix.lower() not in NATIVE:continue
            name=p.relative_to(base).as_posix()
            try:
                regular(p)
            except (ValueError,OSError):
                # Reference candidates only: never relax the package or wheel admission.
                runtime_exclusions.append(dict(path=name,reason="reference-file-not-admitted"))
                continue
            runtime.setdefault(digest(p),[]).append(name)
    if not runtime:raise ValueError("no admitted Python runtime references")
    print("LOCAL_RUNTIME_REFERENCE_SCAN admitted="+str(sum(map(len,runtime.values())))+" excluded="+str(len(runtime_exclusions)),flush=True)
    # Reuse the existing bounded PE and embedded TOC inspectors.
    sys.path.insert(0,str(Path(__file__).resolve().parent/"alpha5-source-preview"))
    from native_distribution_inventory import inspect_pe
    from embedded_inventory import exe_rows,zip_rows
    native_rows=[]
    for name,rec in sorted(expected.items()):
        if Path(name).suffix.lower() not in NATIVE:continue
        h=rec["sha256"]
        pe=inspect_pe(package/name,dict(bytes=rec["size"],sha256=h))
        native_rows.append(dict(path=name,**rec,**pe,wheel_matches=native.get(h,[]),python_runtime_matches=runtime.get(h,[]),
                           license_status="review-required"))
    carchive,pyz=exe_rows(package/executable)
    base_rows=zip_rows(package/"_internal/base_library.zip")
    # Preserve known source notices as candidates; not an exhaustive legal bundle.
    repo=Path(__file__).resolve().parents[2]
    known=[]
    for p in [repo/"LICENSE",*sorted((repo/"packaging/windows/notices-lts").iterdir())]:
        if not p.is_file():continue
        regular(p)
        raw=p.read_bytes()
        if not raw or len(raw)>2097152:raise ValueError("repository notice capacity")
        dest=notices/("repo-"+p.name)
        with dest.open("xb") as f:f.write(raw)
        known.append(dict(source=p.relative_to(repo).as_posix(),file=dest.name,sha256=digest(dest),bytes=len(raw)))
    if inventory(package)!=expected:raise ValueError("review changed package")
    result=dict(schema="qryptpath-local-redistribution-review-1",source=source,profile=profile,
        system_runtime_sha256=digest(receipt),requirements_sha256=digest(lock),
        retained_files=expected,native=native_rows,wheels=wheel_rows,
        carchive_entries=carchive,pyz_modules=pyz,base_library_entries=base_rows,
        repository_notice_candidates=known,runtime_reference_exclusions=runtime_exclusions,
        native_unmatched=[r['path'] for r in native_rows if not r['wheel_matches'] and not r['python_runtime_matches']],
        license_review_complete=False,redistribution_authorized=False,
        limitations=["Byte matches do not establish upstream provenance or license sufficiency.",
                     "Static PE imports do not establish actual DLL resolution.",
                     "Module names do not prove source origin.",
                     "Embedded Rust and native transitive notices require review."])
    with (out/"redistribution-review.json").open("x",encoding="utf-8") as f:json.dump(result,f,sort_keys=True,indent=2)
    print("LOCAL_REDISTRIBUTION_REVIEW_OK native="+str(len(native_rows))+" pyz="+str(len(pyz))+" base="+str(len(base_rows))+" wheel_notices="+str(sum(len(r["notices"]) for r in wheel_rows.values()))+" repo_notices="+str(len(known))+" redistribution_authorized=false")

if __name__=="__main__":main(*sys.argv[1:])
