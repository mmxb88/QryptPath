"""Assemble R2 from verified historical reports and exact new notice files."""
import json,shutil,sys
from pathlib import Path
from assemble_security_r1_notice_candidate import SOURCE,SECURITY_SHA,RUST_SHA,GENERATED,require,sha,safe_name,collect
from prepare_security_r2_notice_review import supplement

def assemble(package,runtime,lock,security,rust,supplement_folder,destination,report):
    # Import the established inventory routine from the exact qualified source.
    from derive_local_suite_runtime import inventory
    package=Path(package).absolute()
    destination=Path(destination).absolute()
    report=Path(report).absolute()
    runtime=Path(runtime)
    new=json.loads(runtime.read_text(encoding="utf-8"))
    notices,prior,old_lock=collect(security,rust)
    notices,index,refs=supplement(notices,supplement_folder)
    require(Path(lock).read_bytes()==old_lock,"release lock changed")
    require(new["source"]==SOURCE and new["redistribution_authorized"] is False and new["diagnostic"]==prior["diagnostic"],"candidate scope")
    current=inventory(package)
    require(current==new["retained"] and set(current)==set(prior["retained"]) and len(current)==48,"candidate inventory")
    changed={n for n in current if current[n]!=prior["retained"][n]}
    require(changed<=GENERATED,"reviewed runtime files changed")
    require(not destination.exists() and destination!=package and package not in destination.parents and destination not in package.parents,"separate new destination required")
    require(report!=destination and destination not in report.parents and package not in report.parents,"separate report required")
    shutil.copytree(package,destination)
    require(inventory(destination)==current,"candidate copy mismatch")
    for name,raw in notices.items():
        path=destination/"THIRD-PARTY-NOTICES"/safe_name(name)
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open("xb") as f:f.write(raw)
    with (destination/"THIRD-PARTY-NOTICES"/"ATTRIBUTION.txt").open("xb") as f:f.write(index)
    with (destination/"LICENSE").open("xb") as f:f.write(notices["repository/repo-LICENSE"])
    text=("QryptPath MSP Local Security R2 — synthetic evaluation candidate\n"
          "Not approved for redistribution or production. Unsigned.\n"
          "Windows x64, compatible Microsoft Visual C++ v14 x64 system runtime required.\n"
          "Keep _internal beside the executable. Use only fictional data, a trusted operator, private ACLs and exclusive access.\n"
          "Run QryptPath-MSP-Local.exe --synthetic-only --diagnostics before opening with --synthetic-only.\n"
          "The THIRD-PARTY-NOTICES directory is a technical review collection, not a final legal clearance.\n"
          "Source: https://github.com/mmxb88/QryptPath/tree/"+SOURCE+"\n")
    with (destination/"PREVIEW-README.txt").open("x",encoding="utf-8") as f:f.write(text)
    manifest=dict(schema="qryptpath-notice-assembly-2",source=SOURCE,
        security_evidence_sha256=SECURITY_SHA,rust_evidence_sha256=RUST_SHA,
        notices=[dict(path=n,bytes=len(raw),sha256=sha(raw)) for n,raw in sorted(notices.items())],
        attribution_sha256=sha(index),index_references=refs,generated_differences=sorted(changed),license_review_complete=False,redistribution_authorized=False)
    with (destination/"THIRD-PARTY-NOTICES"/"NOTICE-MANIFEST.json").open("x",encoding="utf-8") as f:json.dump(manifest,f,sort_keys=True,indent=2)
    rows=inventory(destination)
    require(len(rows)==48+115+4 and all(rows[n]==r for n,r in current.items()),"assembled file coverage")
    require(inventory(package)==current,"original package changed")
    for n,raw in notices.items():
        require(rows["THIRD-PARTY-NOTICES/"+n]==dict(size=len(raw),sha256=sha(raw)),"assembled notice mismatch")
    require(rows["THIRD-PARTY-NOTICES/ATTRIBUTION.txt"]==dict(size=len(index),sha256=sha(index)),"attribution mismatch")
    result=dict(schema="qryptpath-notice-assembly-evidence-2",source=SOURCE,
       diagnostic=new["diagnostic"],retained=rows,notices=115,original_files=48,
       attribution_sha256=sha(index),index_references=refs,
       generated_differences=sorted(changed),license_review_complete=False,redistribution_authorized=False)
    with report.open("x",encoding="utf-8") as f:json.dump(result,f,sort_keys=True,indent=2)
    print("NOTICE_ASSEMBLY_OK files="+str(len(rows))+" notices=115 unchanged_runtime="+str(48-len(changed))+" redistribution_authorized=false")


if __name__=="__main__":assemble(*sys.argv[1:])
