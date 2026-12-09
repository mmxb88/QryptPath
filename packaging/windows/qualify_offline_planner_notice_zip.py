"""Assemble and exercise the exact standalone notice-bearing portable lab ZIP.

No binary upload or redistribution clearance. Only nonbinary receipts retained.
"""
import hashlib,json,os,shutil,subprocess,sys,zipfile
from pathlib import Path,PurePosixPath
from derive_local_suite_runtime import inventory,restricted_environment
from assemble_security_r1_notice_candidate import require,sha,safe_name
from review_offline_planner_notice_continuity import review

XML_NATIVE={"_internal/_elementtree.pyd","_internal/pyexpat.pyd"}
EXPAT_NOTICE="supplemental/CPython-3.14.10-Expat-COPYING.txt"
EXPAT_BLOB="c6d184a8aae845ce7bf4d195b214d8244d457f8f"

def standalone_attribution(notices,p,d,provenance):
    """Classify the notice evidence without claiming legal applicability or clearance."""
    require(provenance["source"]==p["source"] and provenance["redistribution_authorized"] is False,
            "native provenance scope")
    native={r["path"]:r for r in provenance["native"]}
    expected_native={r["path"]:r for r in d["native"] if r["path"] in p["retained"]}
    require(len(native)==len(provenance["native"])==26 and set(native)==set(expected_native),
            "native provenance coverage")
    require(all(r["sha256"]==expected_native[n]["sha256"]==p["retained"][n]["sha256"]
                for n,r in native.items()),"native provenance digest mismatch")
    for name in XML_NATIVE:
        require(name in native and "DLLs/"+Path(name).name in expected_native[name]["python_runtime_matches"],
                "XML extension does not match locked CPython runtime")
    versions=provenance["build_environment_versions"]
    require(versions["python"]=="3.14.10" and versions["cryptography"]=="51.0.1"
            and versions["cpython_openssl"].split()[1]=="3.5.9"
            and versions["cryptography_openssl"].split()[1]=="4.1.1"
            and versions["tcl"]==versions["tk"]=="9.0.4"
            and versions["mpdecimal"]=="4.0.0"
            and versions["zlib_runtime"]=="1.3.1.zlib-ng"
            and versions["expat"]=="expat_2.9.0"
            and native["_internal/zlib1.dll"]["file_version"]=="1.3.2",
            "runtime version changed; review attribution before assembly")
    require(all(native["_internal/"+n]["file_version"]=="3.5.9"
                for n in ("libcrypto-3.dll","libssl-3.dll")),"OpenSSL DLL version changed")
    historical={"repository/repo-ATTRIBUTION.txt","repository/repo-OpenSSL-3.5.10-LICENSE.txt",
                "repository/repo-SQLCipher-4.21.0-LICENSE.txt",
                "repository/repo-rotki-pysqlcipher3-LICENSE.txt",
                "repository/repo-SQLite-3.50.4-LICENSE.md"}
    require(historical<=set(notices),"historical notice coverage")
    groups={"project":[],"runtime_candidates":[],"linked_dependency_candidates":[],
            "build_tool_candidates":[],"historical_not_current_attribution":[]}
    for name in sorted(notices):
        if name=="repository/repo-LICENSE":group="project"
        elif name in historical:group="historical_not_current_attribution"
        elif name.startswith(("rust/","openssl/")):group="linked_dependency_candidates"
        elif name.startswith(("wheels/cffi/","wheels/cryptography/","wheels/pyinstaller/",
                               "wheels/pyinstaller-hooks-contrib/","repository/repo-PyInstaller",
                               "repository/","supplemental/")):group="runtime_candidates"
        elif name.startswith("wheels/"):group="build_tool_candidates"
        else:raise ValueError("unclassified notice: "+name)
        groups[group].append(name)
    require(sum(map(len,groups.values()))==len(notices)==115,"notice classification coverage")
    refs={
        "CPython": ["repository/repo-CPython-3.14.10-LICENSE.txt"],
        "CPython ElementTree and pyexpat": ["repository/repo-CPython-3.14.10-LICENSE.txt",EXPAT_NOTICE],
        "CPython OpenSSL 3.5.9": ["repository/repo-OpenSSL-3.5.9-LICENSE.txt"],
        "Cryptography OpenSSL 4.1.1": ["openssl/OpenSSL-4.1.1-LICENSE.txt"],
        "Tcl and Tk": ["repository/repo-Tcl-9.0.4-license.terms","repository/repo-Tk-9.0.4-license.terms"],
        "Tcl zlib 1.3.2": ["supplemental/Tcl-9.0.4.0-vendored-zlib-LICENSE.txt"],
        "CPython zlib-ng (compatibility version 1.3.1.zlib-ng)": ["repository/repo-zlib-ng-2.2.4-LICENSE.md"],
        "mpdecimal": ["repository/repo-mpdecimal-4.0.0-COPYRIGHT.txt"],
        "libtommath": ["repository/repo-LibTomMath-LICENSE.txt","supplemental/Tcl-9.0.4.0-vendored-libtommath-LICENSE.txt"],
        "libffi": ["repository/repo-libffi-3.4.4-LICENSE.txt"],
        "bzip2": ["repository/repo-bzip2-1.0.8-LICENSE.txt"],
        "xz": ["repository/repo-xz-5.2.5-COPYING.txt"],
        "zstd": ["repository/repo-zstd-1.5.7-LICENSE.txt"],
        "cffi": ["wheels/cffi/cffi-1.txt"],
        "Cryptography": ["wheels/cryptography/cryptography-"+str(i)+".txt" for i in (1,2,3)],
        "PyInstaller": ["wheels/pyinstaller/pyinstaller-1.txt",
                        "repository/repo-PyInstaller-6.22.3-COPYING.txt",
                        "repository/repo-PyInstaller-hooks-contrib-2026.10-LICENSE.txt"]
    }
    require(all(n in notices for names in refs.values() for n in names),"broken attribution reference")
    return dict(schema="qryptpath-standalone-attribution-review-1",source=p["source"],
                versions=versions,native_provenance_sha256=provenance["_receipt_sha256"],
                groups=groups,component_notice_candidates=refs,
                limitations=["Build-tool candidates are not proof of absence from runtime.",
                    "Rust notice candidates do not prove actual static linkage.",
                    "zlib-ng compatibility version does not establish upstream release 2.2.4.",
                    "Historical SQLite and SQLCipher notices are not current product attribution.",
                    "Exact linked source versions and license applicability remain subject to review."],
                license_review_complete=False,redistribution_authorized=False)

def main(package,receipt,distribution,current,security,rust,folder,output):
    package=Path(package).resolve();receipt=Path(receipt);distribution=Path(distribution);out=Path(output).absolute()
    require(package not in out.parents and out not in package.parents and package!=out,"separate output required")
    p=json.loads(receipt.read_bytes());d=json.loads(distribution.read_bytes())
    expected=p["retained"]
    require(p["redistribution_authorized"] is False and d["redistribution_authorized"] is False and p["source"]==d["source"],"scope mismatch")
    require(len(expected)==40 and len(p["omitted"])==45 and inventory(package)==expected,"portable package mismatch")
    out.mkdir(exist_ok=False)
    review(current,security,rust,folder,out/"historical-review")
    historical=json.loads((out/"historical-review/review.json").read_bytes())
    require(historical["notice_count"]==114 and historical["redistribution_authorized"] is False,"notice review mismatch")
    # Rebind current build to the exact historical retained native bytes.
    with zipfile.ZipFile(current) as z:
        prior=json.loads(z.read("portable-runtime.json"))
        old=json.loads(z.read("distribution-review/redistribution-review.json"))
    require(not XML_NATIVE&set(prior["retained"]) and set(expected)==set(prior["retained"])|XML_NATIVE,"runtime set changed outside XML extension")
    xml_changes={n:expected[n] for n in sorted(XML_NATIVE)}
    # Allow only the specifically reviewed first-party AD CS source revision.
    # Every other historical runtime member retains the existing continuity rule.
    approved_script="_internal/collectors/adcs_templates_readonly.ps1"
    approved_blob="ee5f80c2c5d186ad9a6c54e8d5c0580623d1b581"
    script_changes={}
    for n,rec in expected.items():
        if n in ("QryptPath.exe","_internal/base_library.zip") or n in XML_NATIVE:continue
        if n==approved_script:
            source=Path(__file__).resolve().parents[2]/"collectors"/"adcs_templates_readonly.ps1"
            raw=source.read_bytes()
            blob=hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+bytes([0])+raw).hexdigest()
            require(blob==approved_blob,"AD CS source revision not reviewed")
            require((package/n).read_bytes()==raw and rec==dict(size=len(raw),sha256=sha(raw)),
                    "bundled AD CS source mismatch")
            script_changes[n]=dict(previous=prior["retained"][n],current=rec,source_git_blob=blob,
                                   qualification_run=48179036576,qualification_commit="16d6aae959cfa9feab2e53182756787c92bedd11")
        else:
            require(rec==prior["retained"][n],"runtime changed: "+n)
    require(set(script_changes)=={approved_script},"reviewed AD CS source missing")
    # Only the reviewed additive resource-view checks may extend the historical
    # diagnostic. No historical assertion may disappear or change type/value.
    additions={"resource_view_qualified":True,"resource_view_revoked":True,"resource_schedule_months":18,
               "frozen_supervisor_qualified":True}
    require(not set(additions)&set(prior["diagnostic"]),"historical diagnostic schema changed")
    required_diagnostic=dict(prior["diagnostic"],**additions)
    require(type(p["diagnostic"]) is dict and set(p["diagnostic"])==set(required_diagnostic)
            and all(type(p["diagnostic"][k]) is type(v) and p["diagnostic"][k]==v
                    for k,v in required_diagnostic.items()),"diagnostic changed outside reviewed resource extension")
    require({n:(w["sha256"],w["version"],w["notices"]) for n,w in d["wheels"].items()}=={n:(w["sha256"],w["version"],w["notices"]) for n,w in old["wheels"].items()},"wheel notices changed")
    require(d["repository_notice_candidates"]==old["repository_notice_candidates"],"repository notices changed")
    stage=out/"candidate";shutil.copytree(package,stage)
    require(inventory(stage)==expected,"copy mismatch")
    notices={}
    with zipfile.ZipFile(out/"historical-review/standalone-notice-review.zip") as z:
        for rec in historical["files"]:
            name=rec["path"];safe_name(name)
            raw=z.read("NOTICE-CANDIDATES/"+name)
            require(len(raw)==rec["bytes"] and sha(raw)==rec["sha256"] and name not in notices,"notice mismatch")
            notices[name]=raw
    expat=(Path(__file__).resolve().parent/"standalone-xml-notices/CPython-3.14.10-Expat-COPYING.txt").read_bytes()
    require(hashlib.sha1(b"blob "+str(len(expat)).encode("ascii")+bytes([0])+expat).hexdigest()==EXPAT_BLOB,
            "exact upstream Expat notice required")
    require(EXPAT_NOTICE not in notices,"duplicate XML notice")
    notices[EXPAT_NOTICE]=expat
    historical["reviewed_xml_runtime_additions"]=xml_changes
    historical["supplemental_notice"]=dict(path=EXPAT_NOTICE,sha256=sha(expat),source_git_blob=EXPAT_BLOB,
        source="https://github.com/python/cpython/blob/v3.14.10/Modules/expat/COPYING")
    provenance_raw=(receipt.parent/"native-provenance.json").read_bytes()
    provenance=json.loads(provenance_raw.decode("utf-8-sig"))
    provenance["_receipt_sha256"]=sha(provenance_raw)
    attribution=standalone_attribution(notices,p,d,provenance)
    historical["standalone_attribution"]=attribution
    historical["reviewed_first_party_source_changes"]=script_changes
    historical["reviewed_diagnostic_additions"]=additions
    for name,raw in notices.items():
        dest=stage/"THIRD-PARTY-NOTICES"/safe_name(name);dest.parent.mkdir(parents=True,exist_ok=True)
        with dest.open("xb") as f:f.write(raw)
    with (stage/"LICENSE").open("xb") as f:f.write(notices["repository/repo-LICENSE"])
    with (stage/"LAB-README.txt").open("x",encoding="utf-8") as f:
        f.write("QryptPath standalone portable — laboratory candidate only. Unsigned. Not approved for production or redistribution. Windows x64 and compatible installed Microsoft Visual C++ v14 x64 runtime required. Keep _internal beside QryptPath.exe. Use only fictional diagnostic data and a private trusted workspace. THIRD-PARTY-NOTICES contains technical notice candidates; applicability and legal sufficiency remain under review. The current standalone attribution and component-to-notice candidate index are in THIRD-PARTY-NOTICES/REVIEW.json, under standalone_attribution. The older MSP Pilot attribution and SQLCipher notices are retained as historical evidence only, not claims about this standalone product. Distinct CPython and Cryptography OpenSSL versions and Tcl/CPython zlib variants are identified separately. Source: https://github.com/mmxb88/QryptPath/tree/"+p["source"]+"\n")
    with (stage/"THIRD-PARTY-NOTICES/REVIEW.json").open("x",encoding="utf-8") as f:json.dump(historical,f,sort_keys=True,indent=2)
    files=inventory(stage)
    require(len(files)==40+115+3 and all(files[n]==r for n,r in expected.items()),"assembly coverage")
    archive=out/"QryptPath-standalone-portable-LAB.zip"
    with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for n in sorted(files):z.write(stage/n,n)
    dest=out/"extracted";dest.mkdir()
    with zipfile.ZipFile(archive) as z:
        entries=z.infolist()
        require(len(entries)==len(files) and {x.filename for x in entries}==set(files),"ZIP inventory")
        for m in entries:
            name=safe_name(m.filename)
            require(not m.is_dir() and m.file_size==files[m.filename]["size"],"ZIP member mismatch")
            target=dest/name;target.parent.mkdir(parents=True,exist_ok=True)
            with z.open(m) as a,target.open("xb") as b:shutil.copyfileobj(a,b)
    require(inventory(dest)==files,"ZIP extraction mismatch")
    diagnostic=out/"extracted-diagnostic.json"
    subprocess.run([str(dest/"QryptPath.exe"),"--synthetic-diagnostic",str(diagnostic)],cwd=dest,env=restricted_environment(),check=True,timeout=120)
    require(json.loads(diagnostic.read_bytes())==p["diagnostic"],"extracted diagnostic mismatch")
    require(inventory(dest)==files and inventory(stage)==files and inventory(package)==expected,"runtime mutation")
    with archive.open("rb") as f:digest=hashlib.file_digest(f,"sha256").hexdigest()
    result=dict(schema="qryptpath-standalone-notice-zip-lab-1",source=p["source"],archive=dict(name=archive.name,bytes=archive.stat().st_size,sha256=digest),files=files,reviewed_first_party_source_changes=script_changes,reviewed_diagnostic_additions=additions,reviewed_xml_runtime_additions=xml_changes,notice_count=115,runtime_files=40,attribution_review_sha256=files["THIRD-PARTY-NOTICES/REVIEW.json"]["sha256"],diagnostic=p["diagnostic"],license_review_complete=False,redistribution_authorized=False,binaries_uploaded=False)
    with (out/"zip-receipt.json").open("x",encoding="utf-8") as f:json.dump(result,f,sort_keys=True,indent=2)
    print("OFFLINE_NOTICE_ZIP_OK files="+str(len(files))+" notices=115 bytes="+str(archive.stat().st_size)+" sha256="+digest+" redistribution_authorized=false")
if __name__=="__main__":
    require(os.name=="nt" and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted","hosted Windows lab only")
    main(*sys.argv[1:])
