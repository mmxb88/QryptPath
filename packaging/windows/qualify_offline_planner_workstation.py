"""Independent Windows source build of the standalone planner.

Run as a standard user on a trusted workstation with CPython 3.14.10 x64.
Preflight alone does not build or install anything. No source data is collected.
"""
import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import sys
from pathlib import Path
from qualify_a10_workstation import preflight,require,fresh_root,command
from derive_local_suite_runtime import inventory, OMIT, restricted_environment

REMOTE="https://github.com/mmxb88/QryptPath.git"
LOCK="packaging/windows/offline-planner-build-locked.txt"
SCRIPTS=("msp_windows_certificates_v2.ps1","adcs_template_metadata.ps1","adcs_templates_readonly.ps1")
REQUIRED={"synthetic_only":True,"native_tk":True,"assets":5,"critical_path_months":18,
          "alternative_months":12,"critical_rows":3,"encrypted_reopen":True,
          "wrong_password_refused":True,"lock_cleared":True,"original_preserved":True,
          "production_qualified":False,"acquisition_views":7,"register_observations":6,
          "register_footer_visible":True,"register_encrypted_reopen":True,
          "register_merge_deduplicated":True,"cbom_components":6,"correlated_groups":1}

def qualify_portable(package, before, root, expected_diagnostic):
    """Test locally rebuilt portable runtime; not the historical notice ZIP."""
    observed={n for n in before if Path(n).name.lower().startswith(
        ("api-ms-win-", "vcruntime", "ucrtbase"))}
    require(observed==OMIT and len(observed)==45, "unexpected Microsoft runtime layout")
    retained={n:r for n,r in before.items() if n not in observed}
    require(len(retained)==38, "unexpected portable file count")
    destination=root/"portable-runtime"
    destination.mkdir(exist_ok=False)
    for name in sorted(retained):
        target=destination/name
        target.parent.mkdir(parents=True,exist_ok=True)
        with (package/name).open("rb") as src,target.open("xb") as dst:
            shutil.copyfileobj(src,dst)
    require(inventory(destination)==retained and inventory(package)==before,
            "portable copy mismatch")
    diagnostic=root/"portable-diagnostic.json"
    require(not diagnostic.exists(), "new portable diagnostic required")
    import subprocess
    subprocess.run([str(destination/"QryptPath.exe"),"--synthetic-diagnostic",str(diagnostic)],
                   cwd=destination,env=restricted_environment(),check=True,timeout=120)
    raw=diagnostic.read_bytes()
    require(json.loads(raw)==expected_diagnostic, "portable diagnostic mismatch")
    require(inventory(destination)==retained and inventory(package)==before,
            "runtime changed during portable diagnostic")
    return dict(runtime_files=len(retained), omitted_files=len(observed),
                retained=retained, omitted={n:before[n] for n in sorted(observed)},
                diagnostic_sha256=hashlib.sha256(raw).hexdigest(),
                system_path_only=True, requires_system_vc_x64=True,
                historical_notice_zip_tested=False)

def qualify(git,output,source):
    require(re.fullmatch("[0-9a-f]{40}",source) is not None,"exact reviewed commit required")
    root=fresh_root(output)
    src=root/"source";src.mkdir()
    command([git,"init"],src)
    command([git,"config","core.autocrlf","false"],src)
    command([git,"fetch","--depth=1",REMOTE,source],src)
    command([git,"checkout","--detach","FETCH_HEAD"],src)
    require(command([git,"rev-parse","HEAD"],src,capture=True).stdout.strip()==source,"source mismatch")
    py=Path(sys.executable)
    command([py,"-I","-m","pip","--isolated","--disable-pip-version-check","download","--index-url","https://pypi.org/simple","--only-binary=:all:","--no-deps","--require-hashes","-r",LOCK,"-d","wheelhouse"],src)
    require(len(list((src/"wheelhouse").glob("*.whl")))==10,"wheel count mismatch")
    command([py,"-I","-m","venv","build-env"],src)
    vpy=src/"build-env/Scripts/python.exe"
    command([vpy,"-I","-m","pip","--isolated","--disable-pip-version-check","install","--no-index","--find-links","wheelhouse","--only-binary=:all:","--no-deps","--require-hashes","-r",LOCK],src)
    command([vpy,"-m","pip","check"],src)
    # Source-side regression includes the native RPM interface and consent checks.
    # Only execute a reviewed candidate that is explicitly authorized by the operator.
    tests=command([vpy,"-B","-m","unittest","discover","-s","tests","-p","test_offline_planner.py","-v"],src,timeout=180,capture=True)
    transcript=tests.stdout+"\n"+tests.stderr
    counts=re.findall(r"Ran (\d+) tests? in [0-9.]+s",transcript)
    require(counts==["49"] and re.search(r"(?m)^OK\s*$",transcript) is not None,
            "expected 49 successful native regression tests")
    require("OFFLINE_RPM_GUI_OK consent=true export=true invalid_clears=true lock_revoked=true" in transcript,
            "native RPM GUI qualification absent")
    require(not re.search(r"invalid command name|Exception in Tkinter callback|Traceback",transcript),
            "unexpected Tk or Python diagnostic")
    # Keep only a digest, not potentially workstation-specific test output.
    regression=dict(count=49,passed=True,transcript_sha256=hashlib.sha256(transcript.encode("utf-8")).hexdigest(),
                    rpm_gui_qualified=True,raw_transcript_retained=False)

    args=[vpy,"-I","-m","PyInstaller","--noconfirm","--clean","--onedir","--windowed","--noupx","--name","QryptPath","--paths","."]
    for script in SCRIPTS:args+=["--add-data","collectors/"+script+":collectors"]
    command(args+["packaging/windows/offline_planner_launcher.py"],src)
    package=src/"dist/QryptPath"
    before=inventory(package)
    collectors={}
    for script in SCRIPTS:
        name="_internal/collectors/"+script
        require(name in before,"bundled collector missing")
        raw=(src/"collectors"/script).read_bytes()
        require((package/name).read_bytes()==raw and before[name]==dict(size=len(raw),sha256=hashlib.sha256(raw).hexdigest()),
                "bundled collector differs from source")
        collectors[script]=before[name]
    exe=package/"QryptPath.exe"
    diagnostic=root/"diagnostic.json"
    command([exe,"--synthetic-diagnostic",diagnostic],package,timeout=120)
    raw=diagnostic.read_bytes()
    result=json.loads(raw)
    require(result==REQUIRED,"frozen synthetic diagnostic mismatch")
    require(inventory(package)==before,"runtime changed during diagnostic")
    portable=qualify_portable(package,before,root,result)
    receipt=dict(schema="qryptpath-standalone-independent-source-qualification-3",source=source,
                 architecture=platform.machine(),windows_version=platform.version(),python=platform.python_version(),
                 executable_sha256=before[exe.name]["sha256"],file_count=len(before),files=before,
                 diagnostic_sha256=hashlib.sha256(raw).hexdigest(),diagnostic=result,
                 independent_source_build=True,source_regression=regression,embedded_collectors=collectors,portable_runtime=portable,manual_gui_evaluation_complete=False,
                 clean_workstation_verified=False,license_review_complete=False,redistribution_authorized=False)
    with (root/"qualification.json").open("x",encoding="utf-8") as f:json.dump(receipt,f,sort_keys=True,indent=2)
    print("Independent synthetic full and portable builds passed. Review qualification.json and perform manual GUI evaluation. No binary distribution authorized.")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--run",action="store_true")
    p.add_argument("--source")
    p.add_argument("--output",type=Path)
    p.add_argument("--private-acl-confirmed",action="store_true")
    a=p.parse_args()
    require(not os.environ.get("GITHUB_ACTIONS"),"independent workstation required")
    git=preflight()
    if not a.run:
        require(a.source is None and a.output is None,"source and output require --run")
        print("Preflight passed. No build or installation performed.")
        return
    require(a.source is not None and a.output is not None and a.private_acl_confirmed,"reviewed commit, new output and private ACL confirmation required")
    qualify(git,a.output,a.source)

if __name__=="__main__":main()
