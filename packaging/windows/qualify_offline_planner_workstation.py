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
import sys
from pathlib import Path
from qualify_a10_workstation import preflight,require,fresh_root,command
from derive_local_suite_runtime import inventory

REMOTE="https://github.com/mmxb88/QryptPath.git"
LOCK="packaging/windows/offline-planner-build-locked.txt"
SCRIPTS=("msp_windows_certificates_v2.ps1","adcs_template_metadata.ps1","adcs_templates_readonly.ps1")
REQUIRED={"synthetic_only":True,"native_tk":True,"assets":5,"critical_path_months":18,
          "alternative_months":12,"critical_rows":3,"encrypted_reopen":True,
          "wrong_password_refused":True,"lock_cleared":True,"original_preserved":True,
          "production_qualified":False,"acquisition_views":7,"register_observations":6,
          "register_footer_visible":True,"register_encrypted_reopen":True,
          "register_merge_deduplicated":True,"cbom_components":6,"correlated_groups":1}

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
    args=[vpy,"-I","-m","PyInstaller","--noconfirm","--clean","--onedir","--windowed","--noupx","--name","QryptPath","--paths","."]
    for script in SCRIPTS:args+=["--add-data","collectors/"+script+":collectors"]
    command(args+["packaging/windows/offline_planner_launcher.py"],src)
    package=src/"dist/QryptPath"
    before=inventory(package)
    for script in SCRIPTS:
        require("_internal/collectors/"+script in before,"bundled collector missing")
    exe=package/"QryptPath.exe"
    diagnostic=root/"diagnostic.json"
    command([exe,"--synthetic-diagnostic",diagnostic],package,timeout=120)
    raw=diagnostic.read_bytes()
    result=json.loads(raw)
    require(result==REQUIRED,"frozen synthetic diagnostic mismatch")
    require(inventory(package)==before,"runtime changed during diagnostic")
    receipt=dict(schema="qryptpath-standalone-independent-source-qualification-1",source=source,
                 architecture=platform.machine(),windows_version=platform.version(),python=platform.python_version(),
                 executable_sha256=before[exe.name]["sha256"],file_count=len(before),files=before,
                 diagnostic_sha256=hashlib.sha256(raw).hexdigest(),diagnostic=result,
                 independent_source_build=True,manual_gui_evaluation_complete=False,
                 clean_workstation_verified=False,license_review_complete=False,redistribution_authorized=False)
    with (root/"qualification.json").open("x",encoding="utf-8") as f:json.dump(receipt,f,sort_keys=True,indent=2)
    print("Independent synthetic build passed. Review qualification.json and perform manual GUI evaluation. No binary distribution authorized.")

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
