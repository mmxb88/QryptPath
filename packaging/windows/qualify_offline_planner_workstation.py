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
REVIEWED_SOURCE="a3ef3fcdb80c3f648b9541aa6183069bbceacf50"
BASELINE_ARTIFACT_SHA256="e5e7f3c676b3b6412624d39366052a47bba0ae45274a2a04c62b61445729e793"
BASELINE_MANIFEST_SHA256="e9102c1a54c3fc8412b7c36d425d990209d3229db9d3b401b7114989b080f1ad"
BASELINE_PORTABLE_RECEIPT_SHA256="97b779b5c74c0de0e491063e82611b21dbcff2557b0fc473dc89bf5f7e69ffd3"
# Exact retained third-party native dependency bytes from portable-runtime.json
# in artifact 16236333862, run 48203767571. Generated EXE excluded.
NATIVE_BASELINE={
    "_internal/_bz2.pyd": {
        "sha256": "9590a3f4b7c0801cd379341d40bb89b5dc9a4e232c9498b6f3bc6b5e99d4ae7f",
        "size": 87776
    },
    "_internal/_cffi_backend.cp314-win_amd64.pyd": {
        "sha256": "9e99b2184c60f21a88cafc374386ded3559e8694ed7cf111f2869e066d303334",
        "size": 181248
    },
    "_internal/_ctypes.pyd": {
        "sha256": "adf71d85781a2fe937fcc44c0961498e2cf30849f9863ff7b5f7510817cea952",
        "size": 143072
    },
    "_internal/_decimal.pyd": {
        "sha256": "9605f332fb52636d77a3125abc7e42ba22b3838dcf136d81f37fe5875cbd62d6",
        "size": 290016
    },
    "_internal/_hashlib.pyd": {
        "sha256": "9052a85ac9947afbbdfdd62b0cad7501b668e6107832cefaa4b76377d710dae0",
        "size": 68832
    },
    "_internal/_lzma.pyd": {
        "sha256": "9ff9f63ad79f161722106e029b4c3afc6494848fd73f9bcc2ed5434a15c71bde",
        "size": 160992
    },
    "_internal/_queue.pyd": {
        "sha256": "51a3d8e40b061db4fc77f9a3b18e6c2f912c4edf467e46c95ac325d35f2be4df",
        "size": 36576
    },
    "_internal/_socket.pyd": {
        "sha256": "11f2ace2a37e59bf0f2fcfcc2523307408fa2e7f0aec561bc7531a8db130a83c",
        "size": 87776
    },
    "_internal/_ssl.pyd": {
        "sha256": "56fdbe70896e4b3c6d4e8897fad1d011129354172566832371289edca0d85a21",
        "size": 193248
    },
    "_internal/_tkinter.pyd": {
        "sha256": "2d90e065b82292f06a403383d94e7574ba5308ed3956184f554c04c54c4becb3",
        "size": 70880
    },
    "_internal/_zstd.pyd": {
        "sha256": "7a7b50c580428daf3d43c87b121988d2e8c7af9533fa2195f1aef8652fc2c489",
        "size": 503520
    },
    "_internal/cryptography/hazmat/bindings/_rust.pyd": {
        "sha256": "2ae1a27cbab160132751b03aea62b83a397ba1c050e17e786204c1061dc3468b",
        "size": 10275328
    },
    "_internal/libcrypto-3.dll": {
        "sha256": "75495fe0e079ab00d49be740d3c710a0b94e3f74f9648cb7cc9f768fc7f52319",
        "size": 6021880
    },
    "_internal/libffi-8.dll": {
        "sha256": "eff52743773eb550fcc6ce3efc37c85724502233b6b002a35496d828bd7b280a",
        "size": 39696
    },
    "_internal/libssl-3.dll": {
        "sha256": "8957182a9c385bfd9f3f790921de2ddc614cf91f99edbed4e9e5446a46504e32",
        "size": 1308920
    },
    "_internal/libtommath.dll": {
        "sha256": "2d760fefb452665b6af8c8d9d29f3a8378f10fc0847cdd9938ea0cb5edf1d573",
        "size": 81408
    },
    "_internal/python3.dll": {
        "sha256": "7bb0a7df2d5cb829319dd8d122039843e2a762361bb5a61bb5d24ca34f4040b5",
        "size": 73952
    },
    "_internal/python314.dll": {
        "sha256": "d8a06cc6ca3348925ea29e343e1c5c5895fe0bb433ff913e1cee44caf358aa6a",
        "size": 6816992
    },
    "_internal/select.pyd": {
        "sha256": "0da869c017fd3231cfc1c1e4c4bef1bb7bf5cba38236e6d7bf1630c3507c5a1d",
        "size": 33504
    },
    "_internal/tcl90.dll": {
        "sha256": "a1fb45f963b05cb083a97df1449c2023b484eb921d40a463da7501b0f60e0f70",
        "size": 3369299
    },
    "_internal/tcl9tk90.dll": {
        "sha256": "31f625c52e65d29d126e710ed8bab2ec964cb770e4fc59bc329dfff02cb6ddcf",
        "size": 2138360
    },
    "_internal/unicodedata.pyd": {
        "sha256": "4c4e9f9e71e299a7e0093830e79f955f2b12b4eb0a6bb45003d42256b6e5985d",
        "size": 758496
    },
    "_internal/zlib1.dll": {
        "sha256": "f07195206534ebb1fe75093d4ec6c54a7a9227281b0c09d2113465b71da9e900",
        "size": 102912
    }
}

SCRIPTS=("msp_windows_certificates_v2.ps1","adcs_template_metadata.ps1","adcs_templates_readonly.ps1")
REQUIRED={"synthetic_only":True,"native_tk":True,"assets":5,"critical_path_months":18,
          "alternative_months":12,"critical_rows":3,"encrypted_reopen":True,
          "wrong_password_refused":True,"lock_cleared":True,"original_preserved":True,
          "production_qualified":False,"acquisition_views":7,"register_observations":6,
          "register_footer_visible":True,"register_encrypted_reopen":True,
          "register_merge_deduplicated":True,"cbom_components":6,"correlated_groups":1,"resource_view_qualified":True,"resource_view_revoked":True,"resource_schedule_months":18}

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

def verify_reference_manifest():
    """Validate the archived native-reference constants without building."""

    require(len(NATIVE_BASELINE)==23 and all(re.fullmatch("[0-9a-f]{64}",r["sha256"]) and type(r["size"]) is int and r["size"]>0 for r in NATIVE_BASELINE.values()),"invalid reviewed native baseline")
    raw=json.dumps(NATIVE_BASELINE,sort_keys=True,separators=(",",":")).encode("ascii")
    require(hashlib.sha256(raw).hexdigest()==BASELINE_MANIFEST_SHA256,
            "reviewed native manifest digest mismatch")
    return BASELINE_MANIFEST_SHA256

def qualify(git,output,source):
    require(source==REVIEWED_SOURCE,"exact frozen-qualified candidate required")
    verify_reference_manifest()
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
    require(counts==["52"] and re.search(r"(?m)^OK\s*$",transcript) is not None,
            "expected 52 successful native regression tests")
    require("OFFLINE_RPM_GUI_OK consent=true export=true invalid_clears=true lock_revoked=true" in transcript,
            "native RPM GUI qualification absent")
    require(not re.search(r"invalid command name|Exception in Tkinter callback|Traceback",transcript),
            "unexpected Tk or Python diagnostic")
    require("test_scenario_exposure_review_policy" in transcript,"scenario exposure regression absent")
    require("OFFLINE_RESOURCE_PLAN_OK dependency_only=6 constrained=8 increased_capacity=6" in transcript and "OFFLINE_RESOURCE_GUI_OK assignments=true export=true stale_refused=true lock_revoked=true" in transcript,"resource plan regression absent")
    # Keep only a digest, not potentially workstation-specific test output.
    regression=dict(count=52,passed=True,transcript_sha256=hashlib.sha256(transcript.encode("utf-8")).hexdigest(),
                    rpm_gui_qualified=True,scenario_exposure_regression_present=True,resource_gui_qualified=True,raw_transcript_retained=False)

    args=[vpy,"-I","-m","PyInstaller","--noconfirm","--clean","--onedir","--windowed","--noupx","--name","QryptPath","--paths","."]
    for script in SCRIPTS:args+=["--add-data","collectors/"+script+":collectors"]
    command(args+["packaging/windows/offline_planner_launcher.py"],src)
    package=src/"dist/QryptPath"
    before=inventory(package)
    observed_native={n:r for n,r in before.items()
                     if n not in OMIT and Path(n).suffix.lower() in (".dll",".pyd",".exe") and n!="QryptPath.exe"}
    require(len(NATIVE_BASELINE)==23 and observed_native==NATIVE_BASELINE,
            "native dependency bytes differ from reviewed CI baseline; separate review required")
    native_continuity=dict(reference_run=48203767571,reference_artifact=16236333862,
                           reference_artifact_sha256=BASELINE_ARTIFACT_SHA256,reference_portable_receipt_sha256=BASELINE_PORTABLE_RECEIPT_SHA256,
                           native_manifest_sha256=BASELINE_MANIFEST_SHA256,matched=23,
                           generated_executable_excluded=True)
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
    receipt=dict(schema="qryptpath-standalone-independent-source-qualification-4",source=source,
                 architecture=platform.machine(),windows_version=platform.version(),python=platform.python_version(),
                 executable_sha256=before[exe.name]["sha256"],file_count=len(before),files=before,
                 diagnostic_sha256=hashlib.sha256(raw).hexdigest(),diagnostic=result,
                 independent_source_build=True,source_regression=regression,embedded_collectors=collectors,native_continuity=native_continuity,portable_runtime=portable,manual_gui_evaluation_complete=False,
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
    verify_reference_manifest()
    git=preflight()
    if not a.run:
        require(a.source is None and a.output is None,"source and output require --run")
        print("Preflight passed. No build or installation performed.")
        return
    require(a.source is not None and a.output is not None and a.private_acl_confirmed,"reviewed commit, new output and private ACL confirmation required")
    qualify(git,a.output,a.source)

if __name__=="__main__":main()
