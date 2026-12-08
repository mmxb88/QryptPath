"""Independent synthetic Windows qualification; no service, payment or publication.

Run with CPython 3.14.10 x64, Git and an interactive standard-user session.
Default mode only checks prerequisites. --run creates a new build directory.
"""
import argparse
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import sysconfig
from pathlib import Path

SOURCE="df213f9475ad68d4f9fbdb3451f321ba3bd85387"
REMOTE="https://github.com/mmxb88/QryptPath.git"
LOCK="packaging/windows/local-suite-requirements-security-r1.txt"

def require(ok,message):
    if not ok:raise ValueError(message)

def preflight():
    require(sys.platform=="win32","native Windows required")
    require(sys.version_info[:3]==(3,14,10) and sysconfig.get_platform()=="win-amd64","CPython 3.14.10 x64 required")
    git=shutil.which("git")
    require(git is not None,"Git required")
    import ctypes
    require(not ctypes.windll.shell32.IsUserAnAdmin(),"use a standard-user session, not elevated")
    return git

def command(args,cwd=None,timeout=600,capture=False):
    env={k:v for k,v in os.environ.items() if not k.upper().startswith(("PIP_","PYTHON"))}
    env["PIP_CONFIG_FILE"]=os.devnull
    env["GIT_TERMINAL_PROMPT"]="0"
    return subprocess.run([str(x) for x in args],cwd=cwd,env=env,timeout=timeout,
                          check=True,text=True,capture_output=capture)

def fresh_root(path):
    root=Path(path).absolute()
    require(".." not in root.parts and not os.path.lexists(root),"new absolute destination required")
    for p in root.parents:
        s=p.lstat()
        require(stat.S_ISDIR(s.st_mode) and not getattr(s,"st_file_attributes",0)&0x400 and not p.is_symlink(),"ordinary local parent directories required")
    require(root.drive and not root.drive.startswith("\\\\"),"local drive required")
    root.mkdir()
    return root

def qualify(git,output):
    root=fresh_root(output)
    src=root/"source";src.mkdir()
    command([git,"init"],src)
    command([git,"config","core.autocrlf","false"],src)
    command([git,"fetch","--depth=1",REMOTE,SOURCE],src)
    command([git,"checkout","--detach","FETCH_HEAD"],src)
    require(command([git,"rev-parse","HEAD"],src,capture=True).stdout.strip()==SOURCE,"source mismatch")
    py=Path(sys.executable)
    command([py,"-I","-m","pip","--isolated","--disable-pip-version-check","download","--index-url","https://pypi.org/simple","--only-binary=:all:","--no-deps","--require-hashes","-r",LOCK,"-d","wheelhouse"],src)
    require(len(list((src/"wheelhouse").glob("*.whl")))==11,"wheel count mismatch")
    command([py,"-I","-m","venv","build-env"],src)
    vpy=src/"build-env/Scripts/python.exe"
    command([vpy,"-I","-m","pip","--isolated","--disable-pip-version-check","install","--no-index","--find-links","wheelhouse","--only-binary=:all:","--no-deps","--require-hashes","-r",LOCK],src)
    command([vpy,"-m","pip","check"],src)
    runtime=command([vpy,"-I","-c","import cryptography; from cryptography.hazmat.backends.openssl.backend import backend; print(cryptography.__version__); print(backend.openssl_version_text())"],src,capture=True).stdout.splitlines()
    require(len(runtime)==2 and runtime[0]=="51.0.1" and runtime[1].startswith("OpenSSL 4.1.1 "),"crypto runtime mismatch")
    command([vpy,"-I","-m","PyInstaller","--noconfirm","--clean","--onedir","--console","--noupx","--name","QryptPath-MSP-Local","--paths",".","--collect-all","sqlcipher3","--copy-metadata","rotki-pysqlcipher3","--add-data","collectors/msp_windows_certificates_v2.ps1:collectors","packaging/windows/msp_local_suite_launcher.py"],src)
    package=src/"dist/QryptPath-MSP-Local"
    exe=package/"QryptPath-MSP-Local.exe"
    command([vpy,"-B","tests/windows_frozen_local_suite_smoke.py",exe],src,timeout=90)
    evidence=root/"build-evidence"
    command([vpy,"-B","tests/windows_frozen_local_suite_diagnostic.py",package,evidence,SOURCE],src,timeout=120)
    command([vpy,"-B","tests/windows_frozen_a10_extended.py",exe,evidence/"extended-frozen.json",SOURCE],src,timeout=180)
    extended_raw=(evidence/"extended-frozen.json").read_bytes()
    extended=json.loads(extended_raw)
    raw=(evidence/"build-evidence.json").read_bytes()
    report=json.loads(raw)
    require(report["source"]==SOURCE and report["diagnostic"]["complete"] is True and report["redistribution_authorized"] is False,"build evidence mismatch")
    exehash=next(r["sha256"] for r in report["files"] if r["path"]==exe.name)
    require(extended["source"]==SOURCE and extended["executable_sha256"]==exehash and extended["diagnostic"]["complete"] is True and extended["redistribution_authorized"] is False,"extended evidence mismatch")
    require(not os.environ.get("GITHUB_ACTIONS"),"independent workstation required")
    result=dict(schema="qryptpath-a10-independent-source-qualification-1",source=SOURCE,
                windows_version=platform.version(),architecture=sysconfig.get_platform(),
                python=platform.python_version(),cryptography=runtime[0],openssl=runtime[1],
                native_window_smoke=True,diagnostic=report["diagnostic"],file_count=len(report["files"]),
                executable_sha256=exehash,build_evidence_sha256=hashlib.sha256(raw).hexdigest(),
                extended_diagnostic=extended["diagnostic"],extended_evidence_sha256=hashlib.sha256(extended_raw).hexdigest(),
                manual_gui_evaluation_complete=False,clean_workstation_verified=False,
                system_runtime_derivative_verified=False,redistribution_authorized=False)
    with (root/"qualification.json").open("x",encoding="utf-8") as f:json.dump(result,f,sort_keys=True,indent=2)
    print(json.dumps(result,sort_keys=True))
    print("Qualification report saved. Manual synthetic GUI evaluation remains required.")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--run",action="store_true")
    p.add_argument("--output",type=Path)
    p.add_argument("--private-acl-confirmed",action="store_true",help="confirm reviewed private parent ACL and exclusive access")
    args=p.parse_args()
    require(not os.environ.get("GITHUB_ACTIONS"),"independent workstation required")
    git=preflight()
    if not args.run:
        require(args.output is None,"output is only used with --run")
        print("Prerequisites verified. No build or installation performed.")
        return
    require(args.output is not None,"--output must name a new directory")
    require(args.private_acl_confirmed is True,"confirm private parent ACL and exclusive access")
    qualify(git,args.output)

if __name__=="__main__":main()
