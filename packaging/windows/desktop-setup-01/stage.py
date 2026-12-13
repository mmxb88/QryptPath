"""Assemble a private portable Tk runtime from a pinned official cached ZIP."""
import hashlib
from io import BytesIO
from pathlib import Path
import re
import shutil
import subprocess
import sys
from zipfile import ZIP_DEFLATED, ZipFile

BASE = "af3ca152cc8eb01f7e1c69bd726691cf3d02935c"
PRIOR = "672318baca6bf2b8e0a1ffdda1b19513c07070b2"
PYTHON_ZIP_SHA = "3cc72b5a42e613a1927f9fcf8c595760164fb488ec86db37bda4d6c6f0e75d6e"
R4_MANIFEST_SHA = "551ebe478e114ef0e7c8e5fdc5065dd62a822850e62e0f1ac962d35410b6b45a"
PTH = "Lib.zip\nDLLs\n.\n..\\vendor\n..\\app\n"
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
COLLECTORS = {"adcs_template_metadata.ps1","adcs_templates_readonly.ps1",
              "msp_windows_certificates_v2.ps1","msp_windows_inventory.ps1",
              "windows-cert-inventory.ps1","windows-cert-metadata.ps1"}
ROOT_FILES = {"python.exe","pythonw.exe","python314.dll","python3.dll","vcruntime140.dll","vcruntime140_1.dll","LICENSE.txt"}


def sha(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()


def safe(name):
    parts=name.split("/")
    if (not re.fullmatch(r"[A-Za-z0-9_./+-]+",name)
            or any(part in ("",".","..") or part.endswith(".")
                   or re.fullmatch(r"(?i)(aux|con|nul|prn|com[0-9]|lpt[0-9])(?:\..*)?",part) for part in parts)):
        raise ValueError("unsafe selected path")
    return parts


def copy_zip(z,record,target):
    target.parent.mkdir(parents=True,exist_ok=True)
    with z.open(record) as inp,target.open("xb") as out:
        shutil.copyfileobj(inp,out)


def build(source, r4, dest, commit):
    if commit not in (BASE,PRIOR): raise ValueError("unreviewed private source revision")
    if sha(source)!=PYTHON_ZIP_SHA:
        raise ValueError("CPython official ZIP pin mismatch")
    manifest=r4/"private-delivery/INSTALLED-PAYLOAD-SHA256SUMS.txt"
    if sha(manifest)!=R4_MANIFEST_SHA:
        raise ValueError("R4 dependency manifest mismatch")
    dest.mkdir(exist_ok=False)
    rt=dest/"runtime";rt.mkdir()
    chosen=set()
    with ZipFile(source) as z, ZipFile(rt/"Lib.zip","x",ZIP_DEFLATED) as lib:
        for f in z.infolist():
            n=f.filename
            if f.is_dir() or "__pycache__" in n or n.endswith(".pyc"):
                continue
            libitem=n.startswith("Lib/") and not n.startswith(("Lib/site-packages/","Lib/ensurepip/","Lib/test/","Lib/idlelib/","Lib/turtledemo/"))
            runtimeitem=n in ROOT_FILES or n.startswith(("DLLs/","tcl/tcl8/","tcl/tcl8.6/","tcl/tk8.6/")) and "/demos/" not in n
            if not (libitem or runtimeitem):
                continue
            parts=safe(n)
            if n.casefold() in chosen or f.file_size>16*1024*1024:
                raise ValueError("unexpected official archive member")
            chosen.add(n.casefold())
            if libitem:
                lib.writestr(n[4:],z.read(f))
            else:
                copy_zip(z,f,rt.joinpath(*parts))
    required=("python.exe","pythonw.exe","LICENSE.txt","DLLs/_tkinter.pyd",
              "DLLs/tcl90.dll","DLLs/tcl9tk90.dll")
    if any(not (rt/n).is_file() for n in required):
        raise ValueError("missing proposed Tk runtime component")
    (rt/"python314._pth").write_bytes(PTH.encode("ascii"))
    sys.path.insert(0,str(REPO/"tests"))
    from run_regression_recovery_01 import stage_verified_vendor
    vendor=dest/"vendor";vendor.mkdir()
    print("verified_vendor_files="+str(stage_verified_vendor(r4/"stage",manifest,vendor)),flush=True)
    raw=subprocess.check_output(["git","archive","--format=zip",commit,"qryptpath","collectors","LICENSE"],cwd=REPO)
    with ZipFile(BytesIO(raw)) as z:
        for f in z.infolist():
            if not f.is_dir():
                name=safe("app/"+f.filename)
                if name[:2] == ["app","collectors"]:
                    if len(name)!=3 or name[2] not in COLLECTORS:
                        raise ValueError("unexpected collector path")
                elif name not in (["app","LICENSE"],) and name[:2]!=["app","qryptpath"]:
                    raise ValueError("wrong application path")
                copy_zip(z,f,dest.joinpath(*name))
    if not (dest/"app/LICENSE").is_file(): raise ValueError("pinned application license missing")
    if not all((dest/"app/collectors"/name).is_file() for name in COLLECTORS):
        raise ValueError("incomplete pinned Windows collector inventory")
    for n in ("desktop_installer.py","desktop_gui_check.py"):
        shutil.copyfile(HERE/n,dest/"app"/n)
    entries={p.relative_to(dest).as_posix():sha(p) for p in dest.rglob("*") if p.is_file()}
    (dest/"SHA256SUMS").write_bytes("".join(f"{entries[k]}  {k}\n" for k in sorted(entries)).encode("ascii"))
    (dest/"READY").write_bytes(f"commit={commit}\nmanifest_sha256={R4_MANIFEST_SHA}\nfiles={len(entries)}\n".encode("ascii"))
    print(f"CPython official ZIP SHA256={PYTHON_ZIP_SHA}; staged_files={len(entries)}; payload_sha256={sha(dest/'SHA256SUMS')}")


if __name__=="__main__":
    build(*(Path(p).resolve() for p in sys.argv[1:4]),sys.argv[4])
