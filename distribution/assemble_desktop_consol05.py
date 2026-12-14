"""Assemble an internal Desktop directory. Run with CPython 3.12."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys


def sources(repo, dest):
    listing = (repo / "distribution/consol05-desktop-source.txt").read_text().splitlines()
    if sorted(set(listing)) != listing or not all(
            re.fullmatch(r"qryptpath/(?:[a-z0-9_]+)\.py", n) for n in listing):
        raise ValueError("invalid payload list")
    for name in [*listing, "LICENSE"]:
        src = repo / name
        if src.is_symlink() or not src.is_file():
            raise ValueError("missing payload source: " + name)
        dst = dest / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)


def native_runtime(dest, base):
    if os.name != "nt" or sys.version_info[:2] != (3, 12):
        raise ValueError("native Windows CPython 3.12 required")
    required = ("pythonw.exe", "python.exe", "python312.dll", "python3.dll", "DLLs", "Lib", "tcl")
    runtime = dest / "runtime"
    runtime.mkdir()
    for name in required:
        src = base / name
        if src.is_dir():
            shutil.copytree(src, runtime / name, ignore=shutil.ignore_patterns(
                "site-packages", "__pycache__", "test", "tests", "distutils", "ensurepip"))
        else:
            shutil.copyfile(src, runtime / name)
    for name in ("LICENSE.txt", "NEWS.txt"):
        if (base / name).is_file():
            shutil.copyfile(base / name, runtime / name)
    # Deliberately do not copy Python's root CRT redistributables. The lab host
    # must already have its official Microsoft prerequisite. No site processing.
    (runtime / "python312._pth").write_bytes(b"Lib\nDLLs\n..\n..\\vendor\n")
    (dest / "QryptPath-Desktop.cmd").write_bytes(
        b'@echo off\r\nsetlocal\r\nset "TCL_LIBRARY="\r\nset "TK_LIBRARY="\r\n'
        b'set "TCLLIBPATH="\r\npushd "%~dp0runtime" || exit /b 1\r\n'
        b'start "" "%~dp0runtime\\pythonw.exe" -B -I -m qryptpath.main\r\n')


def manifest(dest):
    path = dest / "payload-sha256.json"
    if path.exists():
        raise FileExistsError(path)
    rows = {}
    for p in sorted(dest.rglob("*")):
        if p.is_symlink():
            raise ValueError("unexpected link")
        if p.is_file():
            with p.open("rb") as f:
                rows[p.relative_to(dest).as_posix()] = hashlib.file_digest(f, "sha256").hexdigest()
    path.write_bytes((json.dumps(rows, indent=2, sort_keys=True) + "\n").encode())
    return len(rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("repo", type=Path)
    parser.add_argument("dest", type=Path)
    parser.add_argument("--windows-runtime", action="store_true")
    parser.add_argument("--seal", action="store_true")
    a = parser.parse_args()
    if a.seal:
        print(f"{manifest(a.dest)} files hashed")
    else:
        a.dest.mkdir()
        sources(a.repo, a.dest)
        if a.windows_runtime:
            native_runtime(a.dest, Path(sys.base_prefix))
