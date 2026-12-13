"""Run the local QryptPath planner suite with a verified, already staged vendor."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HASH_LINE = re.compile(r"([0-9a-f]{64})  (vendor/[A-Za-z0-9_.+/-]+)")


def stage_verified_vendor(stage, manifest, destination):
    stage = stage.resolve(strict=True)
    vendor = stage / "vendor"
    if vendor.resolve(strict=True) != vendor:
        raise ValueError("vendor outside stage")
    expected = {}
    for line in manifest.read_text(encoding="utf-8-sig").splitlines():
        if "  vendor/" not in line:
            continue
        match = HASH_LINE.fullmatch(line)
        if not match:
            raise ValueError("invalid vendor entry")
        digest, name = match.groups()
        parts = name.split("/")
        if any(p in {"", ".", ".."} for p in parts) or name in expected:
            raise ValueError("ambiguous vendor entry")
        expected[name] = digest
    if not expected:
        raise ValueError("no vendor files in manifest")
    actual = {}
    for path in vendor.rglob("*"):
        if path.is_symlink() or getattr(path.lstat(), "st_file_attributes", 0) & 0x400:
            raise ValueError("vendor contains a link or reparse point")
        if path.is_file() and not ("__pycache__" in path.relative_to(vendor).parts and path.suffix == ".pyc"):
            actual[path.relative_to(stage).as_posix()] = path
    if actual.keys() != expected.keys():
        raise ValueError("vendor file inventory does not match manifest")
    for name, path in actual.items():
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected[name]:
            raise ValueError("vendor digest mismatch: " + name)
        target = destination / Path(*name.split("/")[1:])
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
    return len(expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--preflight-only", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="qrypt-regression-vendor-") as tmp:
        vendor = Path(tmp)
        count = stage_verified_vendor(args.stage, args.manifest, vendor)
        print(f"Interpreter={sys.version.split()[0]}; vendor_sha256_files={count}", flush=True)
        env = dict(os.environ, PYTHONPATH=os.pathsep.join((str(vendor), str(root))),
                   PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1")
        deps = "import tkinter, cryptography; print(f'Tk={tkinter.TkVersion}; cryptography={cryptography.__version__}')"
        subprocess.run([sys.executable, "-c", deps], cwd=root, env=env, check=True)
        if args.preflight_only:
            return 0
        planner = subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", "tests",
             "-p", "test_offline_planner.py", "-v"], cwd=root, env=env
        )
        evidence = subprocess.run(
            [sys.executable, "tests/run_tls_evidence_02.py"], cwd=root, env=env
        )
        return planner.returncode or evidence.returncode


if __name__ == "__main__":
    raise SystemExit(main())
