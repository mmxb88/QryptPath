"""Stage a pinned Windows embedded runtime with one exact tracked app snapshot."""
import argparse
from hashlib import sha256
from io import BytesIO
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
from zipfile import ZipFile

RECORD = re.compile(r"([0-9a-f]{64})  ((?:runtime|vendor)/[A-Za-z0-9_+./-]+)")
EXPECTED_PTH = ["python314.zip", ".", r"..\vendor", r"..\app"]
WINDOWS_NAMES = re.compile(r"(?i)CON|NUL|AUX|PRN|COM[0-9]|LPT[0-9]")
SHA256 = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")


def safe_parts(name):
    raw = name.split("/")
    if any(not p or p in (".", "..") or p.endswith(".") or WINDOWS_NAMES.fullmatch(p.split(".", 1)[0])
           or not re.fullmatch(r"[A-Za-z0-9_.+-]+", p) for p in raw):
        raise ValueError("invalid payload path")
    return PurePosixPath(name).parts


def ordinary(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("payload entry is not an ordinary file")
    return path


def sha(raw):
    return sha256(raw).hexdigest()


def read_payload(source, manifest, known_manifest):
    if not SHA256.fullmatch(known_manifest):
        raise ValueError("exact lowercase manifest SHA-256 required")
    manifest_raw = ordinary(manifest).read_bytes()
    if sha(manifest_raw) != known_manifest:
        raise ValueError("manifest SHA-256 mismatch")
    if source.is_symlink() or source.resolve(strict=True) != source.absolute():
        raise ValueError("source root is redirected")
    declared, actual = {}, {}
    for line in manifest_raw.decode("utf-8-sig").splitlines():
        if "  runtime/" not in line and "  vendor/" not in line:
            continue
        entry = RECORD.fullmatch(line)
        if not entry:
            raise ValueError("invalid runtime manifest entry")
        digest, name = entry.groups()
        safe_parts(name)
        if name.casefold() in declared:
            raise ValueError("duplicate runtime/vendor entry")
        declared[name.casefold()] = (name, digest)
    if not {"runtime/python.exe", "runtime/python314._pth", "runtime/python314.zip"}.issubset(declared):
        raise ValueError("required CPython runtime files missing")
    if not any(n.startswith("vendor/cryptography/") for n in declared):
        raise ValueError("declared cryptography dependency missing")
    for sub in ("runtime", "vendor"):
        root = source / sub
        if root.is_symlink() or root.resolve(strict=True) != root.absolute() or not root.is_dir():
            raise ValueError("runtime/vendor root redirected or missing")
        for path in root.rglob("*"):
            info = path.lstat()
            if path.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
                raise ValueError("linked payload file refused")
            if path.is_dir():
                continue
            name = path.relative_to(source).as_posix()
            if "__pycache__" in path.parts and path.suffix == ".pyc" and name.casefold() not in declared:
                continue  # generated cache is never copied or loaded
            ordinary(path)
            if name.casefold() in actual:
                raise ValueError("ambiguous runtime/vendor path")
            actual[name.casefold()] = path
    if actual.keys() != declared.keys():
        raise ValueError("runtime/vendor inventory differs from manifest")
    for key, (name, expected) in declared.items():
        path = actual[key]
        if path.stat().st_size > 48 * 1024 * 1024:
            raise ValueError("oversize runtime file")
        raw = path.read_bytes()
        if sha(raw) != expected:
            raise ValueError("runtime/vendor SHA-256 mismatch: " + name)
        if key == "runtime/python314._pth" and raw.decode("ascii").splitlines() != EXPECTED_PTH:
            raise ValueError("unexpected embedded Python import-path policy")
        yield name, raw


def app_payload(repo, commit):
    if not COMMIT.fullmatch(commit):
        raise ValueError("exact app Git commit SHA required")
    archive = subprocess.check_output(
        ["git", "archive", "--format=zip", commit, "qryptpath"], cwd=repo
    )
    with ZipFile(BytesIO(archive)) as z:
        seen = set()
        for record in z.infolist():
            if record.is_dir():
                continue
            name = "app/" + record.filename
            safe_parts(name)
            if (not name.startswith("app/qryptpath/") or name.casefold() in seen
                    or record.file_size > 8 * 1024 * 1024
                    or stat.S_ISLNK(record.external_attr >> 16)):
                raise ValueError("invalid tracked application entry")
            seen.add(name.casefold())
            yield name, z.read(record)
        if "app/qryptpath/offline_inventory_supervisor.py" not in seen:
            raise ValueError("tracked supervisor missing")


def stage(source, manifest, manifest_sha, repo, commit, destination):
    destination.mkdir(exist_ok=False)
    entries = {}
    for payload in (read_payload(source, manifest, manifest_sha), app_payload(repo, commit)):
        for name, data in payload:
            target = destination.joinpath(*safe_parts(name))
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as out:
                out.write(data)
            entries[name] = sha(data)
    for name, digest in entries.items():
        if sha(destination.joinpath(*safe_parts(name)).read_bytes()) != digest:
            raise ValueError("staged readback differs: " + name)
    with (destination / "SHA256SUMS").open("x", encoding="ascii", newline="\n") as out:
        out.write("".join(f"{entries[name]}  {name}\n" for name in sorted(entries)))
    # No caller may launch an incomplete destination without this final receipt.
    with (destination / "READY").open("x", encoding="ascii", newline="\n") as out:
        out.write(f"commit={commit}\nmanifest_sha256={manifest_sha}\nfiles={len(entries)}\n")
    return len(entries)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--destination", type=Path, required=True)
    a = parser.parse_args()
    print("verified staged files:", stage(a.source, a.manifest, a.manifest_sha256,
          a.repo, a.commit, a.destination))


if __name__ == "__main__":
    main()
