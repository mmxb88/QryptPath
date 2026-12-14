"""Remove two unused pip-generated Windows launchers from a fresh C07 staging tree.

This is not a maintenance command. Any failure means discard the unsealed tree.
"""
import argparse
import base64
import csv
import hashlib
from pathlib import Path
import stat


ALLOWLIST = {
    "cffi-2.1.1.dist-info": "cffi-gen-src.exe",
    "charset_normalizer-3.5.3.dist-info": "normalizer.exe",
}


def plain(path: Path, directory: bool = False) -> None:
    info = path.lstat()
    test = stat.S_ISDIR if directory else stat.S_ISREG
    if (not test(info.st_mode)
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        or not directory and info.st_nlink != 1
    ):
        raise ValueError("not an ordinary staging directory/file: " + path.name)


def digest(path: Path) -> tuple[str, str]:
    with path.open("rb") as stream:
        value = hashlib.file_digest(stream, "sha256").digest()
        size = stream.tell()
    return "sha256=" + base64.urlsafe_b64encode(value).decode("ascii").rstrip("="), str(size)


def normalize(payload: Path) -> int:
    # Refuse redirects at every lexical directory component before reading
    # RECORD metadata or mutating the dedicated unsealed build directory.
    payload = payload.absolute()
    for part in [*reversed(payload.parents), payload]:
        plain(part, directory=True)
    manifest = payload / "payload-sha256.json"
    if manifest.exists() or manifest.is_symlink():
        raise ValueError("sealed payload cannot be normalized")
    vendor = payload / "vendor"
    bindir = vendor / "bin"
    plain(vendor, directory=True)
    plain(bindir, directory=True)

    records = {}
    symbols = {name.casefold(): [] for name in ALLOWLIST.values()}
    for directory in vendor.iterdir():
        if not directory.name.casefold().endswith(".dist-info"):
            continue
        plain(directory, directory=True)
        record = directory / "RECORD"
        plain(record)
        lines = record.read_bytes().splitlines(keepends=True)
        records[directory.name] = (record, lines)
        for n, line in enumerate(lines):
            row = next(csv.reader([line.decode("utf-8")], strict=True), [])
            if len(row) != 3 or not row[0]:
                raise ValueError("unexpected pip RECORD row")
            location = row[0].replace("\\", "/")
            script = location.rsplit("/", 1)[-1].casefold()
            if script in symbols:
                symbols[script].append((directory.name, n, location, tuple(row[1:])))

    plan = []
    for owner, script in ALLOWLIST.items():
        matches = symbols[script.casefold()]
        if len(matches) != 1:
            raise ValueError("launcher must have exactly one RECORD row: " + script)
        actual_owner, n, location, expected = matches[0]
        # pip records may describe the pre-relocation install scheme before
        # --target moves scripts into bin. Never follow this path on disk.
        allowed_locations = {prefix + script for prefix in (
            "bin/", "../bin/", "../../bin/", "../Scripts/", "../../Scripts/", "Scripts/"
        )}
        if actual_owner != owner or location not in allowed_locations:
            raise ValueError("unexpected launcher ownership or path: " + script)
        exe = bindir / script
        plain(exe)
        if expected != digest(exe):
            raise ValueError("launcher hash or size does not match pip RECORD: " + script)
        record, lines = records[owner]
        plan.append((exe, record, b"".join(lines[:n] + lines[n + 1:])))

    # All preflight checks have passed. Caller must discard a stage if an I/O
    # error interrupts this operation, and never seal or retry it in place.
    for exe, record, remaining in plan:
        record.write_bytes(remaining)
        exe.unlink()
    return len(plan)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("payload", type=Path)
    a = p.parse_args()
    print(f"Removed {normalize(a.payload)} unused launchers and their exact RECORD rows")


if __name__ == "__main__":
    main()
