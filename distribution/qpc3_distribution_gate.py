"""Offline Windows CI wheel admission inventory; never asserts release admission."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
from zipfile import ZipFile
from email.parser import BytesParser

MAX_BYTES = 64 * 1024 * 1024
MAX_UNPACKED = 256 * 1024 * 1024
ID = re.compile(r"[a-zA-Z0-9_.-]+\.whl\Z")
SHA = re.compile(r"[a-f0-9]{64}\Z")

def normalized(value):
    return re.sub(r"[-_.]+", "-", value).lower()

def inspect(root, pin):
    name, digest = pin["file"], pin["sha256"]
    if not ID.fullmatch(name) or not SHA.fullmatch(digest):
        raise ValueError("invalid wheel pin")
    p = root / name
    if not p.is_file() or p.is_symlink() or not 0 < p.stat().st_size <= MAX_BYTES:
        raise ValueError("wheel absent, linked or beyond size limit: " + name)
    with p.open("rb") as handle:
        actual = hashlib.file_digest(handle, "sha256").hexdigest()
        if actual != digest:
            raise ValueError("wheel digest mismatch: " + name)
        handle.seek(0)
        with ZipFile(handle) as z:
            rows = z.infolist()
            if len(rows) > 15000 or sum(row.file_size for row in rows) > MAX_UNPACKED:
                raise ValueError("wheel expansion exceeds limit")
            seen = set()
            for row in rows:
                s = row.filename
                if (PurePosixPath(s).is_absolute() or set(s.rstrip("/").split("/")) & {"", ".", ".."}
                    or "\\" in s or ":" in s or s.casefold() in seen or stat.S_ISLNK(row.external_attr >> 16)):
                    raise ValueError("unsafe or duplicate wheel member")
                seen.add(s.casefold())
            if z.testzip() is not None:
                raise ValueError("wheel CRC mismatch")
            ids = [r for r in rows if r.filename.endswith(".dist-info/METADATA")
                   and r.filename.count("/") == 1]
            if len(ids) != 1 or ids[0].file_size > 1024*1024:
                raise ValueError("wheel metadata missing or ambiguous")
            metadata = BytesParser().parsebytes(z.read(ids[0]))
            if normalized(metadata.get("Name", "")) != normalized(pin["name"]) or metadata["Version"] != pin["version"]:
                raise ValueError("wheel metadata identity mismatch")
            notices, native = [], []
            for row in rows:
                tail = row.filename.rsplit("/", 1)[-1]
                if row.is_dir():
                    continue
                if tail.lower().endswith((".dll",".pyd",".exe")):
                    target = native
                elif re.match(r"(?i)^(LICENSE|COPYING|NOTICE|COPYRIGHT)(?:[._ -]|$)", tail):
                    target = notices
                else:
                    continue
                with z.open(row) as entry:
                    target.append(dict(member=row.filename, sha256=hashlib.file_digest(entry,"sha256").hexdigest(), bytes=row.file_size))
    return dict(name=pin["name"],version=pin["version"],scope=pin["scope"],wheel=name,
                sha256=actual, licenseExpression=metadata["License-Expression"],
                declaredLicenseFiles=sorted(metadata.get_all("License-File",[])),
                requiresDist=sorted(metadata.get_all("Requires-Dist",[])),
                nativeBinaryMembers=sorted(native,key=lambda x:x["member"]),
                noticeMembers=sorted(notices,key=lambda x:x["member"]))

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--lock",type=Path,required=True)
    cli.add_argument("--wheelhouse",type=Path,required=True)
    args=cli.parse_args()
    lock=json.loads(args.lock.read_bytes())
    if lock["schema"]!="qryptpath.review-inputs-v1" or not re.fullmatch(r"[a-f0-9]{40}",lock["baseline"]):
        cli.exit(2,"unsupported review lock\n")
    try:
        root=args.wheelhouse.resolve(strict=True)
        if not root.is_dir():
            raise ValueError("wheelhouse must be a directory")
        rows=[inspect(root,p) for p in lock["wheels"]]
    except (OSError, ValueError, KeyError) as e:
        cli.exit(2, str(e)+"\n")
    print(json.dumps(dict(format="qryptpath-wheel-inventory-v1",baseline=lock["baseline"],
                     manifestScope="REVIEW_WHEELS_ONLY",releaseAdmitted=False,components=rows),
                     ensure_ascii=True,indent=2,sort_keys=True))

if __name__=="__main__":
    main()
