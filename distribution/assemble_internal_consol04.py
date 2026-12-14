"""Assemble a deterministic internal review ZIP; never builds an installer."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import zipfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def source_file(root, entry):
    rel = PurePosixPath(entry)
    if (rel.is_absolute() or rel.as_posix() != entry
            or len(rel.parts) < 2 or rel.parts[0] not in {"qryptpath", "distribution"}
            or any(not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", part)
                   or part.endswith(".") for part in rel.parts)
            or rel.suffix != ".py"):
        raise ValueError(f"not an eligible source path: {entry!r}")
    path = root
    for part in rel.parts:
        path = path / part
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise ValueError(f"source symlink forbidden: {entry!r}")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"source is not a regular file: {entry!r}")
    return path


def assemble(root, entries, output, base_commit):
    if not re.fullmatch(r"[0-9a-f]{40}", base_commit):
        raise ValueError("base commit must be an exact lowercase Git commit identifier")
    if not entries or len({entry.casefold() for entry in entries}) != len(entries):
        raise ValueError("source list is empty or contains path collisions")
    root = root.resolve(strict=True)
    contents = {}
    files = []
    for entry in sorted(entries):
        data = source_file(root, entry).read_bytes()
        contents[entry] = data
        files.append({"path": entry, "sha256": digest(data), "size": len(data)})
    manifest = {"schema": "qryptpath-internal-source-1", "scope": "selected source files only",
                "base_git_commit": base_commit, "candidate_git_commit": None, "sources": files}
    # The base revision identifies ancestry, not the bytes of uncommitted sources.
    manifest_bytes = json_bytes(manifest)
    app_ref = "qryptpath-source@" + digest(manifest_bytes)
    components = [
        {"type": "file", "bom-ref": "file:" + row["path"], "name": row["path"],
         "hashes": [{"alg": "SHA-256", "content": row["sha256"]}]}
        for row in files
    ]
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "name": "QryptPath internal source review",
                                       "bom-ref": app_ref, "version": digest(manifest_bytes),
                                       "components": components}},
            # Files are constituents, not a claim about runtime imports.
            "compositions": [{"aggregate": "incomplete", "assemblies": [app_ref],
                              "dependencies": [app_ref]}]}
    contents["assembly/source-manifest.json"] = manifest_bytes
    contents["assembly/sbom.cdx.json"] = json_bytes(sbom)
    # Stored ZIP avoids platform/zlib differences. Exclusive creation preserves existing artifacts.
    with output.open("xb") as stream:
        with zipfile.ZipFile(stream, "w") as archive:
            for entry, data in sorted(contents.items()):
                info = zipfile.ZipInfo(entry, date_time=(1980, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.external_attr = (stat.S_IFREG | 0o644) << 16
                archive.writestr(info, data)
    return manifest, sbom


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--source-list", type=Path, required=True, help="JSON array of audited source paths")
    parser.add_argument("--base-commit", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    entries = json.loads(args.source_list.read_text(encoding="utf-8"))
    if not isinstance(entries, list) or not all(isinstance(entry, str) for entry in entries):
        parser.error("source list must be an array of paths")
    manifest, _ = assemble(args.root, entries, args.output, args.base_commit)
    print(json.dumps({"path": str(args.output), "sources": len(manifest["sources"]),
                      "sha256": digest(args.output.read_bytes())}, sort_keys=True))


if __name__ == "__main__":
    main()
