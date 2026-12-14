"""Check the internal assembly against its own manifest and CycloneDX file hashes.

This validates archive integrity and agreement, not origin, external signature, or
CycloneDX conformance. Use a separately trusted SHA-256 or signature and a schema
validator as appropriate. The input is an archive from our own trusted build.
"""
import argparse
from pathlib import Path
import zipfile

from .assemble_internal_consol04 import digest
import json


def verify(source):
    with zipfile.ZipFile(source) as bundle:
        if bundle.testzip() is not None:
            raise ValueError("archive CRC mismatch")
        names = bundle.namelist()
        if len(set(names)) != len(names):
            raise ValueError("duplicate archive members")
        manifest = json.loads(bundle.read("assembly/source-manifest.json"))
        cdx = json.loads(bundle.read("assembly/sbom.cdx.json"))
        expected = manifest["sources"]
        files = sorted(set(names) - {"assembly/source-manifest.json", "assembly/sbom.cdx.json"})
        actual = [{"path": name, "size": bundle.getinfo(name).file_size,
                   "sha256": digest(bundle.read(name))}
                  for name in files]
        if actual != expected:
            raise ValueError("archive and source manifest differ")
        cdx_expected = [(entry["path"], entry["sha256"]) for entry in expected]
        cdx_actual = [(entry["name"], entry["hashes"][0]["content"])
                      for entry in cdx["metadata"]["component"]["components"]]
        if cdx_actual != cdx_expected:
            raise ValueError("SBOM and source manifest differ")
        return len(files)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    print(f"CRC, manifest and SBOM hashes agree for {verify(args.archive)} files")


if __name__ == "__main__":
    main()
