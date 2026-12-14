'''Exclude the exact unused DarkGarden payload before sealing Desktop 0.8 review.'''
import argparse
import csv
import hashlib
from pathlib import Path

from normalize_vendor_consol07 import digest, plain


ALLOWLIST = {
    'DarkGarden-changelog.txt': 'dbb09ff331d1597125f754d9426bb8cef78fb956397790de44269db8c0a9e54d',
    'DarkGarden-copying-gpl.txt': '1b2a567f289f66a143c56353e7b3d4fa5862514a5e3c5cfdf8b02ee5e5aaa953',
    'DarkGarden-copying.txt': '3cd1020510efa7f6b3166a5a2740f92bd664a695ea179e0bda442e74cd0ef3a4',
    'DarkGarden-readme.txt': 'b327963fcf0d88333d293751dd0b113c8c02f35d61440f578a14681a8ea734a0',
    'DarkGarden.sfd': '7ff67c9eda02fc751f5ca04394109c38b2d723e105506e58141fc9363662d6ba',
    'DarkGardenMK.afm': '932bb1acc08358d87f326e891b78cde9e7ef60bfd4fb749cfb48ab9e2a2fe6eb',
    'DarkGardenMK.pfb': '3633d5aed5c0fc3ec9302ee6995d0bb87a2926793ede5bb654287d9cb896ec95',
}
WHEEL_OWNER = "reportlab-4.4.9.dist-info"
FONT_PATH = "reportlab/fonts/"


def omit(payload: Path) -> int:
    # Run on a fresh, private build tree. Discard it on any error.
    payload = payload.absolute()
    for part in [*reversed(payload.parents), payload]:
        plain(part, directory=True)
    seal = payload / "payload-sha256.json"
    if seal.exists() or seal.is_symlink():
        raise ValueError("payload already sealed")
    vendor = payload / "vendor"
    fonts = vendor / FONT_PATH
    owner = vendor / WHEEL_OWNER
    for part in (vendor, vendor / "reportlab", fonts, owner):
        plain(part, directory=True)
    paths = {p.name: p for p in fonts.iterdir()
             if p.name.casefold().startswith("darkgarden")}
    if paths.keys() != ALLOWLIST.keys():
        raise ValueError("unexpected DarkGarden family: cannot infer omission from glob")
    matches = {name.casefold(): [] for name in ALLOWLIST}
    remove_lines = set()
    for distribution in vendor.iterdir():
        if not distribution.name.casefold().endswith(".dist-info"):
            continue
        plain(distribution, directory=True)
        record = distribution / "RECORD"
        plain(record)
        lines = record.read_bytes().splitlines(keepends=True)
        if distribution == owner:
            owner_lines = lines
        for i, line in enumerate(lines):
            row = next(csv.reader([line.decode("utf-8")], strict=True), [])
            if len(row) != 3 or not row[0]:
                raise ValueError("invalid RECORD row")
            path, h, size = row
            name = path.replace("\\", "/").split("/")[-1].casefold()
            if name in matches:
                matches[name].append((distribution, path, h, size))
                if distribution == owner:
                    remove_lines.add(i)
    for name, path in paths.items():
        plain(path)
        if hashlib.sha256(path.read_bytes()).hexdigest() != ALLOWLIST[name]:
            raise ValueError("unexpected pinned font payload bytes")
        h, size = digest(path)
        if matches[name.casefold()] != [(owner, FONT_PATH + name, h, size)]:
            raise ValueError("unexpected font provenance, RECORD hash or ownership")
    # Preserve all untouched lines and bytes. No broad cleanup, no retry
    # after a partial write: caller must discard a damaged build stage.
    (owner / "RECORD").write_bytes(b"".join(
        line for i, line in enumerate(owner_lines) if i not in remove_lines))
    for path in paths.values():
        path.unlink()
    return len(paths)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("payload", type=Path)
    print(f"DarkGarden files omitted: {omit(parser.parse_args().payload)}")
