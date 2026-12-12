"""Explicit, read-only OpenSSH public-key inventory for a controlled lab directory."""
import argparse
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization

SCHEMA = "qryptpath-ssh-public-lab-r9"
ALGORITHMS = {
    b"ssh-ed25519": 256, b"ssh-rsa": None, b"ecdsa-sha2-nistp256": 256,
    b"ecdsa-sha2-nistp384": 384, b"ecdsa-sha2-nistp521": 521,
}
LIMIT = 16384
NAME = re.compile(r"[A-Za-z0-9_-]{1,64}\.pub\Z", re.ASCII)


def _guard(meta, *, directory=False):
    correct = stat.S_ISDIR(meta.st_mode) if directory else stat.S_ISREG(meta.st_mode)
    if not correct or getattr(meta, "st_file_attributes", 0) & 0x400:
        raise ValueError("unexpected file type")


def _read_public_file(root, name):
    path = root / name
    before = path.lstat()
    _guard(before)
    if not (before.st_nlink == 1 and 0 < before.st_size <= LIMIT):
        raise ValueError("unexpected input size or links")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb", buffering=0) as opened:
        current = os.fstat(opened.fileno())
        _guard(current)
        if (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns, current.st_nlink) != (
            before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, 1
        ):
            raise ValueError("input changed")
        prefix = opened.read(8)
        if not prefix.startswith((b"ssh-", b"ecdsa-")):
            raise ValueError("not an OpenSSH public-key record")
        raw = prefix + opened.read(LIMIT + 1 - len(prefix))
        after = os.fstat(opened.fileno())
        if len(raw) != current.st_size or after.st_mtime_ns != current.st_mtime_ns:
            raise ValueError("input changed")
        return raw


def _key(raw):
    if len(raw) > LIMIT or b"\x00" in raw:
        raise ValueError("invalid public-key record")
    line = raw.removesuffix(b"\n").removesuffix(b"\r")
    if b"\n" in line or b"\r" in line:
        raise ValueError("expected one public-key line")
    fields = line.split(maxsplit=2)
    if len(fields) < 2 or fields[0] not in ALGORITHMS:
        raise ValueError("unsupported public-key type")
    alg, encoded = fields[:2]
    blob = base64.b64decode(encoded, validate=True)
    record = alg + b" " + encoded
    key = serialization.load_ssh_public_key(record)
    if key.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH) != record:
        raise ValueError("noncanonical key")
    bits = ALGORITHMS[alg] or key.key_size
    fingerprint = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return {"algorithm": alg.decode("ascii"), "bits": bits, "fingerprint_sha256": "SHA256:" + fingerprint}


def observe_public_files(lab_directory, names, *, authorized=False):
    """No defaults, recursion, secure-store changes, connections or key comments."""
    def refused(reason):
        return {"schema": SCHEMA, "state": "refused", "reason": reason}

    if authorized is not True:
        return refused("not_authorized")
    if (type(names) not in (list, tuple) or not 1 <= len(names) <= 16
        or any(type(n) is not str or not NAME.fullmatch(n) or getattr(os.path, "isreserved", lambda _: False)(n) for n in names)):
        return refused("invalid_public_file_names")
    try:
        given = Path(lab_directory)
        root = given.resolve(strict=True)
        if not given.is_absolute() or root != given or not root.name.startswith("QryptPath-SSH-Lab-"):
            return refused("invalid_lab_directory")
        for directory in (root, *root.parents):
            _guard(directory.lstat(), directory=True)
        keys = {}
        for name in names:
            key = _key(_read_public_file(root, name))
            keys[key["fingerprint_sha256"]] = key
    except (OSError, TypeError, ValueError, RuntimeError, UnsupportedAlgorithm, binascii.Error):
        return refused("unreadable_or_invalid_public_material")
    return {"schema": SCHEMA, "state": "observed", "keys": list(keys.values()),
            "duplicates": len(names) - len(keys)}


def main(argv=None):
    p = argparse.ArgumentParser(description="Observe only explicitly named SSH public keys in a lab directory")
    p.add_argument("--authorized-lab", action="store_true")
    p.add_argument("lab_directory")
    p.add_argument("names", nargs="+")
    args = p.parse_args(argv)
    result = observe_public_files(args.lab_directory, args.names, authorized=args.authorized_lab)
    print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
    return 0 if result["state"] == "observed" else 4


if __name__ == "__main__":
    raise SystemExit(main())
