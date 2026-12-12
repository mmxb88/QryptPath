"""Real Windows SSH public-key cross-check; private fixtures exist only in memory."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from qryptpath.offline_ssh_public_r9 import observe_public_files, main


def check(value, message):
    if not value:
        raise AssertionError(message)


def run(keygen):
    with tempfile.TemporaryDirectory(prefix="QryptPath-SSH-Lab-") as tmp:
        root = Path(tmp).resolve(strict=True)
        keys = [
            ("a.pub", ed25519.Ed25519PrivateKey.generate().public_key()),
            ("b.pub", ec.generate_private_key(ec.SECP256R1()).public_key()),
            ("c.pub", rsa.generate_private_key(65537, 2048).public_key()),
        ]
        for name, pub in keys:
            (root / name).write_bytes(pub.public_bytes(
                serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
            ) + b" synthetic-test-comment\n")
        paths = [name for name, _ in keys]
        (root / "duplicate.pub").write_bytes((root / paths[0]).read_bytes())
        observed = observe_public_files(root, paths + ["duplicate.pub"], authorized=True)
        check(observed["state"] == "observed" and observed["duplicates"] == 1, "observed count")
        for name, result, label in zip(paths, observed["keys"], ("ED25519", "ECDSA", "RSA"), strict=True):
            r = subprocess.run([keygen, "-l", "-E", "sha256", "-f", str(root / name)],
                               capture_output=True, text=True, timeout=5)
            check(r.returncode == 0, "native tool exit")
            pieces = r.stdout.split()
            check((int(pieces[0]), pieces[1], pieces[-1]) == (
                result["bits"], result["fingerprint_sha256"], f"({label})"), "native tool discrepancy")
        check("synthetic-test-comment" not in json.dumps(observed), "comment leaked")
        check(all(name not in json.dumps(observed) for name in paths), "file name leaked")
        with patch("os.open", side_effect=AssertionError("unexpected filesystem open")):
            check(observe_public_files(root, paths)["reason"] == "not_authorized", "scope")
            for name in ("../a.pub", "C:/a.pub", "a.pem"):
                check(observe_public_files(root, [name], authorized=True)["state"] == "refused", "path escape")
        (root / "mixed.pub").write_bytes((root / paths[0]).read_bytes() + (root / paths[1]).read_bytes())
        (root / "bad.pub").write_bytes(b"ssh-ed25519 -----")
        (root / "wrong_type.pub").write_bytes((root / paths[0]).read_bytes().replace(b"ssh-ed25519", b"ssh-rsa", 1))
        (root / "wrong_prefix.pub").write_bytes(b"-----BEGIN NONKEY TEST-----")
        (root / "size.pub").write_bytes(b" " * 16385)
        (root / "empty.pub").touch()
        os.link(root / "a.pub", root / "linked.pub")
        for name in ("mixed.pub", "bad.pub", "wrong_type.pub", "wrong_prefix.pub",
                     "size.pub", "empty.pub", "linked.pub", "missing.pub"):
            check(observe_public_files(root, [name], authorized=True)["state"] == "refused", "rejected " + name)
        check(observe_public_files(root, [paths[1], "missing.pub"], authorized=True).get("keys") is None,
              "partial collection not published")
        check(main(["--authorized-lab", str(root), paths[1], paths[2]]) == 0, "CLI exit")
        print(json.dumps({"independent_fingerprint_length_algorithm_matches": 3,
                          "duplicate_removed": observed["duplicates"], "refusal_cases": 13,
                          "no_private_fixture_written": True, "matches": observed["keys"]}))


if __name__ == "__main__":
    run(sys.argv[1])
