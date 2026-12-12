"""Native compatibility only. Never targets an existing app or scheduler."""
import datetime as dt
import hashlib
import io
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

HERE = Path(__file__).resolve()
sys.path[:0] = [str(HERE.parents[3]), str(HERE.parents[3] / "tests")]
from qryptpath_tls_r8_lab import certificate

EXPECTED = {
    "R7": (267, "b7147b474e86f19240eabdfe51180ef5f71bd6996d6fdd032cc2b4a2ca2b6213", "QryptPath-UB-Installer-R3/build2/payload.zip"),
    "R8": (270, "85203305de558f5dcbc458531e747d739081d266b4cf0642c89cf1faa9f1b96b", "QryptPath-UB-Installer-R4/build/payload.zip"),
}
PART = re.compile(r"[A-Za-z0-9_. +@-]+\Z", re.ASCII)
MANIFEST_LINE = re.compile(r"([a-f0-9]{64})  (.+)\Z", re.ASCII)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def plain_path(name):
    parts = name.split("/")
    if (len(name) > 220 or any(not PART.fullmatch(p) or p.endswith((".", " ")) or
            re.match(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)", p, re.I)
            for p in parts)):
        raise ValueError("invalid payload path")
    return parts


def checked_unpack(source, stage, release):
    count, expected, _ = EXPECTED[release]
    with source.open("rb") as f:
        blob = f.read(20 * 1024 * 1024 + 1)
    if digest(blob) != expected:
        raise ValueError("payload pin mismatch")
    stage.mkdir()
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        names = z.infolist()
        if len(names) != count + 1 or sum(x.file_size for x in names) > 128 * 1024**2:
            raise ValueError("unexpected ZIP size")
        entries = {}
        folded = set()
        for info in names:
            name = info.filename
            plain_path(name)
            if info.is_dir() or name.casefold() in folded or ((info.external_attr >> 16) & 0o170000) == 0o120000:
                raise ValueError("unexpected ZIP member")
            folded.add(name.casefold())
            entries[name] = info
        manifest = {}
        for line in z.read("SHA256SUMS").decode("ascii").splitlines():
            match = MANIFEST_LINE.fullmatch(line)
            if match is None:
                raise ValueError("malformed manifest")
            sha, name = match.groups()
            plain_path(name)
            if name in manifest:
                raise ValueError("duplicate manifest member")
            manifest[name] = sha
        if len(manifest) != count or set(entries) != set(manifest) | {"SHA256SUMS"}:
            raise ValueError("manifest tree mismatch")
        for name, info in entries.items():
            dest = stage.joinpath(*plain_path(name))
            dest.parent.mkdir(parents=True, exist_ok=True)
            value = z.read(info)
            if name in manifest and digest(value) != manifest[name]:
                raise ValueError("member hash mismatch")
            with dest.open("xb") as f:
                f.write(value)
    verify_tree(stage, manifest)
    return manifest


def verify_tree(app, manifest):
    files = {p.relative_to(app).as_posix() for p in app.rglob("*") if p.is_file()}
    if files != set(manifest) | {"SHA256SUMS"}:
        raise ValueError("unapproved files in payload")
    for name, sha in manifest.items():
        if digest(app.joinpath(*plain_path(name)).read_bytes()) != sha:
            raise ValueError("active tree mismatch")


def protected_state(folder):
    return [(name, digest((folder / name).read_bytes()), (folder / name).stat().st_mtime_ns)
            for name in ("secure-key.dpapi", "inventory-r3.sqlite3")]


def call(root, *args):
    env = os.environ.copy()
    for key in tuple(env):
        if key.upper() in ("PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"):
            del env[key]
    env["PATH"] = str(Path(env["SYSTEMROOT"]) / "System32")
    if shutil.which("python.exe", path=env["PATH"]) is not None:
        raise ValueError("host Python remains in PATH")
    start = time.perf_counter_ns()
    p = subprocess.run([str(root / "runtime" / "python.exe"), "-I", "-B", "-m",
                        "qryptpath.offline_inventory_portable_r1", *args],
                       cwd=root, env=env, capture_output=True, timeout=35,
                       creationflags=subprocess.CREATE_NO_WINDOW)
    elapsed = round((time.perf_counter_ns() - start) / 1_000_000, 3)
    if p.returncode != 0:
        raise RuntimeError("packaged entry refused: code " + str(p.returncode))
    return json.loads(p.stdout), elapsed


def lab_tls_scan(app, root):
    trust = certificate("Synthetic isolated QryptPath R9 lab root", ca=True)
    intermediate = certificate("Synthetic isolated QryptPath R9 lab intermediate", trust, ca=True)
    leaf = certificate("Synthetic isolated QryptPath R9 lab server", intermediate, san="127.0.0.1")
    ca_path = root / "tls-lab-ca.pem"
    chain_path = root / "tls-chain.pem"
    key_path = root / "tls-key.pem"
    ca_path.write_bytes(trust[0].public_bytes(Encoding.PEM))
    chain_path.write_bytes(leaf[0].public_bytes(Encoding.PEM) + intermediate[0].public_bytes(Encoding.PEM))
    key_path.write_bytes(leaf[1].private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    seen, sockets, threads = [], [], []

    def serve(listener, context):
        with listener.accept()[0] as conn:
            conn.settimeout(5)
            with context.wrap_socket(conn, server_side=True) as secure:
                seen.append(secure.version())

    try:
        for ver in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ctx.maximum_version = ver
            ctx.num_tickets = 0
            ctx.load_cert_chain(chain_path, key_path)
            listener = socket.socket()
            sockets.append(listener)
            listener.settimeout(12)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            t = threading.Thread(target=serve, args=(listener, ctx), daemon=True)
            t.start()
            threads.append(t)
        observation = call(app, "--observe-explicit-loopback-lab", *(
            str(s.getsockname()[1]) for s in sockets))
        for t in threads:
            t.join(6)
        if sorted(seen) != ["TLSv1.2", "TLSv1.3"]:
            raise RuntimeError("two real loopback handshakes required")
        return observation
    finally:
        for s in sockets:
            s.close()
        for t in threads:
            t.join(6)
        for file in (ca_path, chain_path, key_path):
            file.unlink()


def main():
    if os.name != "nt" or Path(sys.executable).resolve().name.lower() != "python.exe":
        raise ValueError("Windows laboratory required")
    user = Path.home().resolve(strict=True)
    local = Path(os.environ["LOCALAPPDATA"]).resolve(strict=True)
    if user not in local.parents:
        raise ValueError("unexpected temporary base")
    report = {"utc": dt.datetime.now(dt.timezone.utc).isoformat(), "payloads": EXPECTED,
              "stages": {}, "checks": {}}
    with tempfile.TemporaryDirectory(prefix="QryptPath-R9-Installer-Compatibility-", dir=local) as outer:
        root = Path(outer) / "QryptPath-Installer-R4-Export-Lab"
        root.mkdir()
        app, r7, r8, ledger = (root / x for x in ("app", "code-r7", "code-r8", "app-data"))
        manifests = {release: checked_unpack(user / EXPECTED[release][2], p, release)
                     for release, p in (("R7", r7), ("R8", r8))}
        r7.rename(app)
        verify_tree(app, manifests["R7"])
        c1, ms = call(app, "--collect")
        assert c1["complete"] is True and c1["sequence"] == 1 and c1["count"] > 0
        report["stages"]["r7_collect"] = {**c1, "ms": ms}
        h1 = protected_state(ledger)
        r7_view, _ = call(app)
        assert r7_view["latest_sequence"] == 1 and protected_state(ledger) == h1
        app.rename(r7)
        r8.rename(app)
        verify_tree(app, manifests["R8"])
        assert protected_state(ledger) == h1
        r8_view, ms = call(app)
        assert r8_view["latest_sequence"] == 1 and r8_view["unique"] == r7_view["unique"]
        assert protected_state(ledger) == h1
        report["stages"]["r8_reads_r7"] = {"sequence": 1, "unique": r8_view["unique"], "ms": ms}
        c2, ms = lab_tls_scan(app, root)
        assert c2["complete"] is True and c2["sequence"] == 2 and c2["count"] > 0
        assert not (root / "scheduler-owner.json").exists()
        h2 = protected_state(ledger)
        assert h2[0] == h1[0] and h2[1] != h1[1]
        r8_tls, _ = call(app)
        assert r8_tls["latest_sequence"] == 2
        observations = r8_tls["tls_loopback_verified"]
        assert sorted(x["protocol"] for x in observations) == ["TLSv1.2", "TLSv1.3"]
        assert all(x["verified_chain_length"] == 3 for x in observations)
        assert protected_state(ledger) == h2
        report["stages"]["r8_write"] = {**c2, "tls": observations, "ms": ms}
        app.rename(r8)
        r7.rename(app)
        verify_tree(app, manifests["R7"])
        assert protected_state(ledger) == h2
        after, ms = call(app)
        assert after["latest_sequence"] == 2 and after["unique"] == r8_tls["unique"]
        assert "tls_loopback_verified" not in after
        assert after["history"] == r8_tls["history"]
        assert protected_state(ledger) == h2
        report["stages"]["r7_reads_r8"] = {"sequence": 2, "unique": after["unique"], "ms": ms,
                                          "older_view_tls_visible": False}
        app.rename(r7)
        r8.rename(app)
        verify_tree(app, manifests["R8"])
        recovered, ms = call(app)
        assert recovered["latest_sequence"] == 2 and recovered["tls_loopback_verified"] == observations
        assert protected_state(ledger) == h2
        report["stages"]["r8_reopened_after_rollback"] = {"sequence": 2, "tls_retained": True, "ms": ms}
        # Negative compatibility control on a *different* disposable branch.
        # CurrentUser DPAPI is intentionally the same; the original ledger remains untouched.
        clone = Path(outer) / "disposable-older-writer"
        clone.mkdir()
        clone_app = shutil.copytree(r7, clone / "app")
        clone_ledger = shutil.copytree(ledger, clone / "app-data")
        verify_tree(clone_app, manifests["R7"])
        assert protected_state(clone_ledger) == h2
        older_write, ms = call(clone_app, "--collect")
        assert older_write["sequence"] == 3 and older_write["complete"] is True
        clone_app.rename(clone / "former-r7-code")
        shutil.copytree(app, clone_app)
        verify_tree(clone_app, manifests["R8"])
        clone_view, _ = call(clone_app)
        assert clone_view["latest_sequence"] == 3
        assert "tls_loopback_verified" not in clone_view
        assert protected_state(ledger) == h2
        report["stages"]["older_write_negative_control"] = {
            "sequence": 3, "r8_head_tls_visible_after_older_write": False,
            "original_ledger_unchanged": True, "ms": ms,
            "decision": "BLOCK_WRITE_CAPABLE_ROLLBACK"}
        report["checks"] = {"read_only_switches_preserved_ledger_and_dpapi_bytes_and_mtime": True,
                            "isolated_native_entrypoint": True, "system_schedule_changes": False,
                            "older_version_write_tested_on_disposable_clone": True, "product_installer_executed": False}
    assert not Path(outer).exists()
    report["disposable_lab_removed"] = True
    print(json.dumps(report, ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
