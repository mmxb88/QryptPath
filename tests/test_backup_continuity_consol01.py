"""Actual process termination after SQLCipher staging, before NTFS publication.

Synthetic indexes and disposable runner only. No test hook in the product.
"""
import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import queue
import secrets
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from qryptpath.desktop_review_04 import Grant
from qryptpath.desktop_windows_review_05 import WindowsRevocableReview
from qryptpath.offline_observation_register import encode
from qryptpath.quality_cipher_index_04 import wrap_dpapi
from qryptpath.quality_windows_index_05 import WindowsEncryptedQualityIndex, create_windows_private_root
from qryptpath.scan_history_ux04 import _ALL, SCHEMA
from qryptpath.windows_recovery_ux05 import backup

TENANT = "consol01-disposable"
SOURCE_ID = "consol01-test-source-marker"
TARGET = "backup.qpi"
BARRIER = b"CONSOL01_READY_BEFORE_RENAME\n"


def _review(index):
    grant = Grant(TENANT, "admin", "consol01-test-admission")
    return WindowsRevocableReview(index, lambda: grant), grant


def _key():
    return wrap_dpapi(secrets.token_bytes(32), TENANT, authorized=True)


def _open(path, key, create=False):
    return WindowsEncryptedQualityIndex(path, TENANT, wrapped_key=key,
                                        authorized=True, create=create)


def _worker(root):
    # Only DPAPI-wrapped disposable keys travel down a private pipe; never
    # include secrets in the process arguments, environment, output or report.
    from test_windows_quality_index05 import set_runner_private_token_owner
    set_runner_private_token_owner()
    from sqlcipher3 import _sqlite3
    from hashlib import file_digest
    native=Path(_sqlite3.__file__).resolve()
    expected=os.environ.get("Q09_PINNED_PYD_SHA256","")
    expected_root=os.environ.get("Q09_PINNED_WHEEL_ROOT","")
    with native.open("rb") as fp:
        actual=file_digest(fp,"sha256").hexdigest()
    if not expected_root or native.parent.parent != Path(expected_root).resolve() or actual!=expected:
        raise RuntimeError("pinned wheel not inherited")
    print("C09_CHILD_NATIVE_SHA256="+actual,file=sys.stderr,flush=True)
    raw = sys.stdin.buffer.read(32769)
    if len(raw) > 32768:
        raise ValueError("worker arguments exceed test bound")
    args = json.loads(raw)
    active_key = base64.b64decode(args["active"], validate=True)
    backup_key = base64.b64decode(args["backup"], validate=True)
    parent_never_signals = threading.Event()

    def stop_at_real_boundary(src, dst):
        src, dst = Path(src), Path(dst)
        assert dst == root / TARGET and src.name == "payload.qpi"
        assert src.parent.parent == root and src.parent.name.startswith("ux05-")
        assert src.is_file() and not dst.exists()
        sys.stdout.buffer.write(BARRIER)
        sys.stdout.buffer.flush()
        # True termination comes from the parent; never perform the rename.
        parent_never_signals.wait(35)
        raise RuntimeError("parent did not terminate the fixture worker")

    with _open(root / "active.qpi", active_key) as index:
        review, grant = _review(index)
        with patch("qryptpath.windows_recovery_ux05.os.rename", side_effect=stop_at_real_boundary):
            backup(review, grant, TARGET, wrapped_key=backup_key, consent=True)


@unittest.skipUnless(os.name == "nt" and os.environ.get("QRYPTPATH_CONSOL01_EPHEMERAL_WINDOWS") == "yes",
                     "requires consented disposable native Windows, SQLCipher, NTFS and DPAPI")
class NativeConsolidationContinuity(unittest.TestCase):
    def test_terminated_before_rename_never_publishes_or_implicitly_promotes(self):
        from test_windows_quality_index05 import set_runner_private_token_owner
        set_runner_private_token_owner()
        active_key, backup_key = _key(), _key()
        raw = encode(dict(schema="qryptpath-public-certificates-1", total=1, rows=[dict(
            sha256="b"*64, public_key_oid="1.2.840.113549.1.1.1",
            signature_oid="1.2.840.113549.1.1.11")]))
        marker = sha256(raw).hexdigest()
        with tempfile.TemporaryDirectory(prefix="qryptpath-consol01-") as folder:
            root = create_windows_private_root(Path(folder) / "Private", authorized=True)
            with _open(root / "active.qpi", active_key, create=True) as index:
                review, grant = _review(index)
                review.initialize_scan_history(grant, consent=True)
                self.assertEqual(1, index.add_source(SOURCE_ID, "fixture-machine", raw,
                                                      tenant=TENANT, authorized=True))
                coverage = [dict(kind=k, scope=s, status="observed", count=5) for k,s in _ALL]
                before = review.save_scan_summary(grant, {"schema": SCHEMA, "coverage": coverage},
                                                  consent=True)
            args = json.dumps(dict(active=base64.b64encode(active_key).decode("ascii"),
                                   backup=base64.b64encode(backup_key).decode("ascii"))).encode("ascii")
            file = Path(__file__).resolve()
            repo = file.parents[1]
            root_pin = os.environ.get("Q09_PINNED_WHEEL_ROOT", "")
            expected = os.environ.get("Q09_PINNED_PYD_SHA256", "")
            from sqlcipher3 import _sqlite3
            actual = Path(_sqlite3.__file__).resolve()
            with actual.open("rb") as fp:
                from hashlib import file_digest
                native_sha=file_digest(fp,"sha256").hexdigest()
            if root_pin:
                self.assertEqual(actual.parent.parent, Path(root_pin).resolve())
            else:
                root_pin=str(actual.parent.parent)
            if expected:
                self.assertEqual(native_sha, expected)
            else:
                expected=native_sha
            env = dict(os.environ, PYTHONNOUSERSITE="1",
                       Q09_PINNED_WHEEL_ROOT=root_pin,Q09_PINNED_PYD_SHA256=expected,
                       PYTHONPATH=os.pathsep.join((root_pin,str(repo),str(file.parent))))
            events = queue.Queue()
            with subprocess.Popen([sys.executable, str(file), "--fixture-worker", str(root)],
                                  cwd=repo, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as child:
                try:
                    assert child.stdin is not None and child.stdout is not None
                    child.stdin.write(args)
                    child.stdin.close()
                    watcher = threading.Thread(target=lambda: events.put(child.stdout.readline(128)),
                                               daemon=True)
                    watcher.start()
                    try:
                        reached = events.get(timeout=25)
                    except queue.Empty:
                        self.fail("worker did not reach staged-before-rename boundary; not qualified")
                    if not reached:
                        self.assertIsNotNone(child.stderr)
                        code=child.wait(timeout=5)
                        summary=child.stderr.read(256)
                        import re
                        safe=re.search(rb"C09_WORKER_FAILURE:([A-Za-z0-9_]{1,40})",summary)
                        self.fail(f"worker quit before NTFS barrier: exit={code} "
                                  f"category={safe[1].decode('ascii') if safe else 'unclassified'}")
                    self.assertEqual(reached.replace(b"\r\n",b"\n"), BARRIER)
                    self.assertIsNone(child.poll())
                    self.assertFalse((root / TARGET).exists())
                    child.kill()  # TerminateProcess on Windows, not a Python exception.
                    self.assertNotEqual(child.wait(timeout=10), 0)
                    watcher.join(3)
                    self.assertFalse(watcher.is_alive())
                    self.assertIsNotNone(child.stderr)
                    summary=child.stderr.read(256)
                    self.assertIn(("C09_CHILD_NATIVE_SHA256="+expected).encode("ascii"),summary)
                    print("C09_PARENT_CHILD_SQLCIPHER_MATCH "+expected,flush=True)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=10)
            self.assertFalse((root / TARGET).exists())
            stages = list(root.glob("ux05-*"))
            self.assertEqual(len(stages), 1)
            candidate = stages[0] / "payload.qpi"
            self.assertTrue(candidate.is_file())
            for suffix in ("-wal", "-shm", "-journal"):
                self.assertFalse(Path(str(candidate)+suffix).exists())
            with candidate.open("rb") as data:
                self.assertNotEqual(data.read(16), b"SQLite format 3\x00")
            with _open(candidate, backup_key) as orphan:
                self.assertTrue(orphan.verify_integrity())
                self.assertEqual(orphan.source_bytes(marker, authorized=True), raw)
                orphan_review, orphan_grant = _review(orphan)
                self.assertEqual(before, orphan_review.scan_summary_history(orphan_grant))
            with _open(root / "active.qpi", active_key) as index:
                self.assertTrue(index.verify_integrity())
                review, grant = _review(index)
                self.assertEqual(before, review.scan_summary_history(grant))
                self.assertEqual(index.source_bytes(marker, authorized=True), raw)
                retry = backup(review, grant, TARGET, wrapped_key=backup_key, consent=True)
            self.assertFalse(retry["index_switched"])
            self.assertTrue((root / TARGET).is_file())
            self.assertEqual(list(root.glob("ux05-*")), stages)
            with _open(root / TARGET, backup_key) as confirmed:
                self.assertTrue(confirmed.verify_integrity())
                self.assertEqual(confirmed.source_bytes(marker, authorized=True), raw)
        print("CONSOL01_NATIVE forced_process_exit=1 stage_retained=1 target_unpublished=1"
              " source_intact=1 explicit_retry=1 no_active_switch=1", flush=True)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--fixture-worker":
        if os.name != "nt" or os.environ.get("QRYPTPATH_CONSOL01_EPHEMERAL_WINDOWS") != "yes":
            raise SystemExit("disposable native Windows consent flag required")
        # argv and error detail are not echoed. No credentials appear in the proof.
        try:
            _worker(Path(sys.argv[2]))
        except Exception as exc:
            sys.stderr.write("C09_WORKER_FAILURE:"+type(exc).__name__+"\n")
            raise SystemExit(71) from None
    else:
        unittest.main()
