"""Hosted native Windows SQLCipher, NTFS and DPAPI; isolated temporary workspace."""
from contextlib import closing
from dataclasses import asdict, replace
from pathlib import Path
import errno
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from qryptpath.continuity_consol03 import Generation, _connect, _rows_hash
from qryptpath.desktop_review_04 import Grant
from qryptpath.desktop_windows_review_05 import WindowsRevocableReview
from qryptpath.offline_observation_register import encode
from qryptpath.quality_cipher_index_04 import unwrap_dpapi, wrap_dpapi
from qryptpath.quality_windows_index_05 import WindowsEncryptedQualityIndex, create_windows_private_root
from qryptpath.windows_rotation_consol04 import (
    _manifest, inspect_windows_generation, stage_windows_generation,
)
from test_scan_history_ux04 import scan

ENABLED = os.name == "nt" and os.environ.get("QRYPTPATH_CONSOL04_EPHEMERAL_WINDOWS") == "yes"
TENANT = "consol04-test"
MARK = "consol04-test-dependency-confidential"
GRANT = Grant(TENANT, "admin", "stage")


def _normalize_owner():
    from test_windows_quality_index05 import set_runner_private_token_owner
    set_runner_private_token_owner()


def _open(path, key, *, create=False):
    return WindowsEncryptedQualityIndex(path, TENANT, wrapped_key=key,
                                       authorized=True, create=create)


def _crash_worker():
    if not ENABLED:
        raise SystemExit("requires disposable Windows qualification")
    _normalize_owner()
    req = json.load(sys.stdin)
    with _open(Path(req["path"]), bytes.fromhex(req["wrapped"])) as index:
        review = WindowsRevocableReview(index, lambda: GRANT)
        def kill(phase, candidate):
            if phase == req["phase"]:
                print(json.dumps(asdict(candidate)), flush=True)
                os._exit(79)
        stage_windows_generation(review, GRANT, Generation(**req["previous"]),
                                 consent=True, _fault=kill)
    raise SystemExit("expected the worker to terminate at the requested frontier")


@unittest.skipUnless(ENABLED, "explicit disposable Windows runner only")
class WindowsRotationConsol04(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _normalize_owner()

    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = create_windows_private_root(Path(td.name)/"private", authorized=True)
        self.path = self.root/"active.qpi"
        self.dst = self.root/"candidate-g2"
        self.key = wrap_dpapi(secrets.token_bytes(32), TENANT, authorized=True)
        self.scope = [GRANT]
        with _open(self.path, self.key, create=True) as db:
            adapter = self.review(db)
            adapter.initialize_scan_history(GRANT, consent=True)
            for number in range(2):
                adapter.save_scan_summary(GRANT, scan(number), consent=True)
            row = dict(sha256="a"*64, public_key_oid="1.2.840.113549.1.1.1",
                       signature_oid="1.2.840.113549.1.1.11")
            fixture = encode(dict(schema="qryptpath-public-certificates-1", total=1, rows=[row]))
            self.assertEqual(db.add_source("evidence", "host", fixture, tenant=TENANT, authorized=True), 1)
            # A dependency links an actual observation to opaque evidence bytes.
            db.db.execute("CREATE TABLE dependency(oid INTEGER REFERENCES observation(oid), proof BLOB)")
            db.db.execute("INSERT INTO dependency VALUES((SELECT oid FROM observation LIMIT 1), ?)",
                          (MARK.encode(),))
            db.db.commit()
            self.rows = _rows_hash(db.db)
        self.previous = Generation(TENANT, 1, "0"*64,
                                   hashlib.sha256(self.path.read_bytes()).hexdigest(), 2)

    def review(self, db):
        return WindowsRevocableReview(db, lambda: self.scope[0])

    def assert_source(self):
        with _open(self.path, self.key) as index:
            self.assertEqual(_rows_hash(index.db), self.rows)
            self.assertEqual(index.db.execute("PRAGMA user_version").fetchone()[0], self.previous.schema)
        self.assertEqual(hashlib.sha256(self.path.read_bytes()).hexdigest(), self.previous.payload_sha256)

    def assert_candidate(self, result):
        self.assertEqual(result.predecessor_sha256, self.previous.payload_sha256)
        key_blob = (self.dst/"key.dpapi").read_bytes()
        candidate_key = unwrap_dpapi(key_blob, TENANT, authorized=True)
        self.assertNotEqual(candidate_key, unwrap_dpapi(self.key, TENANT, authorized=True))
        data = (self.dst/"payload.qpi").read_bytes()
        self.assertNotIn(MARK.encode(), data)
        self.assertFalse(data.startswith(b"SQLite format 3\0"))
        with closing(_connect(self.dst/"payload.qpi", candidate_key)) as db:
            self.assertEqual(_rows_hash(db), self.rows)
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 2)
        with _open(self.path, self.key) as index:
            self.assertEqual(inspect_windows_generation(self.review(index), GRANT, result, consent=True),
                             {"verified": True, "generation": 2, "activated": False})

    def test_worker_owns_connection_and_only_stages(self):
        from queue import Empty
        from qryptpath.rotation_worker_consol04 import start_rotation
        w = start_rotation(self.path, self.key, GRANT, self.previous, lambda: self.scope[0], consent=True)
        w.worker.join(timeout=20)
        self.assertFalse(w.worker.is_alive())
        results=[]
        while True:
            try: results.append(w.events.get_nowait())
            except Empty: break
        self.assertEqual(results[:-1], [("progress","opening"),("progress","preparing"),("progress","verified")])
        self.assertEqual(results[-1][0],"candidate_only")
        self.assert_candidate(results[-1][1])
        self.assert_source()

    def test_rotation_exact_native_contents(self):
        with _open(self.path, self.key) as index:
            result = stage_windows_generation(self.review(index), GRANT, self.previous, consent=True)
        self.assert_candidate(result)
        self.assert_source()

    def test_migrate_schema_one_without_mutating_source(self):
        with _open(self.path, self.key) as index:
            index.db.execute("DROP INDEX locate_index_machine")
            index.db.execute("PRAGMA user_version=1")
            index.db.commit()
        self.previous = replace(self.previous, schema=1,
                                payload_sha256=hashlib.sha256(self.path.read_bytes()).hexdigest())
        with _open(self.path, self.key) as index:
            result = stage_windows_generation(self.review(index), GRANT, self.previous, consent=True)
        self.assert_candidate(result)
        self.assert_source()

    def test_requires_consent_revision_and_tenant(self):
        with _open(self.path, self.key) as index:
            review = self.review(index)
            with self.assertRaises(PermissionError):
                stage_windows_generation(review, GRANT, self.previous)
            with self.assertRaises(ValueError):
                stage_windows_generation(review, GRANT, replace(self.previous, tenant="other"), consent=True)
            def revoke(phase, _):
                if phase == "before_publication":
                    self.scope[0] = Grant(TENANT, "admin", "different")
            with self.assertRaises(PermissionError):
                stage_windows_generation(review, GRANT, self.previous, consent=True, _fault=revoke)
            self.assertFalse(self.dst.exists())
        self.assert_source()

    def test_collision_and_io_failure_preserve_active(self):
        with _open(self.path, self.key) as index:
            def collide(phase, _):
                if phase == "before_publication":
                    self.dst.mkdir()
                    (self.dst/"existing").write_bytes(b"untouched")
            with self.assertRaises(FileExistsError):
                stage_windows_generation(self.review(index), GRANT, self.previous, consent=True, _fault=collide)
            self.assertEqual((self.dst/"existing").read_bytes(), b"untouched")
            (self.dst/"existing").unlink()
            self.dst.rmdir()
            with patch("qryptpath.windows_rotation_consol04.os.rename",
                       side_effect=OSError(errno.EIO, "injected write failure")):
                with self.assertRaises(OSError):
                    stage_windows_generation(self.review(index), GRANT, self.previous, consent=True)
            self.assertFalse(self.dst.exists())
            self.assertFalse(list(self.root.glob("cx04-*")))
        self.assert_source()

    def test_wrong_dpapi_key_with_consistent_manifest_refused(self):
        with _open(self.path, self.key) as index:
            review = self.review(index)
            result = stage_windows_generation(review, GRANT, self.previous, consent=True)
            wrong = wrap_dpapi(secrets.token_bytes(32), TENANT, authorized=True)
            (self.dst/"key.dpapi").write_bytes(wrong)
            (self.dst/"manifest.json").write_bytes(_manifest(result, wrong))
            with self.assertRaises(ValueError):
                inspect_windows_generation(review, GRANT, result, consent=True)
        self.assert_source()

    def _interrupt(self, phase):
        proc = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), "crash-worker"],
            input=json.dumps({"phase": phase, "path": str(self.path), "wrapped": self.key.hex(),
                              "previous": asdict(self.previous)}),
            text=True, capture_output=True, timeout=90)
        self.assertEqual(proc.returncode, 79, proc.stderr)
        return Generation(**json.loads(proc.stdout.strip().splitlines()[-1]))

    def test_actual_process_exit_before_publication(self):
        self._interrupt("before_publication")
        self.assertFalse(self.dst.exists())
        staged, = self.root.glob("cx04-*")
        self.assertFalse((staged/"payload.qpi").read_bytes().startswith(b"SQLite format 3\0"))
        self.assert_source()

    def test_actual_process_exit_after_publication(self):
        result = self._interrupt("after_publication")
        self.assertFalse(list(self.root.glob("cx04-*")))
        self.assert_candidate(result)
        self.assert_source()


if __name__ == "__main__":
    if sys.argv[1:] == ["crash-worker"]:
        _crash_worker()
    else:
        unittest.main()

