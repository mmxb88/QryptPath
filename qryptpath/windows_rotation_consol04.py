"""Laboratory Windows generation staging. No authority publication or active switch."""
from contextlib import ExitStack, closing
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import secrets
import uuid

from .continuity_consol03 import (
    DIGEST, MAX_BYTES, LOOKUP_SQL, Generation, _connect, _identity,
    _integrity, _rows_hash, _schema,
)
from .quality_cipher_index_04 import _cipher_header, _raw_key, unwrap_dpapi, wrap_dpapi
from .quality_windows_index_05 import _local, _pin, create_windows_private_root
from .windows_recovery_ux05 import _authorize, _free_target, _inventory

_FILES = frozenset({"payload.qpi", "key.dpapi", "manifest.json"})
_MANIFEST = "qryptpath-windows-generation-v1"


def _generation(value, tenant):
    if (type(value) is not Generation or value.tenant != tenant
            or type(value.generation) is not int or not 0 <= value.generation < 2**63-1
            or type(value.schema) is not int or value.schema not in (1, 2)
            or any(type(s) is not str or not DIGEST.fullmatch(s)
                   for s in (value.predecessor_sha256, value.payload_sha256))):
        raise ValueError("invalid generation scope")


def _bytes(n, path, max_size):
    with ExitStack() as pinned:
        pinned.callback(n.close, n.file(path, directory=False))
        with path.open("rb") as stream:
            data = stream.read(max_size + 1)
        if not 0 < len(data) <= max_size:
            raise ValueError("generation component exceeds bounds")
        return data


def _flush(n, path):
    with ExitStack() as pinned:
        pinned.callback(n.close, n.file(path, directory=False))
        with path.open("r+b") as stream:
            os.fsync(stream.fileno())


def _new_bytes(n, path, data):
    with ExitStack() as pinned:
        pinned.callback(n.close, n.file(path, directory=False, create=True))
        with path.open("r+b") as stream:
            if stream.write(data) != len(data):
                raise OSError("short generation write")
            stream.flush()
            os.fsync(stream.fileno())


def _payload_digest(n, path):
    with ExitStack() as pinned:
        pinned.callback(n.close, n.file(path, directory=False))
        if any(os.path.lexists(str(path) + s) for s in ("-wal", "-shm", "-journal")):
            raise ValueError("standalone encrypted generation required")
        with path.open("rb") as stream:
            if not 16 <= os.fstat(stream.fileno()).st_size <= MAX_BYTES:
                raise ValueError("generation payload exceeds laboratory bounds")
            if stream.read(16) == b"SQLite format 3\x00":
                raise ValueError("plaintext payload refused")
            stream.seek(0)
            return hashlib.file_digest(stream, "sha256").hexdigest()


def _manifest(generation, wrapped):
    return json.dumps({"format": _MANIFEST, "generation": asdict(generation),
                       "dpapi_sha256": hashlib.sha256(wrapped).hexdigest()},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _copy_snapshot(review, grant, target, key):
    source = review.index
    db = source.db
    if db.in_transaction:
        raise RuntimeError("rotation needs its own transaction")
    source._n.close(source._n.file(target, directory=False, create=True))
    db.execute("ATTACH DATABASE ? AS staged KEY ?", (str(target), _raw_key(key)[1:-1]))
    try:
        if db.execute("PRAGMA staged.journal_mode=DELETE").fetchone() != ("delete",):
            raise RuntimeError("standalone generation required")
        db.execute("PRAGMA staged.synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        try:
            _integrity(db)
            version = _identity(db, grant.tenant)
            inventory = _inventory(db)
            if inventory[0] != version:
                raise ValueError("source schema changed")
            page = db.execute("PRAGMA main.page_size").fetchone()[0]
            count = db.execute("PRAGMA main.page_count").fetchone()[0]
            if int(page) * int(count) > MAX_BYTES:
                raise ValueError("active snapshot exceeds laboratory bounds")
            rows_hash = _rows_hash(db)
            schema = _schema(db)
            db.execute("SELECT sqlcipher_export('staged','main')").fetchone()
            if version == 1:
                db.execute(LOOKUP_SQL.replace("INDEX ", "INDEX staged.", 1))
                schema = schema | {("index", "locate_index_machine", "observation", LOOKUP_SQL)}
            db.execute("PRAGMA staged.user_version=2")
            review._check(grant)
            db.commit()
        except BaseException:
            if source.db is db:
                db.rollback()
            raise
    finally:
        if source.db is db:
            db.execute("DETACH DATABASE staged")
    _cipher_header(target)
    with closing(_connect(target, key)) as candidate:
        _integrity(candidate)
        if (_identity(candidate, grant.tenant) != 2
                or _schema(candidate) != schema
                or _rows_hash(candidate) != rows_hash):
            raise ValueError("candidate schema or content does not match source")
    _flush(source._n, target)


def _read_generation(n, folder, expected):
    with ExitStack() as pinned:
        _pin(n, pinned, folder, include_root=True)
        if {p.name for p in folder.iterdir()} != _FILES:
            raise ValueError("incomplete or unexpected generation contents")
        wrapped = _bytes(n, folder / "key.dpapi", 65536)
        if _bytes(n, folder / "manifest.json", 32768) != _manifest(expected, wrapped):
            raise ValueError("generation manifest mismatch")
        p = folder / "payload.qpi"
        pinned.callback(n.close, n.file(p, directory=False))
        if _payload_digest(n, p) != expected.payload_sha256:
            raise ValueError("unexpected encrypted generation digest")
        from sqlcipher3 import dbapi2
        key = unwrap_dpapi(wrapped, expected.tenant, authorized=True)
        try:
            with closing(_connect(p, key)) as candidate:
                _integrity(candidate)
                if _identity(candidate, expected.tenant) != expected.schema:
                    raise ValueError("generation schema mismatch")
        except dbapi2.DatabaseError:
            raise ValueError("generation failed encrypted verification") from None
        finally:
            del key
        if _payload_digest(n, p) != expected.payload_sha256:
            raise ValueError("generation changed during inspection")


def stage_windows_generation(review, grant, previous, *, consent=False, _fault=None):
    """Create and locally publish a new encrypted candidate, without changing the active index.

    Previous is the caller's trusted lineage reference, not proof of a current
    authority head. The caller receives the candidate identity for independent
    verification. Kill/power loss after rename is an ambiguous result: inspect
    the published candidate with an externally retained expected Generation.
    """
    _authorize(review, grant, consent)
    _generation(previous, grant.tenant)
    if previous.generation >= 2**63 - 2:
        raise ValueError("generation limit reached")
    source = review.index
    n = source._n
    root = source.path.parent
    dst = _local(root / f"candidate-g{previous.generation+1}")
    _free_target(dst)
    stage = create_windows_private_root(root / ("cx04-" + uuid.uuid4().hex),
                                        authorized=True)
    try:
        with ExitStack() as pinned:
            _pin(n, pinned, stage, include_root=True)
            key = secrets.token_bytes(32)
            try:
                wrapped = wrap_dpapi(key, grant.tenant, authorized=True)
                _copy_snapshot(review, grant, stage / "payload.qpi", key)
            finally:
                del key
            candidate = Generation(grant.tenant, previous.generation + 1, previous.payload_sha256,
                                   _payload_digest(n, stage / "payload.qpi"), 2)
            _new_bytes(n, stage / "key.dpapi", wrapped)
            _new_bytes(n, stage / "manifest.json", _manifest(candidate, wrapped))
            _read_generation(n, stage, candidate)
        with ExitStack() as pinned_root:
            _pin(n, pinned_root, root, include_root=True)
            if _fault is not None:
                _fault("before_publication", candidate)
            _authorize(review, grant, True)
            _free_target(dst)
            # Windows same-volume rename refuses to replace an existing target.
            # It is atomic publication, not evidence of power-loss durability.
            os.rename(stage, dst)
            if _fault is not None:
                _fault("after_publication", candidate)
            _authorize(review, grant, True)
            _read_generation(n, dst, candidate)
            _authorize(review, grant, True)
        return candidate
    finally:
        # Never remove or replace the published path, even on late exception.
        # Killed processes can leave their owner-only, encrypted staging folder.
        if stage.exists():
            for name in (*_FILES, *(f"payload.qpi{s}" for s in ("-wal", "-shm", "-journal"))):
                (stage / name).unlink(missing_ok=True)
            stage.rmdir()


def inspect_windows_generation(review, grant, expected, *, consent=False):
    """Verify exact externally retained candidate bytes; no admission or promotion."""
    _authorize(review, grant, consent)
    _generation(expected, grant.tenant)
    folder = _local(review.index.path.parent / f"candidate-g{expected.generation}")
    _read_generation(review.index._n, folder, expected)
    _authorize(review, grant, True)
    return {"verified": True, "generation": expected.generation, "activated": False}

