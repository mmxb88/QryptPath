"""Same-user, same-tenant SQLCipher backup/restore copies in the existing private NTFS root.

No active-index switch, automatic rollback, or cross-account/key recovery.
"""
import os
from pathlib import Path
import re
import uuid

from .desktop_windows_review_05 import WindowsRevocableReview
from .quality_cipher_index_04 import _cipher_header, _raw_key, unwrap_dpapi
from .quality_windows_index_05 import WindowsEncryptedQualityIndex, create_windows_private_root
from .scan_history_ux04 import _present, _read

_NAMES = re.compile(r"[A-Za-z0-9_-]{1,64}\.qpi")
_TABLES = ("observation", "provenance", "source", "imported")
_MAX_BYTES = 2 * 1024**3


def _authorize(review, grant, consent):
    if os.name != "nt" or type(review) is not WindowsRevocableReview or consent is not True:
        raise PermissionError("explicit Windows encrypted recovery consent required")
    review._check(grant)
    if grant.role != "admin" or review.index.attest_storage() is not True:
        raise PermissionError("admitted Windows admin scope required")
    review._check(grant)


def _path(review, name):
    if type(name) is not str or not _NAMES.fullmatch(name):
        raise ValueError("canonical local .qpi basename required")
    from .quality_windows_index_05 import _local
    target = _local(review.index.path.parent / name)
    if name.casefold() == review.index.path.name.casefold():
        raise PermissionError("current index cannot be a recovery destination or source")
    return target


def _free_target(path):
    for suffix in ("", "-wal", "-shm", "-journal"):
        if os.path.lexists(str(path) + suffix):
            raise FileExistsError("recovery destination or sidecar already exists")


def _pragma_integer(row):
    if row is None or len(row) != 1:
        raise ValueError("missing recovery pragma")
    value = row[0]
    if type(value) is int and 0 <= value <= 2**31-1:
        return value
    # SQLCipher's Windows page-size pragma can return canonical decimal text.
    if type(value) is str and re.fullmatch(r"0|[1-9][0-9]{0,9}", value):
        number = int(value)
        if number <= 2**31-1:
            return number
    raise ValueError("invalid recovery pragma")


def _inventory(db):
    page = _pragma_integer(db.execute("PRAGMA main.page_size").fetchone())
    count = _pragma_integer(db.execute("PRAGMA main.page_count").fetchone())
    version = _pragma_integer(db.execute("PRAGMA main.user_version").fetchone())
    if page not in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536) or not count or page * count > _MAX_BYTES:
        raise ValueError("invalid page size or recovery copy exceeds laboratory limit")
    if version not in (1, 2):
        raise ValueError("unsupported recovery schema")
    return (
        version,
        tuple(db.execute("SELECT type,name,tbl_name,sql FROM main.sqlite_master "
                         "ORDER BY type,name")),
        tuple(db.execute("SELECT count(*) FROM main." + name).fetchone()[0] for name in _TABLES),
        _read(db) if _present(db) else None,
    )


def _stage_copy(source, path, wrapped_key, review, grant):
    key = unwrap_dpapi(wrapped_key, grant.tenant, authorized=True)
    try:
        literal = _raw_key(key)[1:-1]
    finally:
        del key
    source._n.close(source._n.file(path, directory=False, create=True))
    db = source.db
    if db.in_transaction:
        raise RuntimeError("backup requires an independent database transaction")
    try:
        db.execute("ATTACH DATABASE ? AS recovery_copy KEY ?", (os.fspath(path), literal))
    finally:
        del literal
    try:
        if db.execute("PRAGMA recovery_copy.journal_mode=DELETE").fetchone() != ("delete",):
            raise RuntimeError("standalone stage journal required")
        db.execute("PRAGMA recovery_copy.synchronous=FULL")
        db.execute("BEGIN")
        try:
            expected = _inventory(db)
            db.execute("SELECT sqlcipher_export('recovery_copy','main')").fetchone()
            db.execute("PRAGMA recovery_copy.user_version=" + str(expected[0]))
            # Last scope check before committing the encrypted staging database.
            review._check(grant)
            db.commit()
        except BaseException:
            if source.db is db:
                db.rollback()
            raise
    finally:
        if source.db is db:
            db.execute("DETACH DATABASE recovery_copy")
    _cipher_header(path)
    with WindowsEncryptedQualityIndex(path, grant.tenant, wrapped_key=wrapped_key,
                                      authorized=True) as copy:
        copy.verify_integrity()
        if _inventory(copy.db) != expected:
            raise ValueError("recovery copy changed schema, counts or history")
        if copy.db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone() != (0, 0, 0):
            raise RuntimeError("recovery copy checkpoint did not complete")
    for suffix in ("-wal", "-shm", "-journal"):
        if os.path.lexists(str(path) + suffix):
            raise RuntimeError("recovery copy requires an unexpected sidecar")
    with path.open("r+b") as stream:
        os.fsync(stream.fileno())
    return expected


def _copy(review, grant, source, target, wrapped_key):
    _free_target(target)
    stage = create_windows_private_root(target.parent / ("ux05-" + uuid.uuid4().hex),
                                        authorized=True)
    path = stage / "payload.qpi"
    try:
        expected = _stage_copy(source, path, wrapped_key, review, grant)
        _authorize(review, grant, True)
        _free_target(target)
        # Both are on the same pinned NTFS volume. Unlike os.replace, Windows
        # os.rename raises FileExistsError rather than overwriting the target.
        os.rename(path, target)
        return {"name": target.name, "history_count": len(expected[3] or []),
                "index_switched": False}
    finally:
        # Only the exclusively created staging directory belongs to this call.
        # An interrupted process can leave an encrypted stage; no auto-promotion.
        for suffix in ("-wal", "-shm", "-journal", ""):
            Path(str(path) + suffix).unlink(missing_ok=True)
        stage.rmdir()


def backup(review, grant, name, *, wrapped_key, consent=False):
    _authorize(review, grant, consent)
    return _copy(review, grant, review.index, _path(review, name), wrapped_key)


def restore(review, grant, source_name, name, *, source_wrapped_key, wrapped_key, consent=False):
    _authorize(review, grant, consent)
    original, target = _path(review, source_name), _path(review, name)
    if original.name.casefold() == target.name.casefold():
        raise PermissionError("restore target must differ from backup")
    _free_target(target)
    with WindowsEncryptedQualityIndex(original, grant.tenant, wrapped_key=source_wrapped_key,
                                      authorized=True) as recovered:
        recovered.verify_integrity()
        return _copy(review, grant, recovered, target, wrapped_key)
