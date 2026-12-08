"""Prepare a separately encrypted copy with a new storage key.

Offline only: trusted private paths and quiescent writers required.
The old key is not revoked and the original database is not deleted.
Failures after publication may leave an unqualified copy; no activation is granted.
"""
import hmac
import os
import tempfile
from pathlib import Path
from contextlib import closing
from .msp_backup_encrypted import _path, _key, _connect, _policy_transaction
from .msp_backup_registry import SCHEMA
from .msp_backup_keys import key_id
from .msp_anchor_external import _ready
from .msp_sqlite import encode


def rotate_copy(source, target, external, old_key, new_key, expected):
    old, new = _key(old_key), _key(new_key)
    if hmac.compare_digest(old, new):
        raise ValueError('distinct new storage key required')
    src, dst = _path(source), _path(target)
    if src == dst:
        raise ValueError('distinct rotation destination required')
    for suffix in ('-wal', '-shm', '-journal'):
        if os.path.lexists(str(src)+suffix) or os.path.lexists(str(dst)+suffix):
            raise PermissionError('rotation requires standalone databases')
    with _policy_transaction(src, old) as (_, policy, digest):
        current = _ready(external, digest)
        if (type(expected) is not tuple or len(expected) != 3
                or type(expected[0]) is not int or expected[2] is not False
                or expected != current):
            raise PermissionError('exact current reference required')
        if key_id(new) in policy['keys']:
            raise PermissionError('new storage key reused as backup key')
        body = encode(policy)
        # Build privately; never expose an incomplete database at the final path.
        if os.path.lexists(dst):
            raise FileExistsError('rotation destination exists')
        with tempfile.TemporaryDirectory(prefix='.qryptpath-rekey-', dir=dst.parent) as directory:
            staged = Path(directory) / 'registry.db'
            fd = os.open(staged, os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW, 0o600)
            try:
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
            with closing(_connect(staged, new, fresh=True)) as out:
                out.execute('BEGIN IMMEDIATE')
                out.execute(SCHEMA)
                out.execute('INSERT INTO policy VALUES(1,?)', (body,))
                out.execute('PRAGMA user_version=1')
                out.commit()
            with _policy_transaction(staged, new) as (_, copied, copied_digest):
                if copied_digest != digest or encode(copied) != body:
                    raise PermissionError('rotation copy mismatch')
            fd = os.open(staged, os.O_RDONLY|os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            if external.read() != current:
                raise PermissionError('external reference changed during rotation')
            # Same-filesystem atomic no-overwrite publication. A crash before
            # removing the temporary link fails the registry's link-count check.
            os.link(staged, dst, follow_symlinks=False)
            staged.unlink()
        dfd = os.open(dst.parent, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
        if external.read() != current:
            raise PermissionError('external reference changed after publication')
    return dict(reference=digest, generation=current[0], source_retained=True,
                old_key_revoked=False, activation_authorized=False,
                runtime_authorized=False)
