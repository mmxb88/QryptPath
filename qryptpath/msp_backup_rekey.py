"""Prepare a separately encrypted copy with a new storage key.

Offline only: trusted private paths and quiescent writers required.
The old key is not revoked and the original database is not deleted.
Failures after publication may leave an unqualified copy; no activation is granted.
"""
import hmac
import os
import re
import stat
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


def discard_interrupted_rotation(source, target, staging, external, old_key,
                                 expected, *, offline=False):
    """Explicit offline discard, not automatic recovery or secure erasure.

    Caller must identify one exact staging directory and exclude all writers,
    including other recovery operators. Never remove a standalone destination.
    The source and external reference are retained; retry is a separate action.
    """
    if offline is not True:
        raise PermissionError('explicit offline confirmation required')
    src, dst = _path(source), _path(target)
    if src == dst:
        raise ValueError('distinct rotation destination required')
    stage = Path(os.path.abspath(staging))
    if (stage.parent != dst.parent or
            not re.fullmatch(r'\.qryptpath-rekey-[a-z0-9_]{8}', stage.name)):
        raise ValueError('exact rotation staging directory required')
    if stage in src.parents or stage in dst.parents:
        raise ValueError('source and destination must be outside staging')
    info = stage.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise PermissionError('private owned staging directory required')
    for path in (src, dst):
        for suffix in ('-wal', '-shm', '-journal'):
            if os.path.lexists(str(path)+suffix):
                raise PermissionError('standalone databases required')
    with _policy_transaction(src, _key(old_key)) as (_, policy, digest):
        current = _ready(external, digest)
        if (type(expected) is not tuple or len(expected) != 3
                or type(expected[0]) is not int or expected[2] is not False
                or expected != current):
            raise PermissionError('exact current reference required')
        entries = list(stage.iterdir())
        if any(p.name not in ('registry.db', 'registry.db-journal') for p in entries):
            raise PermissionError('unexpected staging member')
        linked = False
        for p in entries:
            st = p.lstat()
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                    or stat.S_IMODE(st.st_mode) != 0o600):
                raise PermissionError('private regular staging member required')
            if st.st_nlink == 1:
                continue
            if (p.name != 'registry.db' or st.st_nlink != 2
                    or not os.path.lexists(dst)):
                raise PermissionError('unexpected staging links')
            other = dst.lstat()
            if not stat.S_ISREG(other.st_mode) or not os.path.samestat(st, other):
                raise PermissionError('destination is not exact staging alias')
            linked = True
        if os.path.lexists(dst) and entries and not linked:
            raise PermissionError('standalone destination preserved')
        if linked and len(entries) != 1:
            raise PermissionError('published alias has unexpected sidecars')
        if external.read() != current:
            raise PermissionError('external reference changed before discard')
        if linked:
            # Remove the final alias first. The incomplete candidate cannot
            # become admissible at the final path during this cleanup.
            dst.unlink()
        for p in entries:
            p.unlink()
        stage.rmdir()
        fd = os.open(dst.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        if external.read() != current:
            raise PermissionError('external reference changed after discard')
    return dict(discarded=True, destination_alias_removed=linked,
                source_retained=True, old_key_revoked=False,
                activation_authorized=False, runtime_authorized=False)
