"""Exclusive synthetic journal session. Caller supplies an ACL-protected root.
No production authorization; Windows ACL and anti-replay are separate gates.
"""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import secrets
import stat

import v8_install_journal as journal


def check(info, directory=False):
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)) or getattr(info, 'st_file_attributes', 0) & 0x400:
        raise ValueError('ordinary object required')
    if not directory and info.st_nlink != 1:
        raise ValueError('hard link refused')
    if os.name != 'nt' and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise ValueError('private permissions required')


def opened(path, flags):
    fd = os.open(path, flags | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0), 0o600)
    try:
        a, b = os.fstat(fd), path.lstat()
        check(a); check(b)
        if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino):
            raise ValueError('file identity changed')
        return fd
    except BaseException:
        os.close(fd); raise


@contextmanager
def exclusive(root):
    check(root.lstat(), directory=True)
    fd = opened(root / 'transaction.lock', os.O_RDWR | os.O_CREAT)
    try:
        if os.name == 'nt':
            import msvcrt
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)  # OS releases lock, including after process termination


def session(root, identity, adapter, action, *, authorized=False, steps=journal.STEPS, key_format='raw-lab'):
    if authorized is not True: raise PermissionError('synthetic authorization required')
    if action not in ('install', 'recover') or not isinstance(identity, str) or not journal.HEX.fullmatch(identity):
        raise ValueError('invalid session context')
    if steps not in (journal.STEPS, ('register',)):
        raise ValueError('unsupported transaction scope')
    if key_format not in ('raw-lab', 'dpapi-user-v1'):
        raise ValueError('unsupported key format')
    if key_format == 'dpapi-user-v1' and os.name != 'nt':
        raise OSError('Windows DPAPI required')
    root = Path(root).absolute()
    for parent in (root, *root.parents):
        s = parent.lstat()
        if not stat.S_ISDIR(s.st_mode) or getattr(s, 'st_file_attributes', 0) & 0x400:
            raise ValueError('ordinary directory chain required')
    with exclusive(root):
        keypath, logpath = root / 'journal.key', root / 'intent.json'
        context = [str(root), identity] if steps == journal.STEPS else [str(root), identity, list(steps)]
        if key_format == 'dpapi-user-v1':
            from v8_dpapi_key import seal, unseal, MAX_BLOB, PREFIX
            context = [*context, key_format]
        bound = hashlib.sha256(journal.canonical(context)).hexdigest()
        entropy = bytes.fromhex(bound)
        if action == 'install':
            if logpath.exists() or logpath.is_symlink(): raise ValueError('existing journal refused')
            key = secrets.token_bytes(32)
            stored = seal(key, entropy) if key_format == 'dpapi-user-v1' else key
            fd = opened(keypath, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(stored); stream.flush(); os.fsync(stream.fileno())
        else:
            check(logpath.lstat())
            fd = opened(keypath, os.O_RDONLY)
            with os.fdopen(fd, 'rb') as stream:
                stored = stream.read(MAX_BLOB + len(PREFIX) + 1 if key_format == 'dpapi-user-v1' else 33)
            key = unseal(stored, entropy) if key_format == 'dpapi-user-v1' else stored
        target = journal.Journal(logpath, key, bound, steps)
        return getattr(journal, action)(adapter, target, authorized=True)
