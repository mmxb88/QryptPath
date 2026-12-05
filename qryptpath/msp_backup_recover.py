"""Explicit exact-ciphertext recovery in a trusted private Linux directory."""
import hashlib
import hmac
import os
import re
import secrets
import stat
import sys
from .msp_backup_crypto import MAX_BYTES, MAGIC, NONCE_SIZE, TAG_SIZE
from .msp_backup_publish import NAME
from .msp_backup_workflow import prepare

TEMP = re.compile(r'\.qpbk-[0-9a-f]{32}\.tmp', re.ASCII)
DIGEST = re.compile(r'[0-9a-f]{64}', re.ASCII)
LIMIT = MAX_BYTES + len(MAGIC) + NONCE_SIZE + TAG_SIZE


def _verified(dfd, name, digest, verify):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    with os.fdopen(fd, 'rb') as inp:
        info = os.fstat(inp.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > LIMIT):
            raise PermissionError('invalid backup file')
        blob = inp.read(LIMIT+1)
        if len(blob) > LIMIT or not hmac.compare_digest(hashlib.sha256(blob).hexdigest(), digest):
            raise PermissionError('ciphertext digest mismatch')
        verify(blob)
        os.fsync(inp.fileno())
    return blob


def _recover_verified(directory, temporary, name, digest, verify):
    """Never overwrite, delete source, scan candidates, or activate a database.

    Caller supplies independently approved digest and current checkpoint and
    controls the directory and ancestors exclusively against hostile writers.
    """
    if (sys.platform != 'linux' or type(name) is not str or not NAME.fullmatch(name)
            or type(temporary) is not str or not TEMP.fullmatch(temporary)
            or type(digest) is not str or not DIGEST.fullmatch(digest)):
        raise ValueError('invalid recovery input')
    dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(dfd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError('private owned directory required')
        try:
            blob = _verified(dfd, name, digest, verify)
            created = False
        except FileNotFoundError:
            blob = _verified(dfd, temporary, digest, verify)
            staged = '.qpbk-' + secrets.token_hex(16) + '.tmp'
            fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=dfd)
            try:
                with os.fdopen(fd, 'wb') as out:
                    os.fchmod(out.fileno(), 0o600)
                    out.write(blob); out.flush(); os.fsync(out.fileno())
                os.link(staged, name, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
                os.fsync(dfd)
                created = True
            finally:
                os.unlink(staged, dir_fd=dfd)
        os.fsync(dfd)
        return dict(name=name, size=len(blob), sha256=digest, created=created,
                    restore_executed=False, runtime_authorized=False)
    finally:
        os.close(dfd)


def recover(directory, temporary, name, digest, state_key, backup_key, context, expected):
    """Recover only the exact authenticated legacy backup; never restore."""
    return _recover_verified(directory, temporary, name, digest,
        lambda blob: prepare(blob, state_key, backup_key, context, expected))
