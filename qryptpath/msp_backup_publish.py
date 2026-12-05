"""Linux/POSIX no-clobber publication of verified encrypted offline backups."""
import hashlib
import os
import re
import secrets
import stat
import sys
from .msp_backup_workflow import create

NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,95}\.qpbk', re.ASCII)


def publish(directory, name, raw, state_key, backup_key, context, expected):
    """Publish ciphertext only. Caller must protect the directory and ancestors.

    On errors after link, final visibility/durability may be uncertain: inspect
    the exact artifact before any retry. No overwrite, restore or auto-cleanup
    of artifacts left by another process.
    """
    if sys.platform != 'linux':
        raise ValueError('Linux publication required')
    if type(name) is not str or not NAME.fullmatch(name):
        raise ValueError('invalid backup filename')
    blob = create(raw, state_key, backup_key, context, expected)
    dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(dfd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError('private owned directory required')
        temp = '.qpbk-' + secrets.token_hex(16) + '.tmp'
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=dfd)
        try:
            with os.fdopen(fd, 'wb') as out:
                os.fchmod(out.fileno(), 0o600)
                out.write(blob)
                out.flush()
                os.fsync(out.fileno())
            os.link(temp, name, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
            os.fsync(dfd)
        finally:
            os.unlink(temp, dir_fd=dfd)
            os.fsync(dfd)
    finally:
        os.close(dfd)
    return dict(name=name, size=len(blob), sha256=hashlib.sha256(blob).hexdigest(),
                restore_executed=False, runtime_authorized=False)
