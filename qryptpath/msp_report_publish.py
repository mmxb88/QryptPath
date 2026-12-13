"""Publish complete local report bytes without replacing an existing file.

Trusted destination directory required. Output is plaintext. A crash can
leave a private staging file; this helper does not claim secure erasure or
power-loss durability on all filesystems. Hard-link support is required.
"""
import os
import tempfile
from pathlib import Path

MAX_REPORT_BYTES = 64 * 1024 * 1024


def publish_report(destination, data, *, before_publish=None):
    if type(data) is not bytes or not 1 <= len(data) <= MAX_REPORT_BYTES:
        raise ValueError('invalid report size')
    path = Path(destination).absolute()
    if before_publish is not None and not callable(before_publish):
        raise TypeError('publication guard must be callable')
    if os.path.lexists(path):
        raise FileExistsError('report destination exists')
    fd, name = tempfile.mkstemp(prefix='.qryptpath-report-', dir=path.parent)
    staged = Path(name)
    try:
        with os.fdopen(fd, 'wb') as stream:
            if stream.write(data) != len(data):
                raise OSError('short report write')
            stream.flush()
            os.fsync(stream.fileno())
        if before_publish is not None:
            before_publish(staged)
        # Same-filesystem publication is atomic and fails if another writer
        # has created the destination. Never fall back to overwriting it.
        os.link(staged, path)
    finally:
        staged.unlink()
    if os.name == 'posix':
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
