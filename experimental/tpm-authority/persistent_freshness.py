"""R10.4: independent trusted-host SQLite authority, not hardware anti-rollback.
Private directory and trusted exclusive administration required. No networking.
"""
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from external_freshness import Checkpoint, require_fresh

_SCHEMA = 'CREATE TABLE history (sequence INTEGER PRIMARY KEY, identity TEXT NOT NULL, digest TEXT NOT NULL)'


class Authority:
    def __init__(self, path, identity):
        self.path = Path(path).absolute()
        self.identity = Checkpoint(identity, 0, '0'*64).identity

    def _connect(self, mode):
        if not self.path.is_file() or self.path.is_symlink():
            raise PermissionError('existing authority required')
        db = sqlite3.connect(self.path.as_uri() + '?mode=' + mode, uri=True,
                             isolation_level=None, timeout=5)
        if mode == 'rw':
            try:
                if db.execute('PRAGMA journal_mode').fetchone()[0] != 'delete':
                    raise PermissionError('unexpected journal mode')
                db.execute('PRAGMA synchronous=FULL')
            except BaseException:
                db.close()
                raise
        return db

    @classmethod
    def provision(cls, path, genesis):
        if type(genesis) is not Checkpoint or genesis.sequence != 0:
            raise ValueError('explicit genesis required')
        obj = cls(path, genesis.identity)
        fd = os.open(obj.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        # An interrupted provision leaves a fail-closed file, never auto-recreated.
        with closing(obj._connect('rw')) as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute(_SCHEMA)
            db.execute('INSERT INTO history VALUES (?,?,?)', (0, genesis.identity, genesis.history_digest))
            db.commit()
        fd = os.open(obj.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return obj

    def _latest(self, db):
        rows = db.execute('SELECT identity, sequence, digest FROM history ORDER BY sequence LIMIT 257').fetchall()
        if not 1 <= len(rows) <= 256:
            raise PermissionError('invalid history length')
        previous = None
        for index, row in enumerate(rows):
            current = Checkpoint(*row)
            if current.identity != self.identity or current.sequence != index:
                raise PermissionError('invalid history sequence or identity')
            if previous is not None and current.history_digest == previous.history_digest:
                raise PermissionError('unchanged history digest')
            previous = current
        return previous

    def read_latest(self, identity):
        if identity != self.identity:
            raise PermissionError('wrong identity')
        with closing(self._connect('ro')) as db:
            return self._latest(db)

    def advance(self, expected, successor):
        if type(expected) is not Checkpoint or type(successor) is not Checkpoint:
            raise ValueError('exact checkpoints required')
        if (expected.identity != self.identity or successor.identity != self.identity
                or successor.sequence != expected.sequence + 1
                or successor.history_digest == expected.history_digest):
            raise PermissionError('invalid successor')
        with closing(self._connect('rw')) as db:
            db.execute('BEGIN IMMEDIATE')
            require_fresh(expected, self._latest(db))
            db.execute('INSERT INTO history VALUES (?,?,?)',
                       (successor.sequence, successor.identity, successor.history_digest))
            db.commit()
        return successor
