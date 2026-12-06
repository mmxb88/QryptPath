import shutil
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from external_freshness import Checkpoint, require_fresh
from persistent_freshness import Authority


class AuthorityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'authority.db'
        self.old = Checkpoint('a'*64, 0, 'b'*64)
        self.new = Checkpoint('a'*64, 1, 'c'*64)
        self.store = Authority.provision(self.path, self.old)

    def test_genesis(self):
        self.assertEqual(self.store.read_latest(self.old.identity), self.old)

    def test_restart(self):
        self.store.advance(self.old, self.new)
        self.assertEqual(Authority(self.path, self.old.identity).read_latest(self.old.identity), self.new)

    def test_stale_writer(self):
        self.store.advance(self.old, self.new)
        with self.assertRaises(PermissionError): self.store.advance(self.old, self.new)

    def test_local_rollback(self):
        self.store.advance(self.old, self.new)
        with self.assertRaises(PermissionError): require_fresh(self.old, self.store.read_latest(self.old.identity))

    def test_fork(self):
        self.store.advance(self.old, self.new)
        with self.assertRaises(PermissionError): self.store.advance(self.old, Checkpoint('a'*64, 1, 'd'*64))

    def test_jump(self):
        with self.assertRaises(PermissionError): self.store.advance(self.old, Checkpoint('a'*64, 2, 'd'*64))

    def test_same_digest(self):
        with self.assertRaises(PermissionError): self.store.advance(self.old, Checkpoint('a'*64, 1, 'b'*64))

    def test_wrong_identity(self):
        with self.assertRaises(PermissionError): self.store.read_latest('d'*64)

    def test_no_reprovision(self):
        self.store.advance(self.old, self.new)
        with self.assertRaises(FileExistsError): Authority.provision(self.path, self.old)
        self.assertEqual(self.store.read_latest(self.old.identity), self.new)

    def test_missing_no_creation(self):
        self.path.unlink()
        with self.assertRaises(PermissionError): self.store.read_latest(self.old.identity)
        with self.assertRaises(PermissionError): self.store.advance(self.old, self.new)
        self.assertFalse(self.path.exists())

    def test_gap(self):
        self.store.advance(self.old, self.new)
        with sqlite3.connect(self.path) as db: db.execute('DELETE FROM history WHERE sequence=0')
        with self.assertRaises(PermissionError): self.store.read_latest(self.old.identity)

    def test_concurrent_cas(self):
        def attempt(i):
            try:
                self.store.advance(self.old, Checkpoint('a'*64, 1, f'{i+1:064x}'))
                return True
            except PermissionError: return False
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(attempt, range(32))), 1)
        self.assertEqual(self.store.read_latest(self.old.identity).sequence, 1)

    def test_interrupted_transaction(self):
        db = sqlite3.connect(self.path, isolation_level=None)
        db.execute('BEGIN IMMEDIATE')
        db.execute('INSERT INTO history VALUES (1,?,?)', (self.new.identity, self.new.history_digest))
        db.close()
        self.assertEqual(self.store.read_latest(self.old.identity), self.old)

    def test_authority_rollback_limit(self):
        backup = self.path.with_suffix('.snapshot')
        shutil.copyfile(self.path, backup)
        self.store.advance(self.old, self.new)
        shutil.copyfile(backup, self.path)
        self.assertEqual(require_fresh(self.old, self.store.read_latest(self.old.identity)), self.old)

    def test_symlink(self):
        target = self.path.with_suffix('.link')
        target.symlink_to(self.path)
        with self.assertRaises(PermissionError): Authority(target, self.old.identity).read_latest(self.old.identity)

if __name__ == '__main__': unittest.main()
