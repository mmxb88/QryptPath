"""Keyring lifecycle structural admission and rollback regressions."""
import sqlite3
import unittest
from contextlib import closing

from qryptpath.msp_keyring import _state, MAX_KEYS


class KeyringStateTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.admin, self.state, self.first, self.next = ('a'*64, 'b'*64, 'c'*64, 'd'*64)
        self.db.execute('CREATE TABLE keyring(id INTEGER, epoch INTEGER, active TEXT, admin TEXT, state TEXT)')
        self.db.execute('CREATE TABLE used_keys(digest TEXT)')
        self.db.execute('INSERT INTO keyring VALUES(1,1,?,?,?)', (self.first,self.admin,self.state))
        self.db.execute('INSERT INTO used_keys VALUES(?)', (self.first,))

    def test_valid_rotation_and_revocation_history(self):
        self.assertEqual(_state(self.db), (1,self.first,self.admin,self.state))
        self.db.execute('UPDATE keyring SET epoch=2,active=NULL')
        self.assertEqual(_state(self.db)[0:2], (2,None))
        self.db.execute('INSERT INTO used_keys VALUES(?)', (self.next,))
        self.db.execute('UPDATE keyring SET epoch=3,active=?', (self.next,))
        self.assertEqual(_state(self.db)[0:2], (3,self.next))

    def test_active_key_must_be_recorded(self):
        self.db.execute('UPDATE keyring SET active=?', (self.next,))
        with self.assertRaises(ValueError):
            _state(self.db)

    def test_role_overlap_and_duplicate_history(self):
        for digest in (self.admin,self.state,self.first):
            with self.subTest(digest=digest):
                self.db.execute('INSERT INTO used_keys VALUES(?)', (digest,))
                with self.assertRaises(ValueError):
                    _state(self.db)
                self.db.execute('DELETE FROM used_keys WHERE rowid=(SELECT MAX(rowid) FROM used_keys)')

    def test_inconsistent_epochs(self):
        for epoch in (0,2,2*MAX_KEYS+1):
            with self.subTest(epoch=epoch):
                self.db.execute('UPDATE keyring SET epoch=?', (epoch,))
                with self.assertRaises(ValueError):
                    _state(self.db)
        self.db.execute('UPDATE keyring SET epoch=1,active=NULL')
        with self.assertRaises(ValueError):
            _state(self.db)

    def test_invalid_and_ambiguous_state(self):
        self.db.execute('UPDATE keyring SET admin=state')
        with self.assertRaises(ValueError):
            _state(self.db)
        self.db.execute('UPDATE keyring SET admin=?', (self.admin,))
        self.db.execute('INSERT INTO keyring SELECT 2,epoch,active,admin,state FROM keyring')
        with self.assertRaises(ValueError):
            _state(self.db)

    def test_bounded_history(self):
        self.db.executemany('INSERT INTO used_keys VALUES(?)', ((format(i,'064x'),) for i in range(MAX_KEYS)))
        with self.assertRaises(ValueError):
            _state(self.db)
