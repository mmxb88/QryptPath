"""R5.47 real SQLCipher laboratory tests."""
import secrets
import sqlite3
import unittest
from unittest.mock import patch
import sqlcipher_restore_lab as restore_lab
from qryptpath.msp_restore_anchor import RestoreAnchor, AnchoredRestoreRegistry
from test_msp_portfolio import document


class AnchorLab(unittest.TestCase):
    def setUp(self):
        f = restore_lab.RestoreLab('test_exact_encrypted_restore')
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.f = f
        self.p = f.f.f.f
        self.old = f.f.f.cp
        self.context = f.f.f.context
        self.rootdir = f.f.p / 'anchor'
        self.rootdir.mkdir(mode=0o700)
        self.root = self.rootdir / 'root.db'
        self.key = secrets.token_bytes(32)
        self.anchor = RestoreAnchor.provision(self.root, f.f.identity, f.f.client,
            self.key, self.p.path, self.p.a, self.p.s, self.context, self.old)
        self.store = self.registry(self.anchor)

    def registry(self, anchor):
        return AnchoredRestoreRegistry(self.f.f.policy, self.f.ext, self.f.f.r, anchor=anchor)

    def restore(self, cp=None, context=None, name='restored.db'):
        f = self.f.f
        return self.store.restore_cipher(f.data, f.receipts, f.name,
            self.f.out, name, self.p.a, self.p.s, f.f.b, f.receipt,
            self.context if context is None else context, self.old if cp is None else cp)

    def advance(self):
        self.p.p.put(self.p.token, 'a', document('a'), 1)
        new = self.p.checkpoint()
        self.assertEqual(self.anchor.advance(self.p.path, self.p.a, self.p.s,
            self.context, self.old, new), 1)
        return new

    def test_current_restore(self):
        self.f.published()
        self.assertTrue(self.restore()['restore_executed'])
        self.assertEqual(self.anchor.read()[0], 0)

    def test_old_backup_and_old_checkpoint_denied_after_reopen(self):
        self.f.published()
        new = self.advance()
        self.anchor = RestoreAnchor(self.root, self.f.f.identity, self.f.f.client, self.key)
        self.store = self.registry(self.anchor)
        before = self.f.ext.read()
        with self.assertRaises(PermissionError):
            self.restore()
        self.assertEqual(self.f.ext.read(), before)
        self.assertFalse(any(self.f.out.iterdir()))
        with self.assertRaises(PermissionError):
            self.restore(cp=new)
        self.assertTrue(self.f.ext.read()[2])
        self.assertFalse(any(self.f.out.iterdir()))

    def test_current_descendant_restore(self):
        new = self.advance()
        f = self.f.f
        self.store.stage_cipher(f.data, f.receipts, f.name, self.p.path,
            self.p.a, self.p.s, f.f.b, f.receipt, self.context, new)
        self.store.finish_cipher(f.data, f.receipts, f.name, self.p.a,
            self.p.s, f.f.b, f.receipt, self.context, new)
        result = self.restore(cp=new)
        self.assertEqual(result['checkpoint'], new)
        self.assertFalse(result['runtime_authorized'])

    def test_stale_and_equal_advance_refused(self):
        new = self.advance()
        before = self.anchor.read()
        for old, successor in ((self.old, new), (new, new), (new, self.old)):
            with self.assertRaises(PermissionError):
                self.anchor.advance(self.p.path, self.p.a, self.p.s,
                    self.context, old, successor)
        self.assertEqual(self.anchor.read(), before)

    def test_non_descendant_rejected(self):
        from qryptpath.msp_portfolio_encrypted import EncryptedPortfolio
        other = self.p.path.with_name('other.db')
        p, keys, _ = EncryptedPortfolio.initialize(other, [('alice','a','editor')],
            self.p.a, self.p.s, self.p.clock)
        token = p.login(keys['alice'])
        for i in range(3):
            p.put(token, 'a', document('a'), i)
        from qryptpath.msp_backup_encrypted import _connect
        from qryptpath.msp_restore import _inspect_connection
        db = _connect(other, self.p.s)
        try:
            db.execute('BEGIN')
            cp = _inspect_connection(db, self.p.a)
        finally:
            db.close()
        self.assertGreater(cp['sequence'], self.old['sequence'])
        before = self.anchor.read()
        with self.assertRaises(ValueError):
            self.anchor.advance(other, self.p.a, self.p.s, self.context, self.old, cp)
        self.assertEqual(self.anchor.read(), before)

    def test_context_mismatch_preclaim(self):
        self.f.published()
        before = self.f.ext.read()
        with self.assertRaises(PermissionError):
            self.restore(context=b'wrong')
        self.assertEqual(self.f.ext.read(), before)

    def test_tampered_root_fails_closed(self):
        with sqlite3.connect(self.root) as db:
            db.execute('UPDATE root SET generation=generation+1')
        with self.assertRaises(PermissionError):
            self.restore()
        self.assertFalse(any(self.f.out.iterdir()))

    def test_no_generic_mutation_or_reprovision(self):
        before = self.anchor.read()
        with self.assertRaises(PermissionError):
            self.anchor.claim(before)
        with self.assertRaises(PermissionError):
            self.anchor.finish('a'*64, 'b'*64)
        with self.assertRaises(PermissionError):
            RestoreAnchor.initialize(self.root, self.f.f.identity,
                self.f.f.client, self.key, before[1])
        with self.assertRaises(FileExistsError):
            RestoreAnchor.provision(self.root, self.f.f.identity, self.f.f.client,
                self.key, self.p.path, self.p.a, self.p.s, self.context, self.old)
        self.assertEqual(self.anchor.read(), before)

    def test_anchor_lock_prevents_competing_writer(self):
        with self.anchor.guard(self.context, self.old):
            db = sqlite3.connect(self.root, timeout=0.01)
            try:
                with self.assertRaises(sqlite3.OperationalError):
                    db.execute('BEGIN IMMEDIATE')
            finally:
                db.close()
        self.advance()

    def test_wrong_client_and_shared_root_directory(self):
        wrong = RestoreAnchor.provision(self.rootdir/'wrong.db', self.f.f.identity,
            secrets.token_bytes(32), secrets.token_bytes(32), self.p.path,
            self.p.a, self.p.s, self.context, self.old)
        with self.assertRaises(PermissionError):
            self.registry(wrong)
        with self.assertRaises(ValueError):
            RestoreAnchor.provision(self.p.path.with_name('anchor.db'), self.f.f.identity,
                self.f.f.client, self.key, self.p.path, self.p.a, self.p.s, self.context, self.old)
