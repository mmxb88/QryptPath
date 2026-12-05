"""Opt-in R5.46 restore tests; real SQLCipher fixture from R5.45."""
import secrets
import unittest
from unittest.mock import patch
import sqlcipher_backup_registry_lab as registry_lab
from qryptpath.msp_cipher_restore import RestoreExternal, RestoreRegistry


class RestoreLab(unittest.TestCase):
    def setUp(self):
        f = registry_lab.CipherRegistryLab('test_roundtrip_and_retry')
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.f = f
        self.ext = RestoreExternal(f.ext.path, f.identity, f.client, f.service)
        self.store = RestoreRegistry(f.policy, self.ext, f.r)
        self.out = f.p / 'restore'
        self.out.mkdir(mode=0o700)

    def restore(self, **kw):
        f = self.f
        return self.store.restore_cipher(f.data, f.receipts, f.name,
            kw.get('directory', self.out), kw.get('name', 'restored.db'),
            f.f.f.a, kw.get('storage', f.f.f.s), f.f.b, f.receipt,
            f.f.context, kw.get('expected', f.f.cp))

    def published(self):
        self.f.stage()
        self.f.finish()

    def test_exact_encrypted_restore(self):
        self.published()
        source = self.f.f.f.path
        before = source.read_bytes()
        envelope = (self.f.data / self.f.name).read_bytes()
        result = self.restore()
        self.assertTrue(result['restore_executed'])
        self.assertFalse(result['runtime_authorized'])
        target = self.out / 'restored.db'
        self.assertEqual(target.read_bytes(), before)
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(source.read_bytes(), before)
        self.assertEqual((self.f.data / self.f.name).read_bytes(), envelope)
        self.assertFalse(self.ext.read()[2])
        self.assertEqual(self.ext.read()[0], 3)

    def test_never_overwrites(self):
        self.published()
        target = self.out / 'restored.db'
        target.write_bytes(b'existing')
        before = self.ext.read()
        with self.assertRaises(FileExistsError):
            self.restore()
        self.assertEqual(target.read_bytes(), b'existing')
        self.assertEqual(self.ext.read(), before)

    def test_sidecar_and_symlink_refused(self):
        self.published()
        before = self.ext.read()
        sidecar = self.out / 'restored.db-wal'
        sidecar.symlink_to('missing')
        with self.assertRaises(FileExistsError):
            self.restore()
        sidecar.unlink()
        (self.out / 'restored.db').symlink_to('missing')
        with self.assertRaises(FileExistsError):
            self.restore()
        self.assertEqual(self.ext.read(), before)

    def test_staged_only_refused(self):
        self.f.stage()
        with self.assertRaises(FileNotFoundError):
            self.restore()
        self.assertTrue(self.ext.read()[2])
        self.assertFalse(any(self.out.iterdir()))

    def test_tampered_envelope_refused(self):
        self.published()
        path = self.f.data / self.f.name
        blob = bytearray(path.read_bytes())
        blob[-1] ^= 1
        path.write_bytes(blob)
        with self.assertRaises(PermissionError):
            self.restore()
        self.assertTrue(self.ext.read()[2])
        self.assertFalse(any(self.out.iterdir()))

    def test_wrong_storage_key_refused(self):
        self.published()
        with self.assertRaises(PermissionError):
            self.restore(storage=secrets.token_bytes(32))
        self.assertTrue(self.ext.read()[2])
        self.assertFalse(any(self.out.iterdir()))

    def test_revoked_backup_key_refused(self):
        self.published()
        from qryptpath.msp_backup_keys import key_id
        self.store.change(self.ext.read(), revoke=key_id(self.f.f.b))
        before = self.ext.read()
        with self.assertRaises(PermissionError):
            self.restore()
        self.assertEqual(self.ext.read(), before)
        self.assertFalse(any(self.out.iterdir()))

    def test_lost_acknowledgment_leaves_inactive_copy_and_pending(self):
        self.published()
        with patch.object(self.ext, 'end_backup', side_effect=OSError('interrupted')):
            with self.assertRaises(OSError):
                self.restore()
        self.assertTrue(self.ext.read()[2])
        self.assertEqual((self.out/'restored.db').read_bytes(), self.f.f.f.path.read_bytes())
        with self.assertRaises(PermissionError):
            self.restore(name='second.db')
        self.assertFalse((self.out/'second.db').exists())

    def test_directory_and_name_validation(self):
        self.published()
        before = self.ext.read()
        with self.assertRaises(ValueError):
            self.restore(directory=self.f.data)
        with self.assertRaises(ValueError):
            self.restore(name='../escape.db')
        self.assertEqual(self.ext.read(), before)
        self.assertFalse(any(self.out.iterdir()))

    def test_newer_checkpoint_refuses_old_backup(self):
        self.published()
        from test_msp_portfolio import document
        portfolio = self.f.f.f
        portfolio.p.put(portfolio.token, 'a', document('a'), 1)
        current = self.f.f.f.checkpoint()
        self.assertNotEqual(current, self.f.f.cp)
        with self.assertRaises(PermissionError):
            self.restore(expected=current)
        self.assertTrue(self.ext.read()[2])
        self.assertFalse(any(self.out.iterdir()))
