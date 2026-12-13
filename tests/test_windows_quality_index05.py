"""Actual Windows NTFS/DPAPI/SQLCipher (temporary data, no system changes)."""
import json
import ctypes as c
import os
from pathlib import Path
from contextlib import closing
import re
import secrets
import sqlite3
import subprocess
import tempfile
import unittest

from qryptpath.offline_observation_register import encode
from qryptpath.quality_cipher_index_04 import wrap_dpapi
from qryptpath.quality_windows_index_05 import (
    WindowsEncryptedQualityIndex, create_windows_private_root, _Native, _api, B, H, D, P,
)

MARK = 'native-window-sqlcipher-wal-marker-05'
ORG = 'alpha'


def set_runner_private_token_owner():
    """Fixture only: normalize the disposable test process, never an OS policy."""
    n = _Native()
    if n.owner == n.user:
        return False
    a = c.WinDLL('advapi32', use_last_error=True)
    set_info = _api(a, 'SetTokenInformation', B, H, D, P, D)
    tok = H()
    n.ok(n.open_token(n.current_process(), 0x80 | 8, c.byref(tok)))
    try:
        buf = n.token_buffer(tok, 1)
        user_pointer = c.cast(buf, c.POINTER(P))[0]
        owner = P(user_pointer)  # TOKEN_OWNER consists of one SID pointer.
        n.ok(set_info(tok, 4, c.byref(owner), c.sizeof(owner)))
    finally:
        n.close(tok)
    if _Native().owner != n.user:
        raise RuntimeError('test process default owner differs from TokenUser')
    return True


@unittest.skipUnless(os.name == 'nt', 'requires native Windows NTFS and DPAPI')
class WindowsQuality05(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        changed = set_runner_private_token_owner()
        print('QRYPTPATH_TEST_PROCESS_TOKEN_OWNER_NORMALIZED', changed, flush=True)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = create_windows_private_root(self.base / 'private', authorized=True)
        self.path = self.root / 'index.qpi'
        self.key = wrap_dpapi(secrets.token_bytes(32), ORG, authorized=True)

    def index(self, **params):
        kw = {'path': self.path, 'tenant': ORG, 'wrapped_key': self.key, 'authorized': True}
        kw.update(params)
        return WindowsEncryptedQualityIndex(**kw)

    def test_native_io_provenance_scope_and_integrity(self):
        row = dict(sha256='a' * 64, public_key_oid='1.2.840.113549.1.1.1',
                   signature_oid='1.2.840.113549.1.1.11')
        fixture = encode(dict(schema='qryptpath-public-certificates-1', total=1, rows=[row]))
        with self.index(create=True) as ix:
            self.assertEqual(ix.add_source(MARK, 'machine', fixture, tenant=ORG, authorized=True), 1)
            self.assertEqual(ix.counts()['observation'], 1)
            self.assertTrue(ix.attest_storage())
            self.assertTrue(ix.verify_integrity())
            self.assertRegex(ix.cipher_version, r'^4\.')
            mod = ix.module_provenance
            self.assertTrue(mod['name'].endswith('.pyd'))
            self.assertRegex(mod['sha256'], r'^[0-9a-f]{64}$')
            self.assertNotIn(MARK.encode(), self.path.read_bytes())
            wal = Path(str(self.path) + '-wal')
            self.assertGreater(wal.stat().st_size, 32)
            self.assertNotIn(MARK.encode(), wal.read_bytes())
            with self.assertRaises(PermissionError):
                ix.backup(self.root / 'backup.qpi', authorized=True)
            with self.assertRaises(PermissionError):
                ix.export_evidence(authorized=True)
            print('QRYPTPATH_WINDOWS_NATIVE', json.dumps({
                'cipher': ix.cipher_version, 'module': mod,
                'sqlite': ix.db.execute('select sqlite_version()').fetchone()[0],
                'wal_bytes': wal.stat().st_size,
            }, sort_keys=True), flush=True)
        self.assertIsNone(ix.db)
        with self.index() as reopened:
            self.assertEqual(reopened.counts()['observation'], 1)
        with closing(sqlite3.connect(self.path.as_uri() + '?mode=ro', uri=True)) as db:
            with self.assertRaises(sqlite3.DatabaseError):
                db.execute('SELECT * FROM meta').fetchall()
        with self.assertRaises(ValueError):
            self.index(tenant='other')
        with self.assertRaises(ValueError):
            self.index(wrapped_key=wrap_dpapi(secrets.token_bytes(32), ORG, authorized=True))
        with self.assertRaises(PermissionError):
            self.index(authorized=False)

    def test_refuse_inherited_scope_and_collisions(self):
        ordinary = self.base / 'ordinary'
        ordinary.mkdir()
        with self.assertRaises(PermissionError):
            self.index(path=ordinary / 'index.qpi', create=True)
        self.assertFalse((ordinary / 'index.qpi').exists())
        with self.assertRaises(FileExistsError):
            create_windows_private_root(self.root, authorized=True)
        with self.index(create=True):
            pass
        with self.assertRaises(FileExistsError):
            self.index(create=True)
        with self.index() as check:
            self.assertTrue(check.verify_integrity())

    def test_actual_extra_ntfs_ace_and_hardlink_refused(self):
        with self.index(create=True):
            pass
        linked = self.root / 'linked.qpi'
        os.link(self.path, linked)
        with self.assertRaises(PermissionError):
            self.index()
        linked.unlink()
        util = Path(os.environ['SystemRoot']) / 'System32' / 'icacls.exe'
        subprocess.run([str(util), str(self.path), '/grant', '*S-1-1-0:(R)'],
                       check=True, capture_output=True)
        with self.assertRaises(PermissionError):
            self.index()

    def test_preexisting_sidecar_and_junction_refused(self):
        path = Path(str(self.path) + '-journal')
        path.write_bytes(b'synthetic sidecar')
        with self.assertRaises(FileExistsError):
            self.index(create=True)
        self.assertFalse(self.path.exists())
        path.unlink()
        # mklink /J creates an NTFS junction without symlink privilege.
        cmd = Path(os.environ['SystemRoot']) / 'System32' / 'cmd.exe'
        alias = self.base / 'alias'
        # Only known test-generated name and temp directory; protect cmd metacharacters.
        for p in (alias, self.root):
            if not re.fullmatch(r'[A-Za-z]:[\\A-Za-z0-9_.~ -]+', str(p)):
                self.fail('test junction location contains non-simple path characters')
        subprocess.run([str(cmd), '/d', '/c', 'mklink', '/J', str(alias), str(self.root)],
                       check=True, capture_output=True)
        self.addCleanup(alias.rmdir)
        with self.assertRaises(PermissionError):
            self.index(path=alias / 'index.qpi', create=True)
        self.assertFalse(self.path.exists())
