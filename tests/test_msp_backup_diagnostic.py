import shutil
import sqlite3
import sys
import unittest
from unittest.mock import patch
from qryptpath.msp_backup_diagnostic import diagnose
import test_msp_backup_registry


@unittest.skipUnless(sys.platform == 'linux', 'Linux backup diagnostic lab')
class BackupDiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.f = test_msp_backup_registry.BackupRegistryTests('test_persistence')
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()

    def check(self, status):
        f = self.f
        before = (f.path.read_bytes(), f.ext.path.read_bytes())
        result = diagnose(f.path, f.ext)
        self.assertEqual(result['status'], status)
        self.assertFalse(result['recovery_authorized'])
        self.assertFalse(result['runtime_authorized'])
        self.assertEqual(before, (f.path.read_bytes(), f.ext.path.read_bytes()))

    def test_ready(self):
        self.check('ready_match')

    def test_pending_same(self):
        self.f.ext.claim(self.f.expected())
        self.check('pending_same')

    def test_pending_different(self):
        f = self.f
        with patch.object(f.ext, 'finish', side_effect=RuntimeError('interrupted')):
            with self.assertRaises(RuntimeError): f.store.change(f.expected(), new_key=f.new)
        self.check('pending_different')
        with self.assertRaises(PermissionError): f.store.read()

    def test_rollback(self):
        f = self.f
        saved = f.path.with_suffix('.old'); shutil.copyfile(f.path, saved)
        f.store.change(f.expected(), new_key=f.new)
        shutil.copyfile(saved, f.path)
        self.check('ready_mismatch')

    def test_schema_tamper(self):
        with sqlite3.connect(self.f.path) as db: db.execute('CREATE TABLE extra(a)')
        db.close()
        with self.assertRaises(ValueError): diagnose(self.f.path, self.f.ext)

    def test_changed_external(self):
        f = self.f; current = f.expected()
        with patch.object(f.ext, 'read', side_effect=[current, (current[0],current[1],True)]):
            with self.assertRaises(PermissionError): diagnose(f.path, f.ext)

    def test_invalid_external(self):
        f = self.f
        with patch.object(f.ext, 'read', return_value=(True, '0'*64, False)):
            with self.assertRaises(ValueError): diagnose(f.path, f.ext)

    def test_missing_file(self):
        p = self.f.path.with_suffix('.missing')
        with self.assertRaises(sqlite3.OperationalError): diagnose(p, self.f.ext)
        self.assertFalse(p.exists())
