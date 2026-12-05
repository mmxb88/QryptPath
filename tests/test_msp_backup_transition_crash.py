"""Real process termination against disposable synthetic SQLite stores."""
import json
import os
import subprocess
import sys
import unittest
from qryptpath.msp_backup_transition import TransitionExternal, TransitionRegistry, recover_transition
from qryptpath.msp_backup_keys import key_id
from qryptpath.msp_backup_diagnostic import diagnose
import test_msp_backup_transition

CHILD = '''
import json, os, sys
from contextlib import contextmanager
from qryptpath.msp_backup_transition import TransitionExternal, TransitionRegistry
from qryptpath.msp_backup_keys import key_id
mode, path, service, identity, client, key, old, new = json.load(sys.stdin)
class External(TransitionExternal):
    def reserve(self, expected, successor):
        super().reserve(expected, successor)
        if mode == 'reserved': os._exit(86)
    def complete(self, expected, successor):
        if mode == 'committed': os._exit(87)
        result = super().complete(expected, successor)
        if mode == 'completed': os._exit(88)
        return result
class Registry(TransitionRegistry):
    @contextmanager
    def _transaction(self):
        with super()._transaction() as record:
            yield record
            if mode == 'uncommitted' and self.external.read()[2]: os._exit(89)
ext = External(service, identity, bytes.fromhex(client), bytes.fromhex(key))
store = Registry(path, ext)
store.change(ext.read(), revoke=key_id(bytes.fromhex(old))) if mode == 'committed' else store.change(ext.read(), new_key=bytes.fromhex(new))
raise SystemExit(1)
'''


@unittest.skipUnless(sys.platform == 'linux', 'Linux process crash lab')
class BackupTransitionCrashTests(unittest.TestCase):
    def setUp(self):
        self.f = test_msp_backup_transition.BackupTransitionTests('test_normal')
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.initial = self.f.ext.read()

    def crash(self, mode, code):
        f = self.f
        payload = [mode, str(f.path), str(f.ext.path), f.f.identity,
                   f.f.client.hex(), f.f.service.hex(), f.f.old.hex(), f.f.new.hex()]
        child = subprocess.run([sys.executable, '-c', CHILD], input=json.dumps(payload),
                               text=True, capture_output=True, timeout=15)
        self.assertEqual(child.returncode, code, child.stderr)
        return TransitionExternal(f.ext.path, f.f.identity, f.f.client, f.f.service)

    def assert_blocked(self, ext):
        pending = (self.initial[0], self.initial[1], True)
        self.assertEqual(ext.read(), pending)
        self.assertEqual(diagnose(self.f.path, ext)['status'], 'pending_same')
        with self.assertRaises(PermissionError): TransitionRegistry(self.f.path, ext)
        with self.assertRaises(PermissionError): recover_transition(self.f.path, ext, pending)
        self.assertEqual(ext.read(), pending)

    def test_exit_after_reservation(self):
        self.assert_blocked(self.crash('reserved', 86))

    def test_exit_after_uncommitted_update(self):
        self.assert_blocked(self.crash('uncommitted', 89))

    def test_exit_after_local_revocation_commit(self):
        ext = self.crash('committed', 87)
        pending = ext.read()
        self.assertTrue(pending[2])
        self.assertEqual(diagnose(self.f.path, ext)['status'], 'pending_different')
        with self.assertRaises(PermissionError): TransitionRegistry(self.f.path, ext)
        result = recover_transition(self.f.path, ext, pending)
        self.assertFalse(result['runtime_authorized'])
        self.assertEqual(TransitionRegistry(self.f.path, ext).read()['policy']['keys'][key_id(self.f.f.old)], 'revoked')
        with self.assertRaises(PermissionError): recover_transition(self.f.path, ext, pending)

    def test_exit_after_external_completion(self):
        ext = self.crash('completed', 88)
        self.assertFalse(ext.read()[2])
        state = TransitionRegistry(self.f.path, ext).read()
        self.assertEqual(state['generation'], self.initial[0]+1)
        self.assertEqual(state['policy']['keys'][key_id(self.f.f.new)], 'active')
        self.assertEqual(state['policy']['keys'][key_id(self.f.f.old)], 'retired')
        with self.assertRaises(PermissionError): recover_transition(self.f.path, ext, (self.initial[0], self.initial[1], True))
