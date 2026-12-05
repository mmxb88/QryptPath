import secrets
import sys
import unittest
from qryptpath.msp_backup_keys import initialize, reference, change, key_id, stage_backup, finish_backup
import test_msp_backup_intent


@unittest.skipUnless(sys.platform == 'linux', 'Linux receipt lab')
class BackupKeysTests(unittest.TestCase):
    def setUp(self):
        self.fixture = test_msp_backup_intent.BackupIntentTests('test_stage_and_retry')
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.old = self.fixture.backup
        self.new = secrets.token_bytes(32)
        self.policy = initialize(self.old)
        self.ref = reference(self.policy)

    def stage(self, policy, ref, key):
        f = self.fixture
        return stage_backup(policy, ref, f.data, f.receipts, f.name, f.raw,
                            f.state, key, f.key, f.context, f.cp)

    def finish(self, policy, ref, key):
        f = self.fixture
        return finish_backup(policy, ref, f.data, f.receipts, f.name,
                             f.state, key, f.key, f.context, f.cp)

    def rotate(self):
        return change(self.policy, self.ref, new_key=self.new)

    def test_active_roundtrip(self):
        self.stage(self.policy, self.ref, self.old)
        self.assertTrue(self.finish(self.policy, self.ref, self.old)['created'])

    def test_rotation(self):
        p = self.rotate(); r = reference(p)
        self.assertEqual(p['keys'][key_id(self.old)], 'retired')
        self.assertEqual(p['keys'][key_id(self.new)], 'active')
        self.assertEqual(self.policy['epoch'], 1)
        with self.assertRaises(PermissionError): self.stage(p, r, self.old)
        self.stage(p, r, self.new)
        self.assertTrue(self.finish(p, r, self.new)['created'])

    def test_retired_recovery(self):
        self.stage(self.policy, self.ref, self.old)
        p = self.rotate()
        self.assertTrue(self.finish(p, reference(p), self.old)['created'])

    def test_revoked_recovery_denied(self):
        self.stage(self.policy, self.ref, self.old)
        p = self.rotate(); p = change(p, reference(p), revoke=key_id(self.old))
        with self.assertRaises(PermissionError): self.finish(p, reference(p), self.old)
        self.assertFalse(self.fixture.final.exists())

    def test_rollback_or_tamper(self):
        p = self.rotate(); r = reference(p)
        with self.assertRaises(PermissionError): self.stage(self.policy, r, self.old)
        p['keys'][key_id(self.old)] = 'revoked'
        with self.assertRaises(PermissionError): self.stage(p, r, self.new)

    def test_no_reuse(self):
        p = self.rotate(); p = change(p, reference(p), revoke=key_id(self.old))
        with self.assertRaises(ValueError): change(p, reference(p), new_key=self.old)
        with self.assertRaises(ValueError): change(p, reference(p), revoke=key_id(self.old))

    def test_no_active_key(self):
        p = change(self.policy, self.ref, revoke=key_id(self.old))
        with self.assertRaises(PermissionError): self.stage(p, reference(p), self.old)
        p = change(p, reference(p), new_key=self.new)
        self.stage(p, reference(p), self.new)

    def test_wrong_key_or_reference(self):
        self.stage(self.policy, self.ref, self.old)
        with self.assertRaises(PermissionError): self.finish(self.policy, self.ref, self.new)
        with self.assertRaises(ValueError): self.finish(self.policy, '', self.old)
        with self.assertRaises(PermissionError): change(self.policy, '0'*64, new_key=self.new)
