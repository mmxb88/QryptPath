"""R5.49 service-side real SQLCipher checkpoint gate tests."""
import secrets
import unittest
from unittest.mock import patch

import sqlcipher_portfolio_lab
from qryptpath.msp_anchored_portfolio import AnchoredPortfolio, MutationAnchor
from test_msp_portfolio import document


class MutationLab(unittest.TestCase):
    def setUp(self):
        f = sqlcipher_portfolio_lab.EncryptedPortfolioLab('test_reopen_and_assessment')
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.f = f
        self.context = b'synthetic/managed-portfolio'
        self.old = f.checkpoint()
        rootdir = f.path.parent/'anchor'
        rootdir.mkdir(mode=0o700)
        self.identity = secrets.token_hex(32)
        self.client, self.key = [secrets.token_bytes(32) for _ in range(2)]
        self.root = rootdir/'root.db'
        self.anchor = MutationAnchor.provision(self.root, self.identity, self.client,
            self.key, f.path, f.a, f.s, self.context, self.old)
        self.p = self.reopen()

    def reopen(self):
        f = self.f
        return AnchoredPortfolio(f.path, f.a, f.s, f.clock,
                                 anchor=self.anchor, context=self.context)

    def assert_current(self, generation):
        cp = self.f.checkpoint()
        with self.anchor.guard(self.context, cp):
            pass
        self.assertEqual(self.anchor.read()[0], generation)
        self.assertFalse(self.anchor.read()[2])
        return cp

    def test_write_read_and_reopen(self):
        self.assertEqual(self.p.put(self.f.token, 'a', document('a'), 1), 2)
        self.assert_current(1)
        self.p = self.reopen()
        self.assertEqual(self.p.read(self.f.token, 'a')['revision'], 2)
        self.assert_current(2)

    def test_denied_access_audit_is_anchored(self):
        with self.assertRaises(PermissionError):
            self.p.read(self.f.token, 'b')
        self.assertEqual(self.assert_current(1)['sequence'], self.old['sequence']+1)

    def test_old_portfolio_rejected_after_reopen(self):
        raw = self.f.path.read_bytes()
        self.p.put(self.f.token, 'a', document('a'), 1)
        self.assert_current(1)
        self.f.path.write_bytes(raw)
        with self.assertRaises(PermissionError):
            self.reopen()
        self.assertFalse(self.anchor.read()[2])

    def test_ack_loss_after_commit_stays_pending(self):
        with patch.object(self.anchor, '_finish_mutation', side_effect=OSError('ack lost')):
            with self.assertRaises(OSError):
                self.p.put(self.f.token, 'a', document('a'), 1)
        self.assertEqual(self.f.checkpoint()['sequence'], self.old['sequence']+1)
        self.anchor = MutationAnchor(self.root, self.identity, self.client, self.key)
        self.assertTrue(self.anchor.read()[2])
        with self.assertRaises(PermissionError):
            self.reopen()

    def test_loss_after_reservation_before_commit_stays_pending(self):
        reserve = self.anchor._reserve_mutation
        def interrupt(*args):
            reserve(*args)
            raise OSError('interrupted before local commit')
        with patch.object(self.anchor, '_reserve_mutation', side_effect=interrupt):
            with self.assertRaises(OSError):
                self.p.put(self.f.token, 'a', document('a'), 1)
        self.assertEqual(self.f.checkpoint(), self.old)
        self.assertTrue(self.anchor.read()[2])
        with self.assertRaises(PermissionError):
            self.reopen()

    def test_diagnostic_does_not_advance(self):
        self.p.checkpoint(self.f.admin)
        self.assertEqual(self.assert_current(0), self.old)

    def test_capacity_failure_rolls_back_without_reservation(self):
        with patch('qryptpath.msp_sealed.MAX_ROWS', 0):
            with self.assertRaises(ValueError):
                self.p.put(self.f.token, 'a', document('a'), 1)
        self.assertEqual(self.assert_current(0), self.old)

    def test_standalone_advance_disabled_and_context_bound(self):
        with self.assertRaises(PermissionError):
            self.anchor.advance(self.f.path, self.f.a, self.f.s,
                                self.context, self.old, self.old)
        with self.assertRaises(PermissionError):
            AnchoredPortfolio(self.f.path, self.f.a, self.f.s, self.f.clock,
                              anchor=self.anchor, context=b'wrong')
        self.assertEqual(self.assert_current(0), self.old)
