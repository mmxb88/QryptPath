import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from external_freshness import Checkpoint
from signed_freshness import Challenge, respond


class SignedTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.latest = Checkpoint('a'*64, 2, 'b'*64)
        self.old = Checkpoint('a'*64, 1, 'c'*64)

    def challenge(self, local=None):
        return Challenge(self.key.public_key(), local or self.latest)

    def answer(self, challenge, latest=None, key=None):
        return respond(key or self.key, challenge.nonce, self.latest.identity,
                       lambda identity: latest or self.latest)

    def test_valid(self):
        c = self.challenge()
        self.assertEqual(c.verify(self.answer(c)), self.latest)

    def test_reuse(self):
        c = self.challenge(); r = self.answer(c)
        c.verify(r)
        with self.assertRaises(PermissionError): c.verify(r)

    def test_cross_challenge_replay(self):
        a, b = self.challenge(), self.challenge()
        self.assertNotEqual(a.nonce, b.nonce)
        with self.assertRaises(PermissionError): b.verify(self.answer(a))

    def test_wrong_key(self):
        c = self.challenge()
        with self.assertRaises(PermissionError): c.verify(self.answer(c, key=Ed25519PrivateKey.generate()))

    def test_tampered_checkpoint(self):
        c = self.challenge()
        with self.assertRaises(PermissionError): c.verify(replace(self.answer(c), checkpoint=self.old))

    def test_tampered_signature(self):
        c = self.challenge(); r = self.answer(c)
        with self.assertRaises(PermissionError): c.verify(replace(r, signature=bytes([r.signature[0]^1])+r.signature[1:]))

    def test_rollback(self):
        c = self.challenge(self.old)
        with self.assertRaises(PermissionError): c.verify(self.answer(c))

    def test_fork(self):
        c = self.challenge(Checkpoint('a'*64, 2, 'd'*64))
        with self.assertRaises(PermissionError): c.verify(self.answer(c))

    def test_ahead(self):
        c = self.challenge(Checkpoint('a'*64, 3, 'd'*64))
        with self.assertRaises(PermissionError): c.verify(self.answer(c))

    def test_wrong_identity(self):
        c = self.challenge(Checkpoint('d'*64, 2, 'b'*64))
        with self.assertRaises(PermissionError): c.verify(self.answer(c))

    def test_authority_unavailable(self):
        c = self.challenge()
        with self.assertRaises(PermissionError): respond(self.key, c.nonce, self.latest.identity, lambda _: None)

    def test_authority_wrong_identity(self):
        c = self.challenge()
        with self.assertRaises(PermissionError): respond(self.key, c.nonce, 'd'*64, lambda _: self.latest)

    def test_malformed_nonce(self):
        with self.assertRaises(ValueError): respond(self.key, b'x', self.latest.identity, lambda _: self.latest)

    def test_timeout(self):
        with patch('signed_freshness.time.monotonic_ns', side_effect=[100, 5_000_000_101]):
            c = self.challenge()
            with self.assertRaises(PermissionError): c.verify(self.answer(c))

    def test_clock_regression(self):
        with patch('signed_freshness.time.monotonic_ns', side_effect=[100, 99]):
            c = self.challenge()
            with self.assertRaises(PermissionError): c.verify(self.answer(c))

    def test_failed_attempt_consumes(self):
        c = self.challenge(); r = self.answer(c)
        with self.assertRaises(PermissionError): c.verify(None)
        with self.assertRaises(PermissionError): c.verify(r)

    def test_concurrent_consumption(self):
        c = self.challenge(); r = self.answer(c)
        def attempt(_):
            try: c.verify(r); return True
            except PermissionError: return False
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(attempt, range(32))), 1)

    def test_authority_rollback_limitation(self):
        c = self.challenge(self.old)
        self.assertEqual(c.verify(self.answer(c, latest=self.old)), self.old)

if __name__ == '__main__': unittest.main()
