import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from external_freshness import Checkpoint
from pq_freshness import Challenge, respond, _run


class PQTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.key = Path(cls.temp.name) / 'key.pem'
        cls.other = Path(cls.temp.name) / 'other.pem'
        cls.classical = Path(cls.temp.name) / 'classical.pem'
        for path, alg in [(cls.key, 'ML-DSA-65'), (cls.other, 'ML-DSA-65'), (cls.classical, 'ED25519')]:
            _run('genpkey', '-algorithm', alg, '-out', str(path))
        cls.pub = _run('pkey', '-in', str(cls.key), '-pubout', '-outform', 'DER')
        cls.other_pub = _run('pkey', '-in', str(cls.other), '-pubout', '-outform', 'DER')
        cls.classical_pub = _run('pkey', '-in', str(cls.classical), '-pubout', '-outform', 'DER')

    def setUp(self):
        self.latest = Checkpoint('a'*64, 2, 'b'*64)
        self.old = Checkpoint('a'*64, 1, 'c'*64)

    def answer(self, c, latest=None):
        return respond(self.key, self.pub, c.nonce, self.latest.identity, lambda _: latest or self.latest)

    def test_real_signature(self):
        c = Challenge(self.pub, self.latest); r = self.answer(c)
        self.assertEqual(len(r.signature), 3309)
        self.assertEqual(c.verify(r), self.latest)

    def test_replay(self):
        c = Challenge(self.pub, self.latest); r = self.answer(c); c.verify(r)
        with self.assertRaises(PermissionError): c.verify(r)

    def test_cross_challenge(self):
        a, b = Challenge(self.pub, self.latest), Challenge(self.pub, self.latest)
        with self.assertRaises(PermissionError): b.verify(self.answer(a))

    def test_wrong_key(self):
        c = Challenge(self.other_pub, self.latest)
        with self.assertRaises(PermissionError): c.verify(self.answer(c))

    def test_signer_mismatch(self):
        c = Challenge(self.pub, self.latest)
        with self.assertRaises(PermissionError): respond(self.other, self.pub, c.nonce, self.latest.identity, lambda _: self.latest)

    def test_no_classical_downgrade(self):
        with self.assertRaises(ValueError): Challenge(self.classical_pub, self.latest)

    def test_changed_signature(self):
        c = Challenge(self.pub, self.latest); r = self.answer(c)
        with self.assertRaises(PermissionError): c.verify(replace(r, signature=bytes([r.signature[0]^1])+r.signature[1:]))

    def test_changed_checkpoint(self):
        c = Challenge(self.pub, self.latest)
        with self.assertRaises(PermissionError): c.verify(replace(self.answer(c), checkpoint=self.old))

    def test_rollback(self):
        c = Challenge(self.pub, self.old)
        with self.assertRaises(PermissionError): c.verify(self.answer(c))

    def test_fork(self):
        c = Challenge(self.pub, Checkpoint('a'*64, 2, 'd'*64))
        with self.assertRaises(PermissionError): c.verify(self.answer(c))

    def test_missing_authority(self):
        c = Challenge(self.pub, self.latest)
        with self.assertRaises(PermissionError): respond(self.key, self.pub, c.nonce, self.latest.identity, lambda _: None)

    def test_expired_after_verification(self):
        with patch('pq_freshness.time.monotonic_ns', side_effect=[100, 101, 5_000_000_101]):
            c = Challenge(self.pub, self.latest)
            with self.assertRaises(PermissionError): c.verify(self.answer(c))

    def test_failed_attempt_consumes(self):
        c = Challenge(self.pub, self.latest); r = self.answer(c)
        with self.assertRaises(PermissionError): c.verify(None)
        with self.assertRaises(PermissionError): c.verify(r)

    def test_concurrent(self):
        c = Challenge(self.pub, self.latest); r = self.answer(c)
        def attempt(_):
            try: c.verify(r); return True
            except PermissionError: return False
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(attempt, range(32))), 1)

    def test_authority_rollback_limit(self):
        c = Challenge(self.pub, self.old)
        self.assertEqual(c.verify(self.answer(c, self.old)), self.old)

if __name__ == '__main__': unittest.main()
