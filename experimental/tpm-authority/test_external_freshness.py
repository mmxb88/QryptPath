import unittest
from external_freshness import Checkpoint, require_fresh

class FreshnessTests(unittest.TestCase):
    def setUp(self):
        self.latest = Checkpoint('a'*64, 2, 'b'*64)

    def test_exact(self):
        self.assertEqual(require_fresh(Checkpoint('a'*64, 2, 'b'*64), self.latest), self.latest)

    def test_missing(self):
        with self.assertRaises(PermissionError): require_fresh(self.latest, None)

    def test_rollback(self):
        with self.assertRaises(PermissionError): require_fresh(Checkpoint('a'*64, 1, 'c'*64), self.latest)

    def test_unrecorded_advance(self):
        with self.assertRaises(PermissionError): require_fresh(Checkpoint('a'*64, 3, 'c'*64), self.latest)

    def test_fork_same_sequence(self):
        with self.assertRaises(PermissionError): require_fresh(Checkpoint('a'*64, 2, 'c'*64), self.latest)

    def test_other_identity(self):
        with self.assertRaises(PermissionError): require_fresh(Checkpoint('c'*64, 2, 'b'*64), self.latest)

    def test_untyped(self):
        with self.assertRaises(PermissionError): require_fresh(self.latest, ('a'*64, 2, 'b'*64))

    def test_malformed(self):
        for fields in [('A'*64, 2, 'b'*64), ('a'*64, True, 'b'*64), ('a'*64, -1, 'b'*64), ('a'*64, 256, 'b'*64), ('a'*64, 2, 'b'*63), ('a'*64, 2, b'b'*64)]:
            with self.subTest(fields=fields), self.assertRaises(ValueError): Checkpoint(*fields)

    def test_shared_rollback_limitation(self):
        old = Checkpoint('a'*64, 1, 'c'*64)
        # Both views rolled back: equality cannot establish freshness.
        self.assertEqual(require_fresh(old, old), old)

if __name__ == '__main__': unittest.main()
