"""Synthetic tests for the declared dependency explorer."""
import unittest

from qryptpath.offline_dependency_desktop import DependencyIndex


class DependencyViewTests(unittest.TestCase):
    def test_orients_edges_without_inference(self):
        rows = [
            dict(id="client", dependencies=["gateway"], algorithm="X25519"),
            dict(id="ca", dependencies=[], algorithm="RSA"),
            dict(id="gateway", dependencies=["ca"], algorithm="ECDH"),
            dict(id="isolated", dependencies=[], algorithm="Unknown"),
        ]
        graph = DependencyIndex(rows)
        self.assertEqual(graph.neighbors("gateway"), (("ca",), ("client",)))
        self.assertEqual(graph.neighbors("ca"), ((), ("gateway",)))
        self.assertEqual(graph.neighbors("isolated"), ((), ()))
        self.assertEqual(graph.matching("  rsa "), ["ca"])
        self.assertEqual(graph.matching("GATE"), ["gateway"])

    def test_refuses_unknown_or_duplicate_members(self):
        row = dict(id="same", dependencies=[], algorithm="RSA")
        with self.assertRaises(ValueError):
            DependencyIndex([row, row])
        with self.assertRaises(ValueError):
            DependencyIndex([{**row, "dependencies": ["foreign"]}])
