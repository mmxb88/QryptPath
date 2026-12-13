"""Synthetic state tests; native Windows widget and storage checks are separate."""
import unittest

from qryptpath.desktop_guided_review_06 import _GuidedModel
from qryptpath.desktop_review_04 import Grant, PAGE


class Fixture:
    def __init__(self):
        self.grant = Grant("organization-a", "reviewer", "first")
        self.reads = []

    def scope(self):
        return self.grant

    def encrypted(self):
        return True

    def inventory(self, grant, after):
        if grant != self.grant:
            raise PermissionError("changed fixture")
        self.reads.append((grant, after))
        return [{"oid": i, "kind": "certificate", "identity": str(i)}
                for i in range(after + 1, min(PAGE + 2, after + PAGE + 2))]


class GuidedScope06(unittest.TestCase):
    def test_bounded_next_page_and_refuse_changed_grant(self):
        fixture = Fixture()
        model = _GuidedModel(fixture, fixture.scope)
        self.assertEqual(fixture.reads, [])
        self.assertEqual(len(model.inventory()), PAGE)
        self.assertEqual(model.next_after, PAGE)
        self.assertEqual([r["oid"] for r in model.more()], [PAGE + 1])
        self.assertIsNone(model.next_after)
        fixture.grant = Grant("organization-b", "reviewer", "second")
        with self.assertRaises(PermissionError):
            model.inventory()
        self.assertTrue(model.closed)
        self.assertEqual(model.rows, [])
        self.assertEqual(len(fixture.reads), 2)
