import json
import threading
import unittest
from qryptpath.professional_session_consol06 import BoundIdentity, ProfessionalSession


class Contract(unittest.TestCase):
    def setUp(self):
        self.projection = dict(schema="qryptpath-subscription-r23", subject="subject-1",
            organization="org1", offer="professional", state="active",
            checked_at=990, period_start=500, period_end=1500,
            cancel_at_period_end=False, features=["managed-reports"])
        self.count = 0

    def reader(self, token):
        self.count += 1
        return json.dumps(self.projection).encode()

    def new(self, fetch=None, **kw):
        return ProfessionalSession(BoundIdentity("subject-1","org1"), "keycloak.TEST",
            fetch or self.reader, wall=lambda:1000, **kw)

    def test_fresh_rechecks_and_never_admin(self):
        session = self.new()
        first = session.guard("managed-reports")
        self.assertEqual((first.tenant, first.role), ("org1", "reviewer"))
        self.assertEqual(first, session.guard("managed-reports"))
        self.assertEqual(self.count, 2)

    def test_provider_scope_mismatch_is_sticky(self):
        for field, value in (("subject","foreign"),("organization","another"),
                             ("state","refunded"),("checked_at",979),
                             ("checked_at",1001),("period_end",1000)):
            with self.subTest(field=field,value=value):
                session = self.new()
                original = self.projection[field]
                self.projection[field] = value
                with self.assertRaises(PermissionError):
                    session.guard("managed-reports")
                self.projection[field] = original
                with self.assertRaises(PermissionError):
                    session.guard("managed-reports")

    def test_msp_feature_requires_msp_entitlement(self):
        with self.assertRaises(PermissionError):
            self.new().guard("fleet-supervision")
        self.projection["features"].append("fleet-supervision")
        with self.assertRaises(PermissionError):
            self.new().guard("fleet-supervision")
        self.projection["offer"] = "msp"
        self.assertEqual(self.new().guard("fleet-supervision").role, "reviewer")

    def test_ambiguity_and_bounds(self):
        for raw in (b'{"x":1,"x":2}', b' ' * 8193, b"{}", b"\xff"):
            with self.subTest(size=len(raw)):
                with self.assertRaises(PermissionError):
                    self.new(lambda _:raw).guard("managed-reports")
        elapsed = iter((1, 10))
        with self.assertRaises(PermissionError):
            self.new(mono=lambda:next(elapsed)).guard("managed-reports")

    def test_provider_error_and_revoke_during_read(self):
        def offline(_):
            raise OSError("sensitive transport message")
        with self.assertRaisesRegex(PermissionError, "^professional session locked$"):
            self.new(offline).guard("managed-reports")
        inside, proceed = threading.Event(), threading.Event()
        result = []
        def slow(token):
            inside.set()
            proceed.wait(3)
            return self.reader(token)
        s = self.new(slow)
        def worker():
            try:
                result.append(s.guard("managed-reports"))
            except PermissionError:
                result.append("denied")
        thread = threading.Thread(target=worker)
        thread.start()
        try:
            self.assertTrue(inside.wait(2))
            s.revoke()
        finally:
            proceed.set()
            thread.join(3)
        self.assertEqual(result, ["denied"])


if __name__ == "__main__":
    unittest.main()
