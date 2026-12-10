"""Local owner credentials and durable consent; native SQLite, synthetic owners."""
import tempfile
import unittest
from pathlib import Path
from commercial_lab.msp_portfolio import DurableDelegations
from commercial_lab.owner_consent import OwnerConsent
from commercial_lab.test_webhook_inbox import ACCOUNT,NOW

class OwnerConsentTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/"delegations.sqlite"
        self.d=DurableDelegations(self.db,account=ACCOUNT)
        self.now=NOW
        self.auth=OwnerConsent(self.d,clock=lambda:self.now)
        self.addCleanup(self.auth.close)
        self.a=self.auth.issue(owner="owner_a",ttl=60,authorized=True)
        self.b=self.auth.issue(owner="owner_b",ttl=60,authorized=True)
    def grant(self,credential):
        self.auth.grant(credential,msp="msp_a",machines=["machine_a"],
                        expires=NOW+300,consent=True)
    def snapshot(self,owner):
        return self.d.snapshot(msp="msp_a",owners=[owner],now=self.now)
    def test_identity_derived_from_credential(self):
        self.grant(self.a)
        self.assertEqual(self.snapshot("owner_a")[0].owner,"owner_a")
        with self.assertRaises(PermissionError):self.snapshot("owner_b")
        self.assertFalse(self.auth.revoke(self.b,msp="msp_a",consent=True))
        self.assertEqual(self.snapshot("owner_a")[0].machines,("machine_a",))
    def test_consent_and_enrollment_required(self):
        with self.assertRaises(PermissionError):
            self.auth.issue(owner="owner_c",ttl=60)
        with self.assertRaises(PermissionError):
            self.auth.grant(self.a,msp="msp_a",machines=["machine_a"],expires=NOW+300)
        with self.assertRaises(PermissionError):
            self.auth.revoke(self.a,msp="msp_a")
    def test_expiry_and_clock_rollback(self):
        self.now=NOW+60
        with self.assertRaises(PermissionError):self.grant(self.a)
        self.now=NOW+1
        with self.assertRaises(PermissionError):self.grant(self.a)
    def test_revocation_persists_across_registry_restart(self):
        self.grant(self.a)
        self.assertTrue(self.auth.revoke(self.a,msp="msp_a",consent=True))
        restarted=DurableDelegations(self.db,account=ACCOUNT)
        with self.assertRaises(PermissionError):
            restarted.snapshot(msp="msp_a",owners=["owner_a"],now=self.now)
    def test_restart_invalidates_credentials_not_delegations(self):
        self.grant(self.a)
        other=OwnerConsent(self.d,clock=lambda:self.now)
        self.addCleanup(other.close)
        with self.assertRaises(PermissionError):
            other.revoke(self.a,msp="msp_a",consent=True)
        self.assertEqual(self.snapshot("owner_a")[0].owner,"owner_a")
    def test_operator_credential_revocation(self):
        self.assertTrue(self.auth.revoke_credential(self.a,authorized=True))
        with self.assertRaises(PermissionError):self.grant(self.a)
        self.grant(self.b)
        self.assertEqual(self.snapshot("owner_b")[0].owner,"owner_b")
    def test_no_plaintext_credentials_in_registry(self):
        self.assertNotIn(self.a.encode(),self.auth._credentials)
        self.assertTrue(all(type(k) is bytes and len(k)==32 for k in self.auth._credentials))
        self.assertNotIn(self.a,repr(self.auth._credentials))
        self.auth.close()
        with self.assertRaises(PermissionError):self.grant(self.a)

if __name__=="__main__":unittest.main()
