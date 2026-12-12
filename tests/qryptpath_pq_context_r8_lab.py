import unittest,datetime as dt
from qryptpath.offline_pq_context_r8 import certificate_assessment,planning_references,FIPS203,FIPS204,FIPS205
NOW=dt.datetime(2026,12,12,tzinfo=dt.timezone.utc)
class Test(unittest.TestCase):
 def test_no_guessed_usage(self):
  x=certificate_assessment(dict(not_before="2020-01-01T00:00:00Z",not_after="2026-01-01T00:00:00Z",
    public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.5",key_bits=1024),NOW)
  self.assertEqual(x["classical_review"],["expired","rsa_key_below_2048_review","legacy_signature_review"])
  self.assertEqual(x["usage"],"not_observed")
  self.assertIsNone(x["automatic_replacement"])
  self.assertFalse(x["proven_vulnerability"])
 def test_standards_have_disjoint_use(self):
  self.assertEqual(planning_references("verified_key_establishment")["standards"],[FIPS203])
  self.assertEqual(planning_references("verified_signature")["standards"],[FIPS204,FIPS205])
  self.assertEqual(planning_references()["standards"],[])
if __name__=="__main__":unittest.main()
