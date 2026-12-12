import unittest,json
from qryptpath.offline_inventory_cbom_r8 import build_anonymous_cbom
def observed():
  return dict(sha256="a"*64,status="parsed",signature_oid="1.2.840.113549.1.1.11",
      public_key_oid="1.2.840.113549.1.1.1",key_bits=2048,not_before="2026-01-01T00:00:00+00:00",
      not_after="2028-01-01T00:00:00+00:00",subject="synthetic-test-identifier",issuer="not-for-export")
def snapshot(r):
  return {"head":{"internal-ambiguous-identifier":{"sequence":9,"snapshot":{"evidence":{"complete":True,"rows":[r]}}}}}
class Tests(unittest.TestCase):
  def test_anonymous(self):
    b=build_anonymous_cbom(snapshot(observed()))
    raw=json.dumps(b)
    for forbidden in ("a"*64,"internal-ambiguous-identifier","synthetic-test-identifier","not-for-export"):
      self.assertNotIn(forbidden,raw)
    self.assertEqual(b["specVersion"],"1.6")
    self.assertEqual(len(b["components"]),2)
    self.assertEqual(b["components"][1]["cryptoProperties"]["certificateProperties"]["signatureAlgorithmRef"],"signature-1")
  def test_rejects_malformed(self):
    for row in (observed()|{"signature_oid":"host.test"},observed()|{"not_before":"2029-01-01Z"},observed()|{"status":"incomplete"}):
      with self.assertRaises(ValueError):build_anonymous_cbom(snapshot(row))
if __name__=="__main__":unittest.main()
