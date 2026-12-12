import unittest
from dataclasses import replace
from qryptpath.offline_pq_decisions_r9 import ReviewedContext, decide

class Decisions(unittest.TestCase):
    def test_unknown_has_no_candidate(self):
        r = decide(ReviewedContext())
        self.assertEqual(r["workflow"], "inventory_only")
        self.assertEqual(r["replacement_for_evaluation_only"], [])
        self.assertFalse(r["automatic_action"])

    def test_harvest_requires_both_evidence_types(self):
        base = ReviewedContext(use="key_establishment", primitive_family="classical_public_key")
        one = replace(base, confidentiality="long_lived")
        two = replace(one, traffic_capture="credible")
        self.assertNotEqual(decide(one)["priority"], "prioritize_confidentiality_review")
        self.assertEqual(decide(two)["priority"], "prioritize_confidentiality_review")
        self.assertEqual(decide(two)["replacement_for_evaluation_only"], ["ML-KEM"])
        self.assertNotEqual(decide(replace(two, primitive_family="pqc_or_hybrid"))["priority"], "prioritize_confidentiality_review")

    def test_signature_is_not_key_establishment(self):
        base = ReviewedContext(use="signature")
        self.assertEqual(decide(base)["replacement_for_evaluation_only"], ["ML-DSA", "SLH-DSA"])
        self.assertEqual(decide(base)["harvest_now_decrypt_later"], "not_signature_risk")
        with self.assertRaises(ValueError):
            decide(replace(base, confidentiality="long_lived"))

    def test_incompatible_peer_blocks(self):
        ctx = ReviewedContext(use="key_establishment", peers="incompatible", dependencies="compatible_in_lab")
        self.assertEqual(decide(ctx)["compatibility"], "blocked_by_incompatibility")
        with self.assertRaises(ValueError):
            decide(replace(ctx, profile_tested=True))

    def test_no_pilot_without_profile(self):
        ctx = ReviewedContext(use="signature", peers="compatible_in_lab", dependencies="compatible_in_lab")
        with self.assertRaises(ValueError):
            decide(replace(ctx, pilot_observed=True))
        self.assertEqual(decide(replace(ctx, profile_tested=True))["workflow"], "compatibility_observed")
        self.assertEqual(decide(replace(ctx, profile_tested=True,pilot_observed=True))["workflow"], "pilot_observed")

    def test_no_context_link_with_unknown_use(self):
        with self.assertRaises(ValueError):
            decide(ReviewedContext(confidentiality="long_lived"))

if __name__ == "__main__":
    unittest.main()
