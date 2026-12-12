import unittest
from dataclasses import replace
from policy import Decision, Snapshot, VerifiedRelease, confirm, plan

A, B, C = (hexchar * 64 for hexchar in ("a", "b", "c"))
BASE = Snapshot(10, A, 7, 5, 3, C, 8)
REPAIR = VerifiedRelease(A, 7, (3,), True, True, True)
ROLLBACK = VerifiedRelease(B, 6, (3,), True, True, True)


class InstallerPolicyTest(unittest.TestCase):
    def decide(self, mode="repair", obs=BASE, target=REPAIR, **kwargs):
        return plan(mode, obs, target, **dict({"quiescent": True, "isolated_stage": True}, **kwargs))

    def verify(self, decision, reread=BASE, digest=A, **kwargs):
        return confirm(decision, reread, staged_digest=digest, **dict({
            "quiescent": True, "verified_lease": True, "durable_outcome_known": True,
        }, **kwargs))

    def test_repair_preserves_data_schedule_and_floor(self):
        d = self.decide()
        self.assertTrue(d.allowed)
        self.assertEqual(d.proposed, replace(BASE, epoch=11))
        self.assertEqual(self.verify(d), "READY_TO_SWITCH_APPLICATION_ONLY")

    def test_rollback_switches_code_only(self):
        d = self.decide("rollback", target=ROLLBACK)
        self.assertTrue(d.allowed)
        self.assertEqual(d.proposed, replace(BASE, epoch=11, active_digest=B, current_rank=6))
        self.assertEqual(self.verify(d, digest=B), "READY_TO_SWITCH_APPLICATION_ONLY")

    def test_same_rank_other_hash_is_not_repair(self):
        self.assertEqual(self.decide(target=replace(REPAIR, digest=B)).reason, "NOT_EXACT_REPAIR")

    def test_unsigned_corrupt_or_disallowed_target_denied(self):
        for fact in ("trusted_pin", "tree_verified", "distribution_authorized"):
            with self.subTest(fact=fact):
                self.assertEqual(self.decide(target=replace(REPAIR, **{fact: False})).reason, "TARGET_NOT_VERIFIED")

    def test_downgrade_floor_and_schema(self):
        self.assertEqual(self.decide("rollback", target=replace(ROLLBACK, rank=4)).reason, "SECURITY_FLOOR")
        self.assertEqual(self.decide("rollback", target=replace(ROLLBACK, schemas=(2,))).reason, "DATA_SCHEMA_INCOMPATIBLE")

    def test_rollback_requires_older_distinct_release(self):
        self.assertEqual(self.decide("rollback").reason, "NOT_OLDER_DISTINCT_RELEASE")
        self.assertEqual(self.decide("rollback", target=replace(ROLLBACK, digest=A)).reason, "NOT_OLDER_DISTINCT_RELEASE")

    def test_unsafe_stage_or_running_worker_rejected(self):
        for fact in ("quiescent", "isolated_stage"):
            self.assertFalse(self.decide(**{fact: False}).allowed)

    def test_invalid_or_ambiguous_metadata_rejected(self):
        for obs in (replace(BASE, epoch=True), replace(BASE, data_boundary_digest="../"), replace(BASE, data_schema=-1)):
            self.assertEqual(self.decide(obs=obs).reason, "INVALID_METADATA")

    def test_concurrent_publication_or_data_change_or_new_schedule_refused(self):
        d = self.decide()
        for obs in (replace(BASE, epoch=11), replace(BASE, data_boundary_digest=B), replace(BASE, schedule_epoch=9)):
            self.assertEqual(self.verify(d, reread=obs), "STALE_OR_CHANGED")
        self.assertEqual(self.verify(d, digest=B), "STALE_OR_CHANGED")

    def test_lost_lease_or_resumed_worker_blocks(self):
        d = self.decide()
        self.assertEqual(self.verify(d, verified_lease=False), "LOST_EXCLUSIVITY")
        self.assertEqual(self.verify(d, quiescent=False), "LOST_EXCLUSIVITY")

    def test_unknown_durability_forbids_blind_retry(self):
        self.assertEqual(self.verify(self.decide(), durable_outcome_known=False), "RECOVER_MANUALLY_DO_NOT_RETRY")


if __name__ == "__main__":
    unittest.main(verbosity=2)
