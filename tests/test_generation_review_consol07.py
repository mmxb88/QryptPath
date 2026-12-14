import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from qryptpath.continuity_consol03 import Generation
from qryptpath.generation_authority_consol04 import provision, serve, signed_request
from qryptpath.generation_review_consol07 import GenerationNotVerified, verify_current_generation


@unittest.skipUnless(os.name == "posix", "C04 authority lab is POSIX only")
class GenerationReviewTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.writer = Ed25519PrivateKey.generate()
        self.head = Generation("test_tenant", 1, "0" * 64, "a" * 64, 1)
        self.issuer = provision(self.root, self.head.tenant, self.head, self.writer.public_key().public_bytes_raw())

    def fetch(self, *, tenant, challenge, deadline):
        return serve(self.root, signed_request(self.writer,
                     {"op": "head", "tenant": tenant, "challenge": challenge}))

    def test_verified_read_never_changes_authority_database(self):
        db = self.root / "generations.sqlite3"
        original = db.read_bytes()
        self.assertEqual(verify_current_generation(self.head, self.issuer, self.fetch), self.head)
        self.assertEqual(db.read_bytes(), original)

    def test_wrong_pinned_issuer_and_unavailable_transport(self):
        with self.assertRaises(GenerationNotVerified):
            verify_current_generation(self.head, b"\x00" * 32, self.fetch)
        def offline(**_):
            raise ConnectionError("private transport details")
        with self.assertRaisesRegex(GenerationNotVerified, "^independent generation not verified$"):
            verify_current_generation(self.head, self.issuer, offline)

    def test_stale_reply_and_tampering_are_refused(self):
        replies = []
        def retain(**kwargs):
            replies.append(self.fetch(**kwargs))
            return replies[-1]
        verify_current_generation(self.head, self.issuer, retain)
        with self.assertRaises(GenerationNotVerified):
            verify_current_generation(self.head, self.issuer, lambda **_: replies[0])
        def tamper(**kwargs):
            reply = self.fetch(**kwargs)
            reply["body"]["head"]["payload_sha256"] = "b" * 64
            return reply
        with self.assertRaises(GenerationNotVerified):
            verify_current_generation(self.head, self.issuer, tamper)

    def test_exact_state_required_including_organization_and_schema(self):
        for field, value in (("tenant", "other"), ("generation", 2), ("schema", 2),
                             ("predecessor_sha256", "2"*64), ("payload_sha256", "3"*64)):
            with self.subTest(field=field), self.assertRaises(GenerationNotVerified):
                verify_current_generation(replace(self.head, **{field: value}), self.issuer, self.fetch)

    def test_late_response_fails_closed(self):
        with patch("qryptpath.generation_authority_consol04.time.monotonic", side_effect=[1, 5]):
            with self.assertRaises(GenerationNotVerified):
                verify_current_generation(self.head, self.issuer, self.fetch)
