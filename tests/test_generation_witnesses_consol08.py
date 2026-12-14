import json
import os
from dataclasses import replace
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from qryptpath.continuity_consol03 import Generation
from qryptpath.generation_authority_consol04 import canonical, provision, signed_request
from qryptpath.generation_review_consol07 import GenerationNotVerified
from qryptpath.generation_witnesses_consol08 import PinnedAuthority, verify_two_current_generations


@unittest.skipUnless(os.name == "posix", "POSIX C04 authority lab only")
class WitnessTests(unittest.TestCase):
    def setUp(self):
        self.head = Generation("trial_org", 1, "0" * 64, "1" * 64, 1)
        self.inputs = []

    def peer(self, head):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        writer = Ed25519PrivateKey.generate()
        issuer = provision(root, head.tenant, head, writer.public_key().public_bytes_raw())
        db = root / "generations.sqlite3"
        self.inputs.append((db, db.read_bytes()))

        def fetch(*, tenant, challenge, deadline):
            envelope = signed_request(writer, {"op": "head", "tenant": tenant, "challenge": challenge})
            run = subprocess.run(
                [sys.executable, "-m", "qryptpath.generation_authority_consol04", "--lab-authority", str(root)],
                input=canonical(envelope), capture_output=True, check=True, timeout=max(0, deadline - monotonic())
            )
            if len(run.stdout) > 8192:
                raise ValueError
            return json.loads(run.stdout)
        return PinnedAuthority(issuer, fetch)

    def test_two_separate_processes_agree_without_writing(self):
        first, second = self.peer(self.head), self.peer(self.head)
        self.assertEqual(verify_two_current_generations(self.head, first, second), self.head)
        for path, original in self.inputs:
            self.assertEqual(path.read_bytes(), original)

    def test_one_divergent_authentic_head_blocks(self):
        first, second = self.peer(self.head), self.peer(replace(self.head, payload_sha256="2" * 64))
        with self.assertRaises(GenerationNotVerified):
            verify_two_current_generations(self.head, first, second)

    def test_same_pin_is_refused_before_contact(self):
        first = self.peer(self.head)
        def unexpected(**_):
            self.fail("misconfigured authority must not be contacted")
        first = replace(first, fetch_head=unexpected)
        with self.assertRaises(GenerationNotVerified):
            verify_two_current_generations(self.head, first, first)

    def test_unavailable_or_substituted_authority_blocks(self):
        first, second = self.peer(self.head), self.peer(self.head)
        def offline(**_):
            raise ConnectionError
        for fetch in (offline, first.fetch_head):
            with self.subTest(fetch=fetch.__name__), self.assertRaises(GenerationNotVerified):
                verify_two_current_generations(self.head, first, replace(second, fetch_head=fetch))

    def test_one_shared_budget_blocks_second_attempt(self):
        first, second = self.peer(self.head), self.peer(self.head)
        calls = []
        def too_late(expected, pin, read, *, ttl):
            read(tenant=self.head.tenant, challenge="1"*64, deadline=5)
        def record(**_):
            calls.append("contact")
        first = replace(first, fetch_head=record)
        second = replace(second, fetch_head=record)
        with (
            patch("qryptpath.generation_witnesses_consol08.verify_current_generation", side_effect=too_late),
            patch("qryptpath.generation_witnesses_consol08.time.monotonic", side_effect=[1, 1, 2, 4]),
            self.assertRaises(GenerationNotVerified),
        ):
            verify_two_current_generations(self.head, first, second)
        self.assertEqual(calls, ["contact"])
