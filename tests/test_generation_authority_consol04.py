import copy
from dataclasses import asdict
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from qryptpath.continuity_consol03 import Generation
from qryptpath.generation_authority_consol04 import (
    OneUseChallenge, intent_digest, provision, signed_request
)


@unittest.skipUnless(os.name == "posix", "POSIX authority laboratory")
class GenerationAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.writer = Ed25519PrivateKey.generate()
        self.issuer = provision(self.root, "a", Generation("a", 1, "0"*64, "1"*64, 1),
                                self.writer.public_key().public_bytes_raw())

    def call(self, body, writer=None, crash=False):
        entry = [sys.executable, "-B", "-m", "qryptpath.generation_authority_consol04",
                 "--lab-authority", str(self.root)]
        if crash:
            entry = [sys.executable, "-B", "-c",
                     "import json,os,sys; from pathlib import Path; "
                     "from qryptpath.generation_authority_consol04 import serve; "
                     "serve(Path(sys.argv[1]),json.load(sys.stdin),after_commit=lambda:os._exit(79))",
                     str(self.root)]
        return subprocess.run(entry, input=json.dumps(signed_request(writer or self.writer, body)),
                              text=True, capture_output=True, timeout=12)

    def candidate(self, *, number=2, prev="1", digest="2", schema=2):
        return asdict(Generation("a", number, prev*64, digest*64, schema))

    def req(self, candidate, request_id=None):
        challenge = OneUseChallenge(ttl=10)
        return challenge, dict(op="commit", tenant="a", challenge=challenge.nonce,
                               request_id=request_id or secrets.token_hex(32), candidate=candidate)

    def result(self, client, envelope, req, *, digest=None):
        self.assertEqual(envelope.returncode, 0, envelope.stderr)
        return client.consume(json.loads(envelope.stdout), self.issuer, "a", request_id=req["request_id"],
                              expected_intent=digest or intent_digest("a", req["request_id"], req["candidate"]))

    def head(self):
        c = OneUseChallenge()
        r = self.call(dict(op="head", tenant="a", challenge=c.nonce))
        self.assertEqual(r.returncode, 0, r.stderr)
        return c.consume(json.loads(r.stdout), self.issuer, "a")["head"]

    def test_compare_and_swap_and_idempotent_old_receipt_not_current_head(self):
        c, req = self.req(self.candidate())
        self.assertEqual(self.result(c, self.call(req), req)["outcome"], "committed")
        c2, req2 = self.req(self.candidate(number=3, prev="2", digest="3"))
        self.assertEqual(self.result(c2, self.call(req2), req2)["decision_head"]["generation"], 3)
        c3, req3 = self.req(req["candidate"], req["request_id"])
        self.assertEqual(self.result(c3, self.call(req3), req3)["decision_head"]["generation"], 2)
        self.assertEqual(self.head()["generation"], 3)

    def test_wrong_predecessor_gap_downgrade_and_no_key_reuse(self):
        c, req = self.req(self.candidate())
        self.assertEqual(self.result(c, self.call(req), req)["outcome"], "committed")
        for candidate in (self.candidate(number=3, prev="a", digest="3"),
                          self.candidate(number=4, prev="2", digest="4"),
                          self.candidate(number=3, prev="2", digest="3", schema=1),
                          self.candidate(number=3, prev="2", digest="2")):
            c, req = self.req(candidate)
            self.assertEqual(self.result(c, self.call(req), req)["outcome"], "conflict")
        self.assertEqual(self.head()["generation"], 2)

    def test_concurrent_processes_only_one_commit(self):
        a = [self.req(self.candidate(digest=i)) for i in ("2","3")]
        with ThreadPoolExecutor(2) as pool:
            answers = list(pool.map(lambda pair: self.call(pair[1]), a))
        outcomes = [self.result(c, r, q)["outcome"] for (c,q),r in zip(a, answers)]
        self.assertCountEqual(outcomes, ["committed","conflict"])
        self.assertEqual(self.head()["generation"], 2)

    def test_crash_after_commit_reconcile_and_request_id_collision(self):
        _, req = self.req(self.candidate())
        r = self.call(req, crash=True)
        self.assertEqual((r.returncode, r.stdout), (79, ""))
        c = OneUseChallenge()
        digest = intent_digest("a", req["request_id"], req["candidate"])
        q = dict(op="reconcile", tenant="a", challenge=c.nonce,
                 request_id=req["request_id"], intent_sha256=digest)
        self.assertEqual(self.result(c, self.call(q), q, digest=digest)["outcome"], "committed")
        _, collision = self.req(self.candidate(digest="3"), req["request_id"])
        self.assertEqual(self.call(collision).returncode, 2)

    def test_unknown_is_not_a_terminal_rejection(self):
        c = OneUseChallenge()
        q = dict(op="reconcile", tenant="a", challenge=c.nonce,
                 request_id=secrets.token_hex(32), intent_sha256="f"*64)
        self.assertEqual(self.result(c,self.call(q),q,digest="f"*64)["outcome"], "unknown")
        self.assertEqual(self.head()["generation"], 1)

    def test_wrong_writer_and_tenant_never_receive_proof(self):
        c = OneUseChallenge()
        self.assertEqual(self.call(dict(op="head",tenant="b",challenge=c.nonce)).returncode, 2)
        self.assertEqual(self.call(dict(op="head",tenant="a",challenge=c.nonce),
                                   writer=Ed25519PrivateKey.generate()).returncode, 2)

    def test_signature_tampering_stale_replay_and_wrong_key(self):
        def pair():
            c = OneUseChallenge()
            return c, json.loads(self.call(dict(op="head",tenant="a",challenge=c.nonce)).stdout)
        c, x = pair()
        c.consume(x,self.issuer,"a")
        with self.assertRaises(ValueError):
            c.consume(x,self.issuer,"a")
        with self.assertRaises(ValueError):
            OneUseChallenge().consume(x,self.issuer,"a")
        c, x = pair()
        c.deadline = 0
        with self.assertRaises(ValueError):
            c.consume(x,self.issuer,"a")
        c, x = pair()
        with self.assertRaises(InvalidSignature):
            c.consume(x,self.writer.public_key().public_bytes_raw(),"a")
        c, x = pair()
        y = copy.deepcopy(x)
        y["body"]["head"]["payload_sha256"] = "f"*64
        with self.assertRaises(InvalidSignature):
            c.consume(y,self.issuer,"a")

    def test_unavailable_store_or_key_fails_closed(self):
        for name in ("generations.sqlite3","issuer.key"):
            src = self.root/name
            dst = src.with_suffix(".missing")
            src.rename(dst)
            try:
                c = OneUseChallenge()
                r = self.call(dict(op="head",tenant="a",challenge=c.nonce))
                self.assertEqual((r.returncode,r.stdout),(2,""))
            finally:
                dst.rename(src)
