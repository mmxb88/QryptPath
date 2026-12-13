"""Exact scope, freshness and traceability on a real SQLite index, synthetic inputs."""
from hashlib import sha256
from pathlib import Path
import shutil
import tempfile
import unittest

from qryptpath.desktop_cipher_backend_04 import CipherReviewBackend
from qryptpath.desktop_review_04 import Grant
from qryptpath.offline_observation_register import encode
from qryptpath.quality_dashboard_03 import render
from qryptpath.quality_index_03 import QualityIndex
from qryptpath.tls_session_comparison_06 import content_digest

STAMP = "2026-12-13T20:00:00Z"
FP = "a"*64


def capture(service, observed_at=STAMP):
    payload = dict(schema="qryptpath-tls-loopback-evidence-04", tenant="test-org", asset=service,
                   context="lab", source="same-connection-openssl-handshake", protocol="TLSv1.3",
                   capture_id="c"*32, endpoint={"host":"127.0.0.1","port":2000},
                   observed_at=observed_at, group_id=4588, group="X25519MLKEM768",
                   group_classification="hybrid-pqc-group-observed",
                   handshake_signature="ecdsa_secp256r1_sha256", handshake_signature_id=1027,
                   handshake_signature_classification="classical-signature-observed",
                   leaf_certificate_signature_oid="1.2.840.10045.4.3.2", leaf_sha256=FP)
    payload["capture_sha256"] = content_digest(payload)
    return encode(payload)


class Decisions(unittest.TestCase):
    def setUp(self):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        self.idx = QualityIndex(folder/"index.db", "test-org", create=True, authorized=True)
        self.addCleanup(self.idx.close)

    def test_exact_service_provenance_stable_id_and_bilingual_display(self):
        a = capture("gateway")
        self.idx.add_tls_capture("fleet","machine-a",a,as_of=STAMP,authorized=True)
        self.idx.add_tls_capture("fleet","machine-a",capture("other"),as_of=STAMP,authorized=True)
        self.idx.add_tls_capture("fleet","machine-b",a,as_of=STAMP,authorized=True)
        scoped = self.idx.certificate_decisions(FP,as_of=STAMP,fleet="fleet",
                                                 machine="machine-a",service="gateway")
        self.assertEqual(scoped["selection"]["service"],"gateway")
        evidence = scoped["decisions"][0]["evidence"]
        self.assertEqual(len(evidence),1)
        self.assertEqual(scoped["decisions"][0]["why"],"HYBRID_CLASSICAL")
        self.assertEqual(evidence[0]["source"], sha256(a).hexdigest())
        self.assertEqual(self.idx.source_bytes(evidence[0]["source"],authorized=True),a)
        self.assertEqual(evidence[0]["reported_at"], STAMP)
        self.assertFalse(evidence[0]["deployment_verified"])
        later = self.idx.certificate_decisions(FP,as_of="2026-12-13T20:00:01Z",
                      fleet="fleet",machine="machine-a",service="gateway")
        self.assertEqual(later["decisions"][0]["evidence"][0]["evidence_id"],evidence[0]["evidence_id"])
        self.assertIn("pas une attestation", render(scoped,"fr"))
        en = render(scoped,"en")
        self.assertIn(STAMP,en)
        self.assertIn("not an attestation",en)
        self.assertNotIn("machine-b",en)
        self.assertNotIn("other",en)

    def test_stale_and_future_never_promote_a_capture(self):
        self.idx.add_tls_capture("fleet","machine-a",capture("gateway"),as_of=STAMP,authorized=True)
        for when,age in (("2026-12-15T20:00:00Z","stale"),("2026-12-13T19:00:00Z","future")):
            with self.subTest(age=age):
                result = self.idx.certificate_decisions(FP,as_of=when,fleet="fleet",
                                                          machine="machine-a",service="gateway")
                self.assertNotIn("HYBRID_CLASSICAL",{d["why"] for d in result["decisions"]})
                self.assertEqual(result["decisions"][0]["evidence"][0]["freshness"],age)

    def test_certificate_inventory_is_undated_not_deployment(self):
        raw=encode(dict(schema="qryptpath-public-certificates-1",total=1,rows=[dict(
            sha256=FP, public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11")]))
        self.idx.add_source("fleet","machine-a",raw,tenant="test-org",authorized=True)
        result=self.idx.certificate_decisions(FP,as_of=STAMP,fleet="fleet",machine="machine-a")
        evidence=result["decisions"][0]["evidence"][0]
        self.assertEqual(evidence["basis"],"reported-unattested")
        self.assertIsNone(evidence["reported_at"])
        self.assertEqual(evidence["freshness"],"unknown")
        self.assertFalse(result["deployment_verified"])
        for selectors in (dict(fleet="fleet"),dict(fleet="fleet",machine="machine-a",service="missing")):
            with self.assertRaises(ValueError):
                self.idx.certificate_decisions(FP,as_of=STAMP,**selectors)

    def test_authenticated_backend_rechecks_after_scoped_result(self):
        # Auth callback fixture around real SQL; not Windows DPAPI qualification.
        class Backend(CipherReviewBackend):
            def __init__(self,index,current_grant):
                self.index,self.current_grant=index,current_grant
            def encrypted(self):
                return True
        self.idx.add_tls_capture("fleet","machine-a",capture("gateway"),as_of=STAMP,authorized=True)
        current=Grant("test-org","reviewer","before")
        next_grant=Grant("test-org","reviewer","after")
        grants=iter((current,next_grant))
        with self.assertRaises(PermissionError):
            Backend(self.idx,lambda:next(grants)).decisions(current,FP,STAMP,
                               fleet="fleet",machine="machine-a",service="gateway")
