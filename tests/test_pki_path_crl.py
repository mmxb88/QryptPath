"""Native disposable PKI path coverage: independent leaf and intermediate CRLs."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import tempfile
from pathlib import Path
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

import test_pki_native_chain_02 as fixture_api
from qryptpath.offline_planner import PlanningSession, TEMPLATE
from qryptpath.pki_native_chain_02 import CONFIG, _certificate, verify


class PathCRLTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix="qp-pki03-path-")
        cls.addClassCleanup(temporary.cleanup)
        cls.work = Path(temporary.name)
        class Fixture(fixture_api.NativeChainTests):
            cwd = cls.work
        (cls.work / "openssl-lab.cnf").write_bytes(CONFIG)
        Fixture.issuer("ec", "pki03")
        cls.chain = tuple(Fixture.file("pki03-" + part) for part in ("leaf", "inter", "root"))
        cls.digests = tuple(hashlib.sha256(_certificate(cert)).hexdigest() for cert in cls.chain)

    def make_crl(self, subject, issuer, *, listed=False, stale=False, signer=None):
        cert = x509.load_pem_x509_certificate((self.work / f"pki03-{issuer}.pem").read_bytes())
        target = x509.load_pem_x509_certificate((self.work / f"pki03-{subject}.pem").read_bytes())
        key = serialization.load_pem_private_key(
            (self.work / f"pki03-{signer or issuer}.key").read_bytes(), password=None)
        now = datetime.now(timezone.utc).replace(microsecond=0)
        start = now - (timedelta(days=2) if stale else timedelta(minutes=1))
        crl = (x509.CertificateRevocationListBuilder().issuer_name(cert.subject)
               .last_update(start).next_update(start + timedelta(days=1))
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(cert.public_key()), False)
               .add_extension(x509.CRLNumber(7), False))
        if listed:
            crl = crl.add_revoked_certificate(
                x509.RevokedCertificateBuilder().serial_number(target.serial_number)
                .revocation_date(start - timedelta(seconds=1)).build())
        return crl.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    def evaluate(self, leaf=None, intermediate=None):
        return verify(*self.chain, root_sha256=self.digests[-1], hostname="service.test",
                      leaf_crl=leaf, intermediate_crl=intermediate, authorized=True)

    def test_both_native_unlisted_without_root_claim(self):
        leaf = self.make_crl("leaf", "inter")
        intermediate = self.make_crl("inter", "root")
        result = self.evaluate(leaf, intermediate)
        leaf_check, checks = result["revocation_check"], result["path_revocation"]
        self.assertEqual((checks["status"], checks["checked_certificates"]), ("both-unlisted-in-verified-lab-crls", 2))
        self.assertTrue(checks["distinct_sources"])
        self.assertEqual(checks["pinned_root"], "not-assessed-as-trust-anchor")
        self.assertEqual(checks["intermediate"]["scope"], "intermediate-only")
        self.assertEqual(leaf_check["issuer_candidate_sha256"], self.digests[1])
        self.assertEqual(checks["intermediate"]["issuer_candidate_sha256"], self.digests[2])
        self.assertEqual(leaf_check["crl_sha256"], hashlib.sha256(leaf).hexdigest())
        self.assertEqual(checks["intermediate"]["crl_sha256"], hashlib.sha256(intermediate).hexdigest())
        self.assertTrue(result["chain_verified"])
        self.assertFalse(result["migration_authorized"])
        print(f'NATIVE_PKI03_BOTH_UNLISTED provider={result["provider"]} leaf/intermediate=2 root=not-assessed')

    def test_intermediate_revoked_despite_unlisted_leaf(self):
        result = self.evaluate(self.make_crl("leaf", "inter"), self.make_crl("inter", "root", listed=True))
        self.assertEqual(result["revocation"], "not-listed-in-verified-lab-crl")
        self.assertEqual(result["path_revocation"]["intermediate"]["status"], "revoked-in-verified-lab-crl")
        self.assertEqual(result["path_revocation"]["status"], "revoked-certificate-present")
        print(f'NATIVE_PKI03_INTERMEDIATE_REVOKED provider={result["provider"]} leaf=unlisted')

    def test_incomplete_coverage_never_clears_path(self):
        lone_leaf = self.evaluate(self.make_crl("leaf", "inter"))
        lone_issuer = self.evaluate(intermediate=self.make_crl("inter", "root"))
        neither = self.evaluate()
        for result, n in ((lone_leaf, 1), (lone_issuer, 1), (neither, 0)):
            self.assertEqual((result["path_revocation"]["status"],
                              result["path_revocation"]["checked_certificates"]), ("unknown", n))
        self.assertEqual(lone_issuer["revocation"], "not-checked")

    def test_wrong_signer_role_stale_and_malformed_issuers_never_clear(self):
        leaf = self.make_crl("leaf", "inter")
        swapped = self.evaluate(self.make_crl("inter", "root"), leaf)
        self.assertEqual(swapped["path_revocation"]["checked_certificates"], 0)
        self.assertFalse(self.evaluate(leaf, leaf)["path_revocation"]["distinct_sources"])
        cases = ((leaf, "native-crl-refused"),
                 (self.make_crl("inter", "root", signer="inter", listed=True), "native-crl-refused"),
                 (self.make_crl("inter", "root", stale=True), "crl-freshness-refused"),
                 (b"malformed synthetic CRL", "crl-invalid-or-outside-profile"))
        for invalid, reason in cases:
            with self.subTest(reason=reason):
                result = self.evaluate(leaf, invalid)["path_revocation"]
                self.assertEqual((result["status"], result["checked_certificates"]), ("unknown", 1))
                self.assertEqual(result["intermediate"]["reason"], reason)
                self.assertFalse(result["intermediate"]["signature_verified"])

    def test_leaf_revocation_is_not_hidden_by_absent_issuer_evidence(self):
        result = self.evaluate(self.make_crl("leaf", "inter", listed=True))
        self.assertEqual(result["path_revocation"]["status"], "revoked-certificate-present")
        self.assertEqual(result["path_revocation"]["checked_certificates"], 1)

    def test_planner_cbom_carries_both_proofs_and_rejects_expired_issuer_evidence(self):
        p = self.work / "pki03-inventory.csv"
        raw = TEMPLATE.replace("ca,signature,RSA,8,,5,,", "ca,signature,RSA,8,,5,root,")
        p.write_text(raw + "root,signature,EC,8,,5,,fixture-root\n", encoding="utf-8")
        sess = PlanningSession()
        sess.analyze(p, (1, 5), "pki03-local", authorized=True)
        proof = sess.verify_pki_lab(("gateway", "ca", "root"), self.chain, root_sha256=self.digests[-1],
                                    hostname="service.test", leaf_crl=self.make_crl("leaf", "inter"),
                                    intermediate_crl=self.make_crl("inter", "root"), authorized=True)
        target = self.work / "pki03-annex.json"
        sess.export_pki_lab(target, plaintext_confirmed=True)
        props = {r["name"]: r["value"] for r in json.loads(target.read_bytes())["metadata"]["properties"]}
        self.assertEqual(json.loads(props["qryptpath:pki-lab-verified-path-02"]), proof)
        issuer_check = sess._pki_lab[1]["native_verification"]["path_revocation"]["intermediate"]
        issuer_check["next_update"] = issuer_check["checked_at"]
        with self.assertRaisesRegex(ValueError, "no longer current"):
            sess.export_pki_lab(self.work / "pki03-stale.json", plaintext_confirmed=True)
