"""Native OpenSSL leaf revocation checks against disposable, offline CRLs."""
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

import test_pki_native_chain_02 as native
from qryptpath.offline_planner import PlanningSession, TEMPLATE
from qryptpath.pki_native_chain_02 import CONFIG, _certificate, verify


def make_crl(work, tag, *, listed=False, timing="current", issuer="inter", signer=None, delta=False):
    label = f"{tag}-{issuer}"
    cert = x509.load_pem_x509_certificate((work / f"{label}.pem").read_bytes())
    signer = signer or issuer
    key = serialization.load_pem_private_key((work / f"{tag}-{signer}.key").read_bytes(), password=None)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    last = now + (timedelta(days=1) if timing == "future" else timedelta(days=-2) if timing == "stale" else timedelta(minutes=-1))
    next_update = last + timedelta(days=1)
    leaf = x509.load_pem_x509_certificate((work / f"{tag}-leaf.pem").read_bytes())
    builder = (x509.CertificateRevocationListBuilder()
               .issuer_name(cert.subject).last_update(last).next_update(next_update)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(cert.public_key()), critical=False)
               .add_extension(x509.CRLNumber(1), critical=False))
    if delta:
        builder = builder.add_extension(x509.DeltaCRLIndicator(0), critical=True)
    if listed:
        revoked = (x509.RevokedCertificateBuilder().serial_number(leaf.serial_number)
                   .revocation_date(last - timedelta(seconds=1)).build())
        builder = builder.add_revoked_certificate(revoked)
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


class CRLLab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="qrypt-crl-lab-")
        cls.addClassCleanup(tmp.cleanup)
        cls.work = Path(tmp.name)
        class Fixture(native.NativeChainTests):
            cwd = cls.work
        (cls.work / "openssl-lab.cnf").write_bytes(CONFIG)
        Fixture.issuer("ec", "crl")
        cls.chain = [Fixture.file(f"crl-{role}") for role in ("leaf", "inter", "root")]
        cls.pin = hashlib.sha256(_certificate(cls.chain[2])).hexdigest()

    def examine(self, raw=None):
        return verify(*self.chain, root_sha256=self.pin, hostname="service.test", leaf_crl=raw, authorized=True)

    def test_missing_input_not_checked(self):
        report = self.examine()
        self.assertTrue(report["chain_verified"])
        self.assertEqual(report["revocation"], "not-checked")
        self.assertEqual(report["revocation_check"]["reason"], "no-crl-supplied")
        self.assertFalse(report["revocation_check"]["signature_verified"])

    def test_current_signed_full_crl_unlisted_is_scoped(self):
        raw = make_crl(self.work, "crl")
        proof = self.examine(raw)
        self.assertTrue(proof["chain_verified"])
        self.assertEqual(proof["revocation"], "not-listed-in-verified-lab-crl")
        checked = proof["revocation_check"]
        self.assertTrue(checked["signature_verified"])
        self.assertEqual(checked["scope"], "server-leaf-only")
        self.assertEqual(checked["crl_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertLess(checked["this_update"], checked["checked_at"])
        self.assertLess(checked["checked_at"], checked["next_update"])
        self.assertFalse(proof["migration_authorized"])
        print(f'NATIVE_CRL_UNLISTED provider={proof["provider"]} scope=leaf-only')

    def test_current_signed_full_crl_listed_is_revoked(self):
        report = self.examine(make_crl(self.work, "crl", listed=True))
        self.assertEqual(report["revocation"], "revoked-in-verified-lab-crl")
        self.assertTrue(report["revocation_check"]["signature_verified"])
        self.assertFalse(report["migration_authorized"])
        print(f'NATIVE_CRL_REVOKED provider={report["provider"]} scope=leaf-only')

    def test_stale_and_future_crls_remain_unknown(self):
        for timing in ("stale", "future"):
            with self.subTest(timing=timing):
                result = self.examine(make_crl(self.work, "crl", timing=timing))
                self.assertEqual((result["revocation"], result["revocation_check"]["reason"]),
                                 ("unknown", "crl-freshness-refused"))
                self.assertFalse(result["revocation_check"]["signature_verified"])

    def test_wrong_issuer_bad_signature_and_delta_never_clear_status(self):
        wrong = make_crl(self.work, "crl", issuer="root")
        bad = make_crl(self.work, "crl", listed=True, signer="root")
        broken = bad[:-1] + bytes((bad[-1] ^ 1,))
        delta = make_crl(self.work, "crl", delta=True)
        for raw, reason in [(wrong, "native-crl-refused"), (bad, "native-crl-refused"),
                            (broken, "native-crl-refused"), (delta, "crl-invalid-or-outside-profile"),
                            (wrong + b"trailing", "crl-invalid-or-outside-profile"),
                            (b"not a CRL", "crl-invalid-or-outside-profile")]:
            with self.subTest(reason=reason):
                result = self.examine(raw)
                self.assertEqual((result["revocation"], result["revocation_check"]["reason"]), ("unknown", reason))
                self.assertFalse(result["revocation_check"]["signature_verified"])

    def test_planner_cbom_preserves_revoked_and_authorization_unchanged(self):
        inventory = self.work / "inventory-crl.csv"
        raw = TEMPLATE.replace("ca,signature,RSA,8,,5,,", "ca,signature,RSA,8,,5,root,")
        inventory.write_text(raw + "root,signature,EC,8,,5,,fixture-root\n", encoding="utf-8")
        sess = PlanningSession()
        sess.analyze(inventory, (1, 5), "lab", authorized=True)
        proof = sess.verify_pki_lab(("gateway", "ca", "root"), self.chain, root_sha256=self.pin,
                                   hostname="service.test", leaf_crl=make_crl(self.work, "crl", listed=True),
                                   authorized=True)
        out = self.work / "crl-cbom.json"
        sess.export_pki_lab(out, plaintext_confirmed=True)
        props = {p["name"]: p["value"] for p in json.loads(out.read_bytes())["metadata"]["properties"]}
        self.assertEqual(json.loads(props["qryptpath:pki-lab-verified-path-02"]), proof)
        self.assertEqual(proof["native_verification"]["revocation"], "revoked-in-verified-lab-crl")
        self.assertFalse(proof["deployed_binding_verified"])
        self.assertFalse(proof["native_verification"]["migration_authorized"])

        check = sess._pki_lab[1]["native_verification"]["revocation_check"]
        check["next_update"] = check["checked_at"]
        with self.assertRaisesRegex(ValueError, "no longer current"):
            sess.export_pki_lab(self.work / "stale-crl-cbom.json", plaintext_confirmed=True)