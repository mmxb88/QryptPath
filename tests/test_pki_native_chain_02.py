import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from qryptpath.offline_planner import PlanningSession, TEMPLATE
from qryptpath.pki_native_chain_02 import CONFIG, ChainRefused, _certificate, _env, provider, verify

HOST = "service.test"
ROOT_EXT = "basicConstraints=critical,CA:TRUE,pathlen:1\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
INTER_EXT = "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
NO_CA_EXT = INTER_EXT.replace("CA:TRUE,pathlen:0", "CA:FALSE").replace("keyCertSign,cRLSign", "digitalSignature")
LEAF_EXT = ("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:service.test\n"
            "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")

class NativeChainTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.cwd = Path(cls.temp.name)
        (cls.cwd / "openssl-lab.cnf").write_bytes(CONFIG)
        cls.issuer("ec", "classic")
        cls.make_leaf("classic", "wrong-usage", LEAF_EXT.replace("serverAuth", "clientAuth"), "55")
        args = ["-not_before", "200101000000Z", "-not_after", "210101000000Z"] if os.name != "nt" else ["-days", "-1"]
        cls.make_leaf("classic", "expired", LEAF_EXT, "56", extra=args)
        cls.openssl("x509", "-in", "classic-leaf.pem", "-badsig", "-out", "corrupt.pem")
        cls.sign("classic-inter", "classic-root", "not-ca", NO_CA_EXT, "57")

    @classmethod
    def openssl(cls, *args):
        p = subprocess.run([str(provider()), *args], cwd=cls.cwd, env=_env(),
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=15, check=True)
        return p.stdout

    @classmethod
    def req(cls, algorithm, name):
        key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"] if algorithm == "ec" else ["-newkey", algorithm]
        cls.openssl("req", "-new", *key, "-noenc", "-subj", "/CN=" + name + ".test",
                    "-keyout", name + ".key", "-out", name + ".csr")

    @classmethod
    def sign(cls, subject, signer, output, extension, serial, extra=None):
        cfg = output + ".ext"
        (cls.cwd / cfg).write_text(extension, encoding="ascii")
        cls.openssl("x509", "-req", "-in", subject + ".csr", "-CA", signer + ".pem",
                    "-CAkey", signer + ".key", "-set_serial", serial, "-extfile", cfg,
                    *(extra or ["-days", "2"]), "-out", output + ".pem")

    @classmethod
    def issuer(cls, algorithm, tag):
        root = tag + "-root"
        cls.req(algorithm, root)
        cfg = root + ".ext"
        (cls.cwd / cfg).write_text(ROOT_EXT, encoding="ascii")
        cls.openssl("x509", "-req", "-in", root + ".csr", "-signkey", root + ".key",
                    "-days", "2", "-set_serial", "1", "-extfile", cfg, "-out", root + ".pem")
        inter = tag + "-inter"
        cls.req(algorithm, inter)
        cls.sign(inter, root, inter, INTER_EXT, "2")
        cls.make_leaf(tag, tag + "-leaf", LEAF_EXT, "3", algorithm=algorithm)

    @classmethod
    def make_leaf(cls, tag, output, extension, serial, extra=None, algorithm="ec"):
        cls.req(algorithm, output)
        cls.sign(output, tag + "-inter", output, extension, serial, extra)

    @classmethod
    def file(cls, name):
        return (cls.cwd / (name + ".pem")).read_bytes()

    def chain(self, tag="classic", leaf=None, inter=None, root=None):
        return (self.file(leaf or tag + "-leaf"), self.file(inter or tag + "-inter"),
                self.file(root or tag + "-root"))

    def run_chain(self, chain=None, **options):
        chain = chain or self.chain()
        fp = hashlib.sha256(_certificate(chain[-1])).hexdigest()
        return verify(*chain, **({"root_sha256": fp, "hostname": HOST, "authorized": True} | options))

    def test_native_classical_chain_current_and_bounded(self):
        result = self.run_chain()
        self.assertTrue(result["chain_verified"])
        self.assertEqual(result["revocation"], "not-checked")
        self.assertIsNone(result["negotiated_tls_signature"])
        self.assertEqual([row["role"] for row in result["chain"]], ["leaf", "intermediate", "pinned-root"])
        sig = result["chain"][0]["certificate_signature"]
        if sig:
            self.assertEqual(sig["algorithm"], "ECDSA-SHA256")
        self.assertNotIn("BEGIN CERTIFICATE", json.dumps(result))
        print(f'NATIVE_PKI_CLASSIC provider={result["provider"]} chain=3 signature={sig and sig["algorithm"]} revocation=not-checked')

    def test_invalid_usage_expiry_and_signature_refused_by_native(self):
        for leaf, expected in (("wrong-usage", 26), ("expired", 10), ("corrupt", 7)):
            with self.subTest(leaf=leaf), self.assertRaises(ChainRefused) as exc:
                self.run_chain(self.chain(leaf=leaf))
            self.assertEqual(exc.exception.verify_code, expected)

    def test_non_ca_as_intermediate_refused_by_native(self):
        with self.assertRaises(ChainRefused) as exc:
            self.run_chain(self.chain(inter="not-ca"))
        self.assertIsNotNone(exc.exception.verify_code)

    def test_wrong_anchor_with_correct_pin_still_refused(self):
        with self.assertRaises(ChainRefused):
            self.run_chain(self.chain(root="not-ca"))

    def test_wrong_hostname_native_refusal_and_external_names_disallowed(self):
        with self.assertRaises(ChainRefused) as exc:
            self.run_chain(hostname="different.test")
        self.assertEqual(exc.exception.verify_code, 62)
        with self.assertRaises(ValueError):
            self.run_chain(hostname="www.example.com")

    def test_consent_pin_and_malformed_content_refused(self):
        with self.assertRaises(PermissionError):
            self.run_chain(authorized=1)
        with self.assertRaises(ValueError):
            self.run_chain(root_sha256="0" * 64)
        with self.assertRaises(ValueError):
            self.run_chain((b"not a certificate", *self.chain()[1:]))
        with self.assertRaises(ValueError):
            self.run_chain((self.chain()[0] * 2, *self.chain()[1:]))

    def test_planner_path_cbom_and_invalidation(self):
        asset_ids = ("gateway", "ca", "root")
        raw = TEMPLATE.replace("ca,signature,RSA,8,,5,,", "ca,signature,RSA,8,,5,root,")
        raw += "root,signature,EC,8,,5,,fictional-root\n"
        inventory = self.cwd / "inventory.csv"
        inventory.write_text(raw, encoding="utf-8")
        sess = PlanningSession()
        sess.analyze(inventory, (1, 5), "virtual-tenant", authorized=True)
        before = copy.deepcopy(sess._report)
        chain = self.chain()
        fp = hashlib.sha256(_certificate(chain[-1])).hexdigest()
        evidence = sess.verify_pki_lab(asset_ids, chain, root_sha256=fp, hostname=HOST, authorized=True)
        self.assertEqual(before, sess._report)
        self.assertFalse(evidence["deployed_binding_verified"])
        self.assertEqual(evidence["tenant"], "virtual-tenant")
        self.assertEqual(evidence["declared_inventory_edges"][1], {"asset": "ca", "depends_on": "root"})
        output = self.cwd / "export.json"
        with self.assertRaises(PermissionError):
            sess.export_pki_lab(output)
        sess.export_pki_lab(output, plaintext_confirmed=True)
        props = {r["name"]: r["value"] for r in json.loads(output.read_bytes())["metadata"]["properties"]}
        self.assertEqual(json.loads(props["qryptpath:pki-lab-verified-path-02"]), evidence)
        with self.assertRaises(ValueError):
            sess.verify_pki_lab(("storage", "ca", "root"), chain, root_sha256=fp, hostname=HOST, authorized=True)
        with self.assertRaises(ValueError):
            sess.export_pki_lab(self.cwd / "refused.json", plaintext_confirmed=True)
        sess.verify_pki_lab(asset_ids, chain, root_sha256=fp, hostname=HOST, authorized=True)
        sess.clear()
        with self.assertRaises(ValueError):
            sess.export_pki_lab(self.cwd / "refused.json", plaintext_confirmed=True)

    def test_pq_certificate_chain_if_provider_supports_it(self):
        available = self.openssl("list", "-signature-algorithms")
        if b"ML-DSA-44" not in available:
            self.skipTest("native provider does not advertise ML-DSA-44")
        self.issuer("ML-DSA-44", "pq")
        result = self.run_chain(self.chain(tag="pq"))
        self.assertTrue(result["chain_verified"])
        for row in result["chain"]:
            self.assertIsNotNone(row["certificate_signature"])
            self.assertEqual(row["certificate_signature"]["algorithm"], "ML-DSA-44")
        self.assertIsNone(result["negotiated_tls_signature"])
        print(f'NATIVE_PKI_PQ provider={result["provider"]} chain=3 signature=ML-DSA-44 revocation=not-checked')


if __name__ == "__main__":
    unittest.main()
