"""Only presentation tests. No sockets, TLS or claim of Windows-native ML-DSA."""
import unittest

from qryptpath.tls_loopback_desktop_03 import render_observation


def evidence(**extra):
    return {"handshake_signature": None, "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "group": "X25519MLKEM768", "verified_chain_sha256": None,
            "leaf_certificate_signature_oid": None, **extra}


class SignatureDisplay(unittest.TestCase):
    def test_mldsa_negotiated_and_ecdsa_issuer(self):
        message = render_observation(evidence(handshake_signature="mldsa44",
            handshake_signature_classification="post-quantum-signature-observed",
            leaf_certificate_signature_oid="1.2.840.10045.4.3.2"))
        self.assertIn("signature TLS : mldsa44 (signature de négociation post-quantique observée)", message)
        self.assertIn("signature certificat (OID) : 1.2.840.10045.4.3.2", message)

    def test_classical_and_mldsa_issuer(self):
        message = render_observation(evidence(handshake_signature="ecdsa_secp256r1_sha256",
            handshake_signature_classification="classical-signature-observed",
            leaf_certificate_signature_oid="2.16.840.1.101.3.4.3.17"))
        self.assertIn("signature de négociation classique observée", message)
        self.assertNotIn("post-quantique", message)
        self.assertIn("signature certificat (OID) : 2.16.840.1.101.3.4.3.17", message)

    def test_name_alone_or_unknown_does_not_claim_signature_class(self):
        claimed = render_observation(evidence(handshake_signature="mldsa44"))
        self.assertNotIn("post-quantique", claimed)
        unsupported = render_observation(evidence(handshake_signature_classification="unknown",
                                                   leaf_certificate_signature_oid="2.16.840.1.101.3.4.3.17"))
        self.assertIn("signature TLS : non observé", unsupported)
        self.assertNotIn("post-quantique", unsupported)


if __name__ == "__main__":
    import sys
    unittest.main(testRunner=unittest.TextTestRunner(stream=sys.stdout, verbosity=2))
