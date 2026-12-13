"""Do not treat an architecture-less RPM trust-key pseudo-package as installed software."""
import unittest
from qryptpath.offline_crypto_components import rpm_inventory

class RpmKeyMetadata(unittest.TestCase):
    def test_exact_pseudo_package_excluded(self):
        raw=b"gpg-pubkey\t0:abcd1234-deadbeef\t(none)\nopenssl-libs\t1:3.5.4-1.fc43\tx86_64\n"
        rows=rpm_inventory(raw,authorized=True)["rows"]
        self.assertEqual([r["name"] for r in rows],["openssl-libs"])
    def test_missing_architecture_for_regular_package_refused(self):
        with self.assertRaises(ValueError):
            rpm_inventory(b"openssl-libs\t1:3.5.4-1.fc43\t(none)\n",authorized=True)
    def test_unexpected_key_record_shape_refused(self):
        with self.assertRaises(ValueError):
            rpm_inventory(b"gpg-pubkey\t0:unknown-metadata\t(none)\n",authorized=True)
