import unittest
from qryptpath.offline_crypto_observations_r7 import collect_local, _list, _openssl_version, TOKEN, TLS

class R7Collector(unittest.TestCase):
    def test_explicit_consent(self):
        for value in (False, 1, None, "yes"):
            with self.assertRaises(PermissionError):
                collect_local(authorized=value)

    def test_allowlisted_capability_names(self):
        self.assertEqual(_list(["aes256-ctr", "aes256-gcm@openssh.com"], TOKEN),
                         ["aes256-ctr", "aes256-gcm@openssh.com"])
        for bad in ([""], ["path\\private"], ["two values"], ["aes", "aes"], [], ["a"] * 257):
            with self.assertRaises(ValueError):
                _list(bad, TOKEN)
        with self.assertRaises(ValueError):
            _list(["INCOMPATIBLE"], TLS)

    def test_only_openssl_version(self):
        self.assertEqual(_openssl_version("OpenSSL 3.5.10 1 Dec 2026"), "3.5.10")
        self.assertIsNone(_openssl_version("LibreSSL 3.8.2"))

if __name__=="__main__":
    unittest.main()
