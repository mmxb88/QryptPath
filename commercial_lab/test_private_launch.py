"""Native Linux private workspace checks; no Stripe requests."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from commercial_lab.private_launch import workspace,config

class PrivateLaunchTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
        self.root.chmod(0o700)
        self.data=dict(account="acct_lab",prices={"professional":"price_pro_lab","msp":"price_msp_lab"},
                       bindings=[dict(tenant="tenant_a",customer="cus_lab",subscription="sub_lab",price="price_pro_lab")],
                       port=8765)
        self.write("config.json",json.dumps(self.data).encode())
        self.write("stripe-read.key",b"rk_test_synthetic123")
        self.write("webhook.secret",b"whsec_synthetic_only_123456789")
    def write(self,name,raw):
        p=self.root/name
        p.write_bytes(raw)
        p.chmod(0o600)
        return p
    def test_workspace_and_private_database(self):
        with workspace(self.root) as cfg:
            self.assertEqual(cfg["account"],"acct_lab")
            self.assertEqual(cfg["database"],self.root/"billing.sqlite")
            self.assertEqual(cfg["adapter"].livemode,False)
            self.assertEqual(cfg["database"].stat().st_mode&0o777,0o600)
    def test_exclusive_lock_and_release(self):
        with workspace(self.root):
            with self.assertRaises(BlockingIOError):
                with workspace(self.root):self.fail("second instance entered")
        with workspace(self.root):pass
    def test_public_workspace_refused(self):
        self.root.chmod(0o755)
        with self.assertRaises(ValueError):
            with workspace(self.root):self.fail("public workspace accepted")
    def test_public_secret_refused(self):
        (self.root/"stripe-read.key").chmod(0o644)
        with self.assertRaises(ValueError):
            with workspace(self.root):self.fail("public secret accepted")
    def test_symlink_and_hardlink_refused(self):
        key=self.root/"stripe-read.key"
        key.rename(self.root/"other")
        key.symlink_to(self.root/"other")
        with self.assertRaises(OSError):
            with workspace(self.root):self.fail("symlink accepted")
        key.unlink()
        os.link(self.root/"other",key)
        with self.assertRaises(ValueError):
            with workspace(self.root):self.fail("hardlink accepted")
    def test_live_key_and_bad_signing_secret_refused(self):
        self.write("stripe-read.key",b"rk_live_synthetic123")
        with self.assertRaises(ValueError):
            with workspace(self.root):self.fail("live key accepted")
        self.write("stripe-read.key",b"rk_test_synthetic123")
        self.write("webhook.secret",b"wrong-secret-123456789012345")
        with self.assertRaises(ValueError):
            with workspace(self.root):self.fail("bad signing secret accepted")
    def test_unknown_config_and_duplicate_keys(self):
        for raw in (b'{"account":"a","account":"b"}',json.dumps(dict(self.data,live=True)).encode()):
            with self.assertRaises(ValueError):config(raw)
    def test_unknown_binding_price(self):
        self.data["bindings"][0]["price"]="price_other"
        self.write("config.json",json.dumps(self.data).encode())
        with self.assertRaises(ValueError):
            with workspace(self.root):self.fail("unknown price accepted")
    def test_existing_public_database_refused(self):
        self.write("billing.sqlite",b"").chmod(0o644)
        with self.assertRaises(ValueError):
            with workspace(self.root):self.fail("public database accepted")

if __name__=="__main__":unittest.main()
