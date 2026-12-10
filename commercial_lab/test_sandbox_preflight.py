"""Sandbox preflight tests with recorded local fixtures, no network."""
import contextlib
import io
import unittest
from unittest.mock import patch,Mock
from commercial_lab.test_stripe_reader import Reader,adapter,ROUTES
from commercial_lab.test_stripe_projection import fixture,B
from commercial_lab.private_launch import main

class PreflightTests(unittest.TestCase):
    def test_exact_read_only_sequence(self):
        reader=Reader()
        result=adapter(reader).preflight([B])
        self.assertEqual(result,{"checked":1,"laboratory_only":True})
        self.assertEqual(reader.calls,["/v1/account",ROUTES[0],"/v1/account"])
    def test_inactive_or_incomplete_subscription_is_valid_fixture(self):
        for status in ("canceled","incomplete"):
            d=fixture()
            d["subscription"]["status"]=status
            self.assertEqual(adapter(Reader(d)).preflight([B])["checked"],1)
    def test_wrong_account_refused_before_subscription(self):
        reader=Reader()
        reader.get=Mock(return_value={"object":"account","id":"acct_other"})
        with self.assertRaises(ValueError):adapter(reader).preflight([B])
        self.assertEqual(reader.get.call_count,1)
    def test_live_or_wrong_price_refused(self):
        for field,value in (("livemode",True),("unit_amount",9900),("currency","usd")):
            d=fixture()
            d["subscription"]["items"]["data"][0]["price"][field]=value
            with self.assertRaises(ValueError):adapter(Reader(d)).preflight([B])
    def test_registry_duplicate_refused_without_network(self):
        reader=Reader()
        with self.assertRaises(ValueError):adapter(reader).preflight([B,B])
        self.assertEqual(reader.calls,[])
    def test_budget_refused(self):
        reader=Reader()
        with self.assertRaises(ValueError):
            adapter(reader,monotonic=iter((0,26)).__next__).preflight([B])
        self.assertEqual(reader.calls,[])
    def test_check_only_does_not_open_listener(self):
        provider=Mock()
        cfg={"adapter":provider,"bindings":[B]}
        with patch("commercial_lab.private_launch.workspace") as w,patch("commercial_lab.private_launch.run_local") as run,contextlib.redirect_stdout(io.StringIO()) as output:
            w.return_value.__enter__.return_value=cfg
            self.assertEqual(main(["--workspace","/unused","--check-only"]),0)
            provider.preflight.assert_called_once_with([B])
            run.assert_not_called()
            self.assertEqual(output.getvalue().strip(),"QRYPTPATH_TEST_PREFLIGHT_OK")
    def test_failed_preflight_prevents_listener(self):
        provider=Mock()
        provider.preflight.side_effect=ValueError("sensitive provider error")
        with patch("commercial_lab.private_launch.workspace") as w,patch("commercial_lab.private_launch.run_local") as run,contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()) as err:
            w.return_value.__enter__.return_value={"adapter":provider,"bindings":[B]}
            self.assertEqual(main(["--workspace","/unused"]),2)
            run.assert_not_called()
            self.assertEqual(out.getvalue(),"")
            self.assertEqual(err.getvalue().strip(),"QRYPTPATH_TEST_SERVICE_REFUSED")

if __name__=="__main__":unittest.main()
