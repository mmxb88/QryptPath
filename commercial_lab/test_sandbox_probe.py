"""Read-only probe qualification. No real credentials or network."""
import contextlib
import io
import json
import unittest
from unittest.mock import patch,Mock
from commercial_lab.test_stripe_reader import Reader,adapter
from commercial_lab.test_stripe_projection import B,fixture
from commercial_lab.private_launch import main

class ProbeTests(unittest.TestCase):
    def test_eligible_full_chain(self):
        r=Reader()
        result=adapter(r).probe([B])
        self.assertEqual(result,dict(checked=1,eligible=1,ineligible=0,unresolved=0,laboratory_only=True))
        self.assertEqual(len(r.calls),15)
    def test_refund_verified_ineligible(self):
        data=fixture()
        data["charge"].update(refunded=True,amount_refunded=2900)
        result=adapter(Reader(data)).probe([B])
        self.assertEqual(result["ineligible"],1)
        self.assertEqual(result["unresolved"],0)
    def test_provider_failure_not_verified_denial(self):
        a=adapter(Reader())
        with patch.object(a,"fetch",side_effect=ValueError("provider unavailable")):
            result=a.probe([B])
        self.assertEqual(result["unresolved"],1)
        self.assertEqual(result["ineligible"],0)
    def test_probe_mode_no_listener_and_unresolved_exit(self):
        for unresolved,code in ((0,0),(1,3)):
            provider=Mock()
            provider.probe.return_value={"checked":1,"eligible":0,"ineligible":1-unresolved,
                                         "unresolved":unresolved,"laboratory_only":True}
            with patch("commercial_lab.private_launch.workspace") as w,patch("commercial_lab.private_launch.run_local") as run,contextlib.redirect_stdout(io.StringIO()) as out:
                w.return_value.__enter__.return_value={"adapter":provider,"bindings":[B]}
                self.assertEqual(main(["--workspace","/unused","--probe-only"]),code)
                w.assert_called_once_with("/unused",require_webhook=False)
                provider.probe.assert_called_once_with([B])
                run.assert_not_called()
                self.assertEqual(json.loads(out.getvalue())["unresolved"],unresolved)

if __name__=="__main__":unittest.main()
