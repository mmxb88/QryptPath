"""Native SQLite lifecycle fencing; synthetic payment observations only."""
import tempfile
import unittest
from pathlib import Path
from commercial_lab.entitlements import Binding
from commercial_lab.reconciliation import begin,finish,authorize,invalidate_account
from commercial_lab.test_reconciliation_dispatch import Adapter
from commercial_lab.test_webhook_inbox import ACCOUNT,NOW

class FenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/"db.sqlite"
        self.adapter=Adapter(lambda:NOW)
        self.b=Binding(ACCOUNT,"tenant_a","cus_a","sub_a","price_pro_lab")
    def allowed(self,b):
        return authorize(self.db,b,account=b.account,tenant=b.tenant,
            prices={"professional":b.price,"msp":"price_msp_lab"},
            service="managed-reports",now=NOW)["allowed"]
    def test_inflight_generation_cannot_restore_grant(self):
        g=begin(self.db,self.b,now=NOW)
        self.assertEqual(invalidate_account(self.db,account=ACCOUNT),1)
        with self.assertRaises(ValueError):
            finish(self.db,self.b,g,self.adapter.fetch(self.b),now=NOW)
        self.assertFalse(self.allowed(self.b))
        new=begin(self.db,self.b,now=NOW)
        self.assertGreater(new,g)
        finish(self.db,self.b,new,self.adapter.fetch(self.b),now=NOW)
        self.assertTrue(self.allowed(self.b))
    def test_other_account_unaffected(self):
        other=Binding("acct_other","tenant_b","cus_b","sub_b","price_pro_lab")
        for b in (self.b,other):
            g=begin(self.db,b,now=NOW)
            finish(self.db,b,g,self.adapter.fetch(b),now=NOW)
        invalidate_account(self.db,account=ACCOUNT)
        self.assertFalse(self.allowed(self.b))
        self.assertTrue(self.allowed(other))

if __name__=="__main__":unittest.main()
