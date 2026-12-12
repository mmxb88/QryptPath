import datetime as dt
import unittest
from qryptpath.offline_inventory_dashboard_r3 import aggregate,page
class Dashboard(unittest.TestCase):
    def data(self):
        scope="sealed-scope-no-export"
        cert="certificate-identity-no-export"
        head={"sequence":1,"snapshot":{"evidence":{"rows":[{"sha256":cert,"status":"parsed","not_after":"2026-11-01T00:00:00Z"}]}}}
        state={"head":{scope:head},"history":[{"scope":scope,"sequence":1,"observed_utc":"2026-12-12T00:00:00+00:00","complete":True,"added":None,"not_reobserved":None},{"scope":scope,"sequence":2,"observed_utc":"<bad-text>","complete":False,"added":None,"not_reobserved":None}]}
        return state,dt.datetime(2026,12,12,tzinfo=dt.timezone.utc)
    def test_private_aggregate_and_incomplete(self):
        s,t=self.data();a=aggregate(s,t)
        self.assertEqual((a["unique"],a["expired"],a["incomplete"],a["latest_sequence"]),(1,1,1,1))
        for lang in ("en","fr"):
            h=page(a,lang)
            self.assertNotIn("sealed-scope",h)
            self.assertNotIn("certificate-identity",h)
            self.assertIn("&lt;bad-text&gt;",h)
            self.assertNotIn("<bad-text>",h)
    def test_rejects_multiple_inconsistent_scopes(self):
        s,t=self.data();s["head"]["unknown"]=None
        with self.assertRaises(ValueError):aggregate(s,t)
if __name__=="__main__":unittest.main(verbosity=2)
