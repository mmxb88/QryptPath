"""Focused projection tests: synthetic data, no system stores or real ledger writes."""
import datetime as dt
import json
import unittest
from copy import deepcopy
from qryptpath.offline_inventory_dashboard_r4 import projection

NOW=dt.datetime(2026,12,12,tzinfo=dt.timezone.utc)
def record(n,oid,bits,days,signature="1.2.840.113549.1.1.11"):
    return dict(status="parsed",sha256=f"{n:064x}",key_bits=bits,public_key_oid=oid,signature_oid=signature,
        not_after=(NOW+dt.timedelta(days=days)).isoformat(),subject=f"synthetic identity {n}")
def state():
    rows=[record(1,"1.2.840.113549.1.1.1",1024,-1,"1.2.840.113549.1.1.5"),
          record(2,"1.2.840.113549.1.1.1",2048,8),
          record(3,"9.9.9",None,90)]
    return {"head":{"scope":{"sequence":2,"snapshot":{"evidence":{"rows":rows}}}},
            "history":[dict(sequence=2,scope="scope",observed_utc=NOW.isoformat(),complete=True,added=1,not_reobserved=0),
                       dict(sequence=3,scope="scope",observed_utc=NOW.isoformat(),complete=False,added=None,not_reobserved=None)]}
class Dashboard(unittest.TestCase):
    def test_counts_and_no_identity(self):
        d=projection(state(),NOW)
        self.assertEqual((d["unique"],d["expired"],d["soon"],d["pq_review"]),(3,1,1,2))
        self.assertEqual(d["anomalies"],{"legacy_signature":1,"rsa_lt_2048":1,"atypical_serial_observed":None})
        self.assertNotIn("synthetic identity",json.dumps(d))
        self.assertNotIn("sha256",json.dumps(d))
    def test_incomplete_does_not_replace_last_complete(self):
        d=projection(state(),NOW)
        self.assertEqual(d["latest_sequence"],2)
        self.assertIsNone(d["history"][-1]["not_reobserved"])
        self.assertEqual(d["incomplete"],1)
    def test_scope_and_duplicate_refused(self):
        s=state();s["head"]["second"]=deepcopy(s["head"]["scope"])
        with self.assertRaises(ValueError):projection(s,NOW)
        s=state();r=s["head"]["scope"]["snapshot"]["evidence"]["rows"];r.append(deepcopy(r[0]))
        with self.assertRaises(ValueError):projection(s,NOW)
    def test_unknown_is_not_a_classical_or_pq_claim(self):
        d=projection(state(),NOW)
        self.assertEqual(next(g for g in d["groups"] if g["algorithm"]=="Other/unknown"),
            {"algorithm":"Other/unknown","bits":None,"count":1,"pq_review":False})
if __name__=="__main__":unittest.main()
