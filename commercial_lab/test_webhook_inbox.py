"""Synthetic webhook signing and real local SQLite persistence tests."""
import concurrent.futures
import hashlib
import hmac
import json
from pathlib import Path
from contextlib import closing
import sqlite3
import tempfile
import unittest
from commercial_lab.webhook_inbox import receive, verify

SECRET = b"synthetic-only-secret-123456789"
ACCOUNT = "acct_lab"
NOW = 1800000000

def payload(**changes):
    event = dict(object="event",id="evt_lab",livemode=False,
                 type="customer.subscription.updated",account=ACCOUNT,
                 data={"object":{"object":"subscription","id":"sub_lab","livemode":False}})
    event.update(changes)
    return json.dumps(event,separators=(",",":")).encode()

def header(raw,stamp=NOW,secret=SECRET):
    signed=str(stamp).encode()+b"."+raw
    return "t="+str(stamp)+",v1="+hmac.new(secret,signed,hashlib.sha256).hexdigest()

class InboxTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db=Path(self.temp.name)/"inbox.sqlite"
    def receive(self,raw=None,signature=None,now=NOW):
        raw=payload() if raw is None else raw
        return receive(self.db,raw,header(raw) if signature is None else signature,
                       SECRET,account=ACCOUNT,now=now)
    def test_valid_hint_and_restart_duplicate(self):
        first=self.receive()
        self.assertTrue(first["inserted"])
        self.assertFalse(first["entitlement_granted"])
        self.assertFalse(first["reconciled"])
        self.assertFalse(self.receive()["inserted"])
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT account,event_id,object_id FROM inbox").fetchall(),
                             [(ACCOUNT,"evt_lab","sub_lab")])
    def test_changed_body_and_wrong_secret(self):
        raw=payload()
        for body,signature in ((raw+b" ",header(raw)),(raw,header(raw,secret=b"wrong"))):
            with self.subTest(signature=signature),self.assertRaises(ValueError):
                self.receive(body,signature)
        self.assertFalse(self.db.exists())
    def test_timestamp_bounds(self):
        raw=payload()
        for delta in (-300,300):
            self.assertEqual(verify(raw,header(raw,NOW+delta),SECRET,account=ACCOUNT,now=NOW).event_id,"evt_lab")
        for delta in (-301,301):
            with self.assertRaises(ValueError):
                self.receive(raw,header(raw,NOW+delta))
    def test_header_refusals(self):
        raw=payload()
        for signature in ("",header(raw)+",t="+str(NOW),"t="+str(NOW), "t=NaN,v1="+"0"*64,
                          "t="+str(NOW)+",v1=bad"):
            with self.assertRaises(ValueError):
                self.receive(raw,signature)
        self.assertFalse(self.db.exists())
    def test_multiple_signatures(self):
        raw=payload()
        self.assertTrue(self.receive(raw,header(raw)+",v1="+"0"*64)["inserted"])
    def test_scope_refusals(self):
        for raw in (payload(livemode=True),payload(livemode=0),payload(account="acct_wrong"),
                    payload(context="other"),payload(type="customer.created"),
                    payload(data={"object":{"object":"invoice","id":"in_lab"}}),
                    payload(data={"object":{"object":"subscription","id":"sub_lab","livemode":True}})):
            with self.assertRaises(ValueError):
                self.receive(raw)
        self.assertFalse(self.db.exists())
    def test_duplicate_json_keys_and_size(self):
        for raw in (b'{"id":"evt_one","id":"evt_two"}',b"x"*262145,b"\xff"):
            with self.assertRaises(ValueError):
                self.receive(raw)
        self.assertFalse(self.db.exists())
    def test_conflicting_event_not_overwritten(self):
        self.receive()
        with self.assertRaises(ValueError):
            self.receive(payload(type="customer.subscription.deleted"))
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT kind FROM inbox").fetchall(),
                             [("customer.subscription.updated",)])
    def test_concurrent_duplicate(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results=list(pool.map(lambda _:self.receive(),range(8)))
        self.assertEqual(sum(r["inserted"] for r in results),1)
        self.assertTrue(all(not r["entitlement_granted"] for r in results))
    def test_dedicated_endpoint_without_account_field(self):
        event=json.loads(payload())
        del event["account"]
        raw=json.dumps(event).encode()
        self.assertTrue(self.receive(raw)["inserted"])

if __name__=="__main__":unittest.main()
