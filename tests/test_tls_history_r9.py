import datetime as dt
import sqlite3
from contextlib import closing
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from qryptpath.offline_inventory_dashboard_r4 import projection
from qryptpath.offline_inventory_ledger_r3 import Ledger,historical_tls,summarize_tls

A="a"*64
B="b"*64
NOW=dt.datetime.now(dt.timezone.utc)
TLS_SPEC=dict(schema="qryptpath-loopback-tls-r8",state="observed",protocol="TLSv1.3",
              cipher_suite="TLS_AES_256_GCM_SHA384",verified_chain_sha256=["d"*64])

class TLSHistory(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/"lab.sqlite"
        self.ledger=Ledger(self.db,b"k"*32,authorized=True)
        self.ledger.initialize()

    def state(self):
        with closing(sqlite3.connect(self.db)) as con:return self.ledger._open(con)

    def record(self, rows=None, scope=A, complete=True):
        evidence={"complete":complete,"rows":[dict(
            status="parsed",sha256="e"*64,not_after=NOW.isoformat())]}
        if rows is not None:evidence["tls_loopback_verified"]=rows
        return self.ledger.publish(self.ledger.begin(scope),dict(scope_id=scope,evidence=evidence))

    def test_cert_only_head_retains_timestamp_but_not_current_tls(self):
        observed=self.record([TLS_SPEC]);self.record()
        result=projection(self.state(),NOW)
        self.assertNotIn("tls_loopback_verified",result)
        memo=result["last_tls_loopback"]
        self.assertTrue(memo["not_reobserved"])
        self.assertEqual((memo["sequence"],memo["observed_utc"]),(observed["sequence"],observed["observed_utc"]))
        self.assertEqual(memo["observations"],[dict(protocol="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",verified_chain_length=1)])

    def test_incomplete_does_not_replace_latest_verified_record(self):
        first=self.record([TLS_SPEC]);self.record([dict(TLS_SPEC,protocol="TLSv1.2")],complete=False)
        self.record()
        self.assertEqual(projection(self.state(),NOW)["last_tls_loopback"]["sequence"],first["sequence"])

    def test_next_verified_tls_supersedes_old_reference(self):
        self.record([TLS_SPEC]);self.record()
        evt=self.record([dict(TLS_SPEC,protocol="TLSv1.2",cipher_suite="ECDHE-RSA-AES128-GCM-SHA256")])
        result=projection(self.state(),NOW)
        self.assertEqual(result["tls_loopback_verified"][0]["protocol"],"TLSv1.2")
        self.assertFalse(result["last_tls_loopback"]["not_reobserved"])
        self.assertEqual(result["last_tls_loopback"]["sequence"],evt["sequence"])

    def test_no_recovery_from_other_scope(self):
        self.record([TLS_SPEC],scope=A);self.record(scope=B)
        s=self.state()
        self.assertIsNone(historical_tls(s["head"][B],B,s["history"]))

    def test_refused_and_malformed_evidence_not_promoted(self):
        evt=self.record([TLS_SPEC])
        for invalid in (dict(TLS_SPEC,state="refused"),dict(TLS_SPEC,verified_chain_sha256=["oops"]),
                        dict(TLS_SPEC,protocol="unobserved"),dict(TLS_SPEC,cipher_suite="x"*81)):
            self.record([invalid])
            self.assertEqual(projection(self.state(),NOW)["last_tls_loopback"]["sequence"],evt["sequence"])

    def test_duplicate_protocols_rejected(self):
        self.assertIsNone(summarize_tls([TLS_SPEC,TLS_SPEC]))

    def test_expired_history_ring_does_not_erase_saved_metadata(self):
        item=self.record([TLS_SPEC]);self.record()
        s=self.state()
        s["history"]=s["history"][-1:]
        self.assertEqual(projection(s,NOW)["last_tls_loopback"]["observed_utc"],item["observed_utc"])

    def test_invalid_cached_stamp_cannot_be_projected(self):
        self.record([TLS_SPEC]);self.record()
        s=self.state()
        s["head"][A]["last_tls_loopback"]["sequence"]=95000
        self.assertIsNone(historical_tls(s["head"][A],A,s["history"]))

if __name__=="__main__":unittest.main(verbosity=2)
