import json
from pathlib import Path
import tempfile
import unittest

from qryptpath.offline_planner import PlanningSession, TEMPLATE
from qryptpath.ssh_desktop_01 import MAX_BYTES, parse_records, scoped_review
from test_ssh_evidence_v1 import HY, records


class DesktopScopeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p = Path(tmp.name)/"inventory.csv"
        p.write_text(TEMPLATE, encoding="utf-8")
        self.session = PlanningSession()
        self.session.analyze(p,[60,180],"lab",authorized=True)
        self.as_of = "2026-12-13T07:01:00Z"

    def test_parses_without_promoting_claims(self):
        result = scoped_review(self.session, parse_records(json.dumps(records()).encode()), "gateway", as_of=self.as_of)
        self.assertEqual(result["linked_contexts"][0]["negotiated_kex_reported"], HY)
        self.assertEqual(result["assurance"], "none")
        self.assertTrue(all(e["provenance"]=="caller-supplied-unverified" for e in result["evidence"]))
        self.assertFalse(scoped_review(self.session, records()[:1], "gateway",
                                       as_of=self.as_of)["linked_contexts"][0]["negotiated_kex_reported"])

    def test_refuses_stale_cross_scope_duplicate_and_oversize(self):
        for rows, asset, now in ((records(),"gateway","2026-12-15T07:00:00Z"),
                                  (records(),"ca",self.as_of),
                                  (records(),"other",self.as_of),
                                  ([r | {"tenant":"foreign"} for r in records()],"gateway",self.as_of)):
            with self.assertRaises(ValueError):
                scoped_review(self.session, rows, asset, as_of=now)
        for raw in (b"[]",b'[{"asset":"x","asset":"y"}]',b" "*(MAX_BYTES+1)):
            with self.assertRaises(ValueError):
                parse_records(raw)
