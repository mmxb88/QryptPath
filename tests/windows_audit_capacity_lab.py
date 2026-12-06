"""Native audit capacity tests; actual SQLCipher, synthetic fixtures."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import qryptpath.msp_service_audit as audit_module
from qryptpath.msp_service_audit import AuditJournal
from qryptpath.msp_windows_rpc import AuditedDispatcher,encode_frame,decode_frame
from windows_audit_scan_benchmark_lab import fixture

def corr(n):
    return f'{n:032x}'

class Tests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.path=Path(t.name)/'audit.db'
        self.key=os.urandom(32)
        self.j=AuditJournal.create(self.path,self.key)

    def test_exact_full_capacity(self):
        fixture(self.j,99998)
        self.j.append(corr(100001),'save-receipt-v1','intent')
        _,_,head=self.j.pending_receipt()
        self.j.append(corr(100001),'save-receipt-v1','recovered-commit',expected_head=head)
        before=self.j.verify()
        self.assertEqual(before['events'],100000)
        self.assertTrue(before['valid'])
        self.assertEqual(before['unresolved_intents'],0)
        with self.assertRaises(ValueError):
            self.j.append(corr(100002),'clients','intent')
        self.assertEqual(self.j.verify(),before)
        print('AUDIT_CAPACITY_FULL_OK events=100000 pending=0 extra_intent_refused=true',flush=True)

    def test_pending_reservations(self):
        with patch.object(audit_module,'MAX_EVENTS',8):
            fixture(self.j,4)
            self.j.append(corr(11),'clients','intent')
            self.j.append(corr(12),'save','intent')
            before=self.j.events()
            with self.assertRaisesRegex(ValueError,'terminal capacity reserved'):
                self.j.append(corr(13),'clients','intent')
            with self.assertRaisesRegex(ValueError,'terminal reservation mismatch'):
                self.j.append(corr(13),'clients','success')
            self.assertEqual(self.j.events(),before)
            self.j.append(corr(12),'save','success')
            self.j.append(corr(11),'clients','success')
            self.assertEqual(self.j.verify()['unresolved_intents'],0)
            self.assertEqual(self.j.verify()['events'],8)

    def test_concurrent_last_pair(self):
        with patch.object(audit_module,'MAX_EVENTS',6):
            fixture(self.j,4)
            def attempt(n):
                j=AuditJournal(self.path,self.key)
                try:j.append(corr(n),'clients','intent')
                except ValueError:return None
                return n
            with ThreadPoolExecutor(max_workers=2) as pool:
                outcomes=list(pool.map(attempt,(11,12)))
            winners=[x for x in outcomes if x is not None]
            self.assertEqual(len(winners),1)
            self.j.append(corr(winners[0]),'clients','success')
            self.assertEqual(self.j.verify()['events'],6)
            self.assertEqual(self.j.verify()['unresolved_intents'],0)

    def test_legacy_last_slot_preserved(self):
        with patch.object(audit_module,'MAX_EVENTS',7):
            fixture(self.j,6)
            # Simulate a legacy authenticated pending tail with no slot left.
            with self.j.connection() as db:
                seq,prev=db.execute('SELECT seq,mac FROM head WHERE singleton=1').fetchone()
                stamp='2026-12-06T00:00:00+00:00'
                c=corr(11)
                mac=self.j.digest(seq+1,stamp,c,'save','intent',prev)
                db.execute('INSERT INTO audit VALUES(?,?,?,?,?,?,?)',(seq+1,stamp,c,'save','intent',prev,mac))
                db.execute('UPDATE head SET seq=?,mac=? WHERE singleton=1',(seq+1,mac))
            before=self.j.events()
            self.assertEqual(self.j.verify()['unresolved_intents'],1)
            with self.assertRaises(ValueError):self.j.append(c,'save','success')
            self.assertEqual(self.j.events(),before)
            with self.assertRaises(ValueError):AuditedDispatcher(None,self.j)

    def test_rpc_no_execution_at_capacity(self):
        with patch.object(audit_module,'MAX_EVENTS',4):
            fixture(self.j,4)
            class Broker:
                def __getattribute__(self,name):
                    raise AssertionError('broker accessed despite capacity refusal')
            d=AuditedDispatcher(Broker(),self.j)
            out=decode_frame(d.exchange(encode_frame({'operation':'clients','args':{'token':'synthetic'}})))
            self.assertEqual(out,{'ok':False,'error':'operation-refused'})
            self.assertTrue(d.failed)
            self.assertEqual(self.j.verify()['events'],4)

    def test_corrupt_history_refused_near_capacity(self):
        with patch.object(audit_module,'MAX_EVENTS',8):
            fixture(self.j,4)
            with self.j.connection() as db:
                db.execute('UPDATE audit SET mac=? WHERE seq=1',(b'\x00'*32,))
            with self.assertRaisesRegex(ValueError,'capacity verification refused'):
                self.j.append(corr(11),'clients','intent')
            with self.j.connection() as db:
                self.assertEqual(db.execute('SELECT seq FROM head').fetchone(),(4,))

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    unittest.main(verbosity=2)
