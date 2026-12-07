"""Digest parity, tamper detection and same-run reference/candidate benchmark."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import random
import sys
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from qryptpath.msp_service_audit import AuditJournal,OPS,STATES
from qryptpath.msp_audit_activation import ActiveJournal
from qryptpath.msp_audit_digest import digest
import windows_active_audit_benchmark_lab as bench
import windows_audit_activation_lab as base

class Parity(unittest.TestCase):
    def test_canonical_digest(self):
        r=random.Random(423)
        j=SimpleNamespace(_mac_key=r.randbytes(32))
        ops=sorted(OPS);states=sorted(STATES)
        stamps=['2026-12-06T00:00:00+00:00','2026-12-06T21:22:03.123456-05:00',
                '2026-12-07T00:00:00Z','é','quote"','slash\\','line\n','\x00','😀','', 'x'*100]
        for n in range(20000):
            args=(r.randrange(-100000,100000),r.choice(stamps),r.randbytes(16).hex(),
                  r.choice(ops),r.choice(states),r.randbytes(32))
            self.assertEqual(digest(j,*args),AuditJournal.digest(j,*args))
        # Exercise atypical inputs where the original canonical encoding is required.
        for args in [(True,'x','a'*32,'clients','intent',b'\0'*32),
                     (1,'x','é','clients','intent',b'\0'*32),
                     (1,'2026-01-01','a'*32,'custom','success',b'\0'*32),
                     (1,'2026-01-01','a'*32,'clients','success',b'\0'),
                     (1,'2026-01-01','a'*32,'clients','intent',bytearray(32)),
                     (1,None,'a'*32,'clients','intent',b'\0'*32)]:
            self.assertEqual(digest(j,*args),AuditJournal.digest(j,*args))
        print('ACTIVE_DIGEST_PARITY_OK cases=20006',flush=True)

class Native(base.Tests):
    def test_legacy_rows_and_older_tamper(self):
        self.ready()
        j=self.activate()
        with patch.object(ActiveJournal,'digest',AuditJournal.digest):
            for i in range(8):
                c=f'{i:032x}'
                j.append(c,'clients','intent')
                j.append(c,'clients','success')
            reference=j.verify()
        self.assertEqual(j.verify(),reference)
        j.append('f'*32,'save-receipt-v1','intent')
        c,b,h=j.pending_receipt()
        j.append(c,'save-receipt-v1','success',expected_head=h)
        with patch.object(ActiveJournal,'digest',AuditJournal.digest):
            self.assertEqual(j.verify()['events'],18)
        with j.connection() as db:
            db.execute("UPDATE audit SET stamp='2026-12-07T00:00:00Z' WHERE seq=1")
        with self.assertRaises(ValueError):j.verify()
        with self.assertRaises(ValueError):j.append('e'*32,'clients','intent')
        print('ACTIVE_DIGEST_COMPATIBILITY_OK legacy_rows=16 candidate_rows=2 older_tamper_refused=true',flush=True)

def main():
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    suite=unittest.TestSuite([Parity('test_canonical_digest'),Native('test_legacy_rows_and_older_tamper')])
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
        raise SystemExit(1)
    # Reuse exact benchmark protocol; alternating order by size reduces
    # systematic warm-up bias, but is not a controlled hardware SLA.
    candidate=ActiveJournal.digest
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        for n in bench.SIZES:
            roles=('reference','candidate') if bench.SIZES.index(n)%2==0 else ('candidate','reference')
            for role in roles:
                folder=root/f'{role}-{n}'
                folder.mkdir()
                print(f'ACTIVE_AB_BEGIN role={role} events={n}',flush=True)
                with patch.object(ActiveJournal,'digest',AuditJournal.digest if role=='reference' else candidate):
                    bench.bench(folder,n)
                print(f'ACTIVE_AB_END role={role} events={n}',flush=True)
    print('ACTIVE_DIGEST_AB_OK sizes=5 measurements=250 candidates=50 parity=20006 cleanup=true',flush=True)

if __name__=='__main__':main()
