"""Detached custody qualification; no operational keys passed to importer."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import windows_witness_store_lab as base
from qryptpath.msp_witness_store import WitnessStore
from qryptpath.msp_witness_exchange import export_checkpoint,import_checkpoint,decode_packet,_mac
from qryptpath.msp_audit_checkpoint import verify_checkpoint
from qryptpath.msp_archive_chain import ZERO

def child(root):
    # This process receives only custody-specific keys, stream, anchor and
    # bounded packet. No operational DB path, predecessor or archive keys.
    data=json.loads((root/'import.json').read_text())
    assert set(data)=={'storage','witness','stream','previous'}
    store=WitnessStore(root/'witness.db',bytes.fromhex(data['storage']),bytes.fromhex(data['witness']),data['stream'])
    proof=import_checkpoint(store,(root/'packet.json').read_bytes(),expected_receipt=data['previous'],authorized=True)
    print(json.dumps(proof),flush=True)

class Tests(base.Tests):
    def packet(self,prior=None):
        return export_checkpoint(self.active,self.witness,prior=None if prior is None else prior['record'],
                expected_receipt=ZERO if prior is None else prior['receipt'],authorized=True)

    def accept(self,raw,prior=None):
        return import_checkpoint(self.store,raw,expected_receipt=ZERO if prior is None else prior['receipt'],authorized=True)

    def test_detached_process(self):
        initial=self.accept(self.packet())
        self.pair('a'*32)
        raw=self.packet(initial)
        (self.custody/'packet.json').write_bytes(raw)
        (self.custody/'import.json').write_text(json.dumps(dict(storage=self.storage.hex(),witness=self.witness.hex(),
            stream=self.stream,previous=initial['receipt'])))
        # Operational files are deliberately unavailable during import.
        paths=[self.root/n for n in ('original.db','archive.db','successor.db')]
        moved=[]
        try:
            for p in paths:
                dest=p.with_suffix('.offline')
                p.rename(dest)
                moved.append((p,dest))
            proc=subprocess.run([sys.executable,__file__,'child',str(self.custody)],timeout=40,capture_output=True,check=True)
            proof=json.loads(proc.stdout)
            self.assertEqual(proof['sequence'],2)
            self.assertFalse(proof['source_chain_independently_verified'])
            self.assertTrue(proof['exporter_attestation'])
        finally:
            for p,dest in reversed(moved):dest.rename(p)
        self.assertEqual(self.store.latest(expected_receipt=proof['receipt'])['record'],proof['record'])
        self.assertEqual(verify_checkpoint(self.active,self.witness,proof['record'],
            expected_tag=proof['record']['tag'],require_exact=True)['events'],2)
        print('DETACHED_CUSTODY_OK separate_process=true operational_files_unavailable=true publication=2',flush=True)

    def test_duplicate_and_stale(self):
        raw=self.packet()
        first=self.accept(raw)
        with self.assertRaisesRegex(ValueError,'compare-and-swap refused'):self.accept(raw)
        before=hashlib.sha256(self.path.read_bytes()).digest()
        self.assertFalse(self.accept(self.packet(first),first)['advanced'])
        self.assertEqual(hashlib.sha256(self.path.read_bytes()).digest(),before)

    def test_tampered_packet(self):
        packet=json.loads(self.packet());packet['mac']='f'*64
        with self.assertRaisesRegex(ValueError,'authentication refused'):self.accept(json.dumps(packet).encode())

    def test_wrong_key_and_duplicate_fields(self):
        raw=self.packet()
        with self.assertRaises(ValueError):decode_packet(raw,os.urandom(32))
        with self.assertRaises(ValueError):decode_packet(b'{"version":1,"version":1}',self.witness)
        with self.assertRaises(ValueError):decode_packet(b' '*4097,self.witness)

    def test_prior_anchor_mismatch(self):
        first=self.accept(self.packet());self.pair('a'*32)
        raw=self.packet(first)
        with self.assertRaisesRegex(ValueError,'prior receipt mismatch'):
            import_checkpoint(self.store,raw,expected_receipt='e'*64,authorized=True)

    def test_wrong_prior_tag(self):
        first=self.accept(self.packet());self.pair('a'*32)
        p=json.loads(self.packet(first));p['prior_tag']='e'*64
        p['mac']=_mac(self.witness,p['previous'],p['prior_tag'],p['record'])
        with self.assertRaisesRegex(ValueError,'predecessor mismatch'):
            self.accept(json.dumps(p).encode(),first)

    def test_export_rollback_refused(self):
        self.pair('a'*32)
        first=self.accept(self.packet())
        self.rewind(0)
        with self.assertRaisesRegex(ValueError,'rollback refused'):self.packet(first)

    def test_export_pending_refused(self):
        first=self.accept(self.packet())
        self.active.append('a'*32,'save-receipt-v1','intent')
        with self.assertRaisesRegex(ValueError,'unresolved audit intents'):self.packet(first)

    def test_explicit_authorization(self):
        with self.assertRaises(PermissionError):
            export_checkpoint(self.active,self.witness,prior=None,expected_receipt=ZERO)
        with self.assertRaises(PermissionError):
            import_checkpoint(self.store,self.packet(),expected_receipt=ZERO)

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    if len(sys.argv)==3 and sys.argv[1]=='child':
        child(Path(sys.argv[2]))
    else:
        suite=unittest.TestSuite(Tests(n) for n in Tests.__dict__ if n.startswith('test_'))
        raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
