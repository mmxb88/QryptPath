import tempfile,unittest
from pathlib import Path
from qryptpath.quality_index_03 import QualityIndex
from qryptpath.offline_observation_register import encode

def op(n,tenant="lab"):
    raw=encode(dict(schema="qryptpath-public-certificates-1",total=1,rows=[
        dict(sha256=f"{n:064x}",public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11")]))
    return ("source","lab","machine",(raw,tenant))

class AtomicSourceBatches(unittest.TestCase):
    def test_atomic_failure_and_unchanged_existing_evidence(self):
        with tempfile.TemporaryDirectory() as d, QualityIndex(Path(d)/"base.db","lab",create=True,authorized=True) as ix:
            self.assertEqual(ix.add_validated_batch([op(1),op(1)],authorized=True),[1,0])
            with self.assertRaisesRegex(ValueError,"tenant"):
                ix.add_validated_batch([op(2),op(3,"wrong")],authorized=True)
            self.assertEqual(ix.counts(),dict(observation=1,source=1,imported=1,provenance=1))
            row=ix.find("certificate",f"{1:064x}")[0]
            self.assertEqual(ix.source_bytes(row["sources"][0],authorized=True),op(1)[3][0])
            self.assertEqual(ix.add_validated_batch([op(2),op(3)],authorized=True),[1,1])
    def test_consent_and_bounds(self):
        with tempfile.TemporaryDirectory() as d, QualityIndex(Path(d)/"base.db","lab",create=True,authorized=True) as ix:
            with self.assertRaises(PermissionError):ix.add_validated_batch([op(1)])
            with self.assertRaisesRegex(ValueError,"bounded"):
                ix.add_validated_batch([op(1)]*33,authorized=True)
            self.assertEqual(ix.counts()["observation"],0)
