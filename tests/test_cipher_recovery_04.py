"""Native encrypted WAL recovery; processes stopped, not physical power failures."""
import hashlib,os,secrets,subprocess,sys,tempfile,unittest
from pathlib import Path
from qryptpath.quality_cipher_index_04 import EncryptedQualityIndex

CHILD = r"""
import os,sys
from qryptpath.quality_cipher_index_04 import EncryptedQualityIndex
from qryptpath.offline_observation_register import encode,normalize
key=sys.stdin.buffer.read()
with EncryptedQualityIndex(sys.argv[1],"recovery-lab",key=key,authorized=True) as ix:
    before=sys.argv[2]=="precommit"
    if before:
        ix.db.execute("BEGIN IMMEDIATE")
    raw=encode(dict(schema="qryptpath-public-certificates-1",total=1,rows=[dict(
        sha256="d"*64,public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11")]))
    if before:
        ix._ingest("lab","synthetic-recovery-machine",raw,normalize(raw))
    else:
        ix.add_source("lab","synthetic-recovery-machine",raw,tenant="recovery-lab",authorized=True)
    os._exit(79)
"""

@unittest.skipUnless(os.name=="posix","POSIX encrypted profile")
class EncryptedRecovery(unittest.TestCase):
    def test_forced_process_exit_around_native_commit(self):
        with tempfile.TemporaryDirectory(prefix="qrypt-recovery-lab-") as td:
            target=Path(td)/"encrypted.qpi"
            key=secrets.token_bytes(32)
            with EncryptedQualityIndex(target,"recovery-lab",key=key,create=True,authorized=True) as i:
                self.assertTrue(i.verify_integrity())
            for phase,expected in (("precommit",0),("postcommit",1)):
                result=subprocess.run([sys.executable,"-B","-c",CHILD,str(target),phase],
                    input=key,capture_output=True,check=False,timeout=8)
                self.assertEqual(result.returncode,79,result.stderr.decode())
                wal=Path(str(target)+"-wal")
                self.assertTrue(wal.exists())
                self.assertNotIn(b"synthetic-recovery-machine",wal.read_bytes())
                with EncryptedQualityIndex(target,"recovery-lab",key=key,authorized=True) as i:
                    self.assertTrue(i.verify_integrity())
                    self.assertEqual(i.counts()["observation"],expected)
                    if expected:
                        row=i.find("certificate","d"*64)[0]
                        self.assertEqual(hashlib.sha256(i.source_bytes(row["sources"][0],authorized=True)).hexdigest(),row["sources"][0])
                print("forced_exit=79 phase="+phase+" recovered_rows="+str(expected),flush=True)
