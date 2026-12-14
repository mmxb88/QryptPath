from dataclasses import asdict
import ast
import errno
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlcipher3 import dbapi2
from qryptpath.continuity_consol03 import Generation,_connect, stage_next,verify_candidate

def create(path,key,tenant="lab1",v=1):
    path.touch(mode=0o600)
    root=Path(__file__).resolve().parents[1]
    pinned=root/"baseline/quality_index_03.py"
    raw=(pinned if pinned.exists() else root/"qryptpath/quality_index_03.py").read_bytes()
    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()=="37d79f8b9f9c16b52b8fdc74e7fa220865f2f1d9"
    tree=ast.parse(raw)
    schema=next(ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign)
                and isinstance(n.targets[0],ast.Name) and n.targets[0].id=="SCHEMA")
    db=dbapi2.connect(str(path))
    try:
        db.execute('PRAGMA key="x\''+key.hex()+'\'"')
        db.execute('PRAGMA foreign_keys=ON')
        db.executescript(schema)
        db.executemany('INSERT INTO meta VALUES (?,?)',[("tenant",tenant),("format","quality-private-index")])
        db.execute('INSERT INTO source VALUES ("evidence", ?,23)', (b"QRYPTPATH-FIXTURE-ONLY!",))
        db.execute('INSERT INTO observation VALUES (1,"fleet1","machine1","certificate","cert1",NULL,NULL,"{}")')
        db.execute('INSERT INTO provenance VALUES (1,"evidence")')
        db.execute('INSERT INTO imported VALUES ("fleet1","machine1","evidence")')
        db.execute('CREATE TABLE ux_history (id TEXT PRIMARY KEY, json TEXT NOT NULL)')
        db.execute('INSERT INTO ux_history VALUES ("runA","[]")')
        if v==2: db.execute('CREATE INDEX locate_index_machine ON observation(fleet,machine,oid)')
        db.execute("PRAGMA user_version="+str(v))
        db.commit()
    finally:db.close()

def head(key,g,challenge):
    body={"protocol":"qryptpath-current-generation-v1","head":asdict(g),"challenge":challenge.hex()}
    return body,key.sign(b"QryptPath-Consol03-HEAD\x00"+json.dumps(body,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode())

class NativeContinuity(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root=Path(self.tmp.name)
        self.srcdir=root/"snapshot"; self.srcdir.mkdir(mode=0o700)
        self.out=root/"staged"; self.out.mkdir(mode=0o700)
        self.old=secrets.token_bytes(32);self.new=secrets.token_bytes(32)
        self.p=self.srcdir/"snapshot.qpi"
        create(self.p,self.old)
        self.before=self.p.read_bytes()
        self.dest=self.out/"candidate-g2.qpi"
    def go(self,**kw):
        return stage_next(self.p,self.out,"lab1",1,self.old,self.new,authorized=True,recheck=lambda:True,**kw)
    def verify(self,g,signer,challenge,ask=None):
        msg,sig=head(signer,g,challenge)
        return verify_candidate(self.dest,g,self.new,msg,sig,signer.public_key().public_bytes_raw(),ask or challenge)
    def immutable(self):
        self.assertEqual(self.p.read_bytes(),self.before)
        self.assertFalse(Path(str(self.p)+"-wal").exists())
    def test_rotate_and_migrate_exact_candidate_schema(self):
        g=self.go()
        self.assertEqual((g.generation,g.schema),(2,2))
        self.assertEqual(g.predecessor_sha256,hashlib.sha256(self.before).hexdigest())
        self.assertEqual(g.payload_sha256,hashlib.sha256(self.dest.read_bytes()).hexdigest())
        self.assertNotIn(b"QRYPTPATH-FIXTURE-ONLY!",self.dest.read_bytes())
        with self.assertRaises(dbapi2.DatabaseError): _connect(self.dest,self.old)
        self.assertFalse(self.verify(g,Ed25519PrivateKey.generate(),secrets.token_bytes(32))["activated"])
        self.immutable()
    def test_v2_to_v2_rotation_preserves_schema(self):
        p=self.srcdir/"source-v2.qpi"; create(p,self.old,v=2)
        before=p.read_bytes()
        g=stage_next(p,self.out,"lab1",1,self.old,self.new,authorized=True,recheck=lambda:True)
        self.assertEqual((2,2),(g.schema,g.generation))
        self.assertEqual(before,p.read_bytes())
    def test_publication_collision_never_replaces(self):
        self.dest.write_bytes(b"previous candidate")
        with self.assertRaises(FileExistsError): self.go()
        self.assertEqual(self.dest.read_bytes(),b"previous candidate")
        self.immutable()
    def test_permission_revocation_before_link(self):
        levels=iter([True,False])
        with self.assertRaises(PermissionError):
            stage_next(self.p,self.out,"lab1",1,self.old,self.new,authorized=True,recheck=lambda:next(levels))
        self.assertFalse(self.dest.exists())
        self.immutable()
    def test_wrong_tenant_and_same_key_refused(self):
        for tenant,new in [("other",self.new),("lab1",self.old)]:
            with self.assertRaises(ValueError):
                stage_next(self.p,self.out,tenant,1,self.old,new,authorized=True,recheck=lambda:True)
        self.assertFalse(self.dest.exists())
    def test_eio_on_publish(self):
        with patch("os.link",side_effect=OSError(errno.EIO,"injected write failure")):
            with self.assertRaises(OSError): self.go()
        self.assertFalse(self.dest.exists())
        self.immutable()
    def test_stale_challenge_wrong_signer_or_changed_bytes_refused(self):
        g=self.go()
        k=Ed25519PrivateKey.generate(); challenge=secrets.token_bytes(32)
        msg,sig=head(k,g,challenge)
        with self.assertRaises(ValueError): self.verify(g,k,challenge,ask=secrets.token_bytes(32))
        with self.assertRaises(InvalidSignature):
            verify_candidate(self.dest,g,self.new,msg,sig,Ed25519PrivateKey.generate().public_key().public_bytes_raw(),challenge)
        self.dest.write_bytes(self.dest.read_bytes()+b"changed")
        with self.assertRaises(ValueError): self.verify(g,k,challenge)
        self.immutable()
    def _crash(self,boundary):
        cli=r'''
import json,os,sys
from qryptpath.continuity_consol03 import stage_next
src,out,old,new,boundary=json.load(sys.stdin)
def stop(stage):
    if stage==boundary: os._exit(79)
stage_next(src,out,"lab1",1,bytes.fromhex(old),bytes.fromhex(new),authorized=True,recheck=lambda:True,fault=stop)
'''
        r=subprocess.run([sys.executable,"-c",cli],input=json.dumps([str(self.p),str(self.out),self.old.hex(),self.new.hex(),boundary]),text=True,capture_output=True,timeout=15)
        self.assertEqual(r.returncode,79,r.stderr)
        self.immutable()
    def test_process_interrupted_before_publication(self):
        self._crash("before_publication")
        self.assertFalse(self.dest.exists())
        self.assertTrue(self.go().payload_sha256)
    def test_process_interrupted_between_link_and_detach(self):
        self._crash("after_link")
        self.assertEqual(self.dest.stat().st_nlink,2)
        g=Generation("lab1",2,hashlib.sha256(self.before).hexdigest(),hashlib.sha256(self.dest.read_bytes()).hexdigest(),2)
        with self.assertRaises(ValueError):self.verify(g,Ed25519PrivateKey.generate(),secrets.token_bytes(32))
    def test_process_interrupted_after_publication_candidate_only(self):
        self._crash("after_publication")
        g=Generation("lab1",2,hashlib.sha256(self.before).hexdigest(),hashlib.sha256(self.dest.read_bytes()).hexdigest(),2)
        self.assertFalse(self.verify(g,Ed25519PrivateKey.generate(),secrets.token_bytes(32))["activated"])
        self.assertEqual(self.dest.stat().st_nlink,1)
        with self.assertRaises(FileExistsError):self.go()

if __name__=="__main__":
    unittest.main()
