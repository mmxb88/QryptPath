"""R6.3 exact-state anchor protocol tests; NOT a hardware qualification."""
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from qryptpath.msp_authority_state_anchor import (
    AuthorityAnchor, AnchoredWitnessStore, fresh_commitment)
from qryptpath.msp_witness_authority_ipc import WitnessStore
from qryptpath.msp_sqlite import MAX_REV

S='1'*64
T='2'*64
A='a'*64
B='b'*64
C='c'*64
IDENTITY='9'*64


class LaboratoryAnchor(AuthorityAnchor):
    """Separate SQLite persistence, test fixture only; replayable itself."""
    def __init__(self,path,initial=None):
        self.path=Path(path)
        if initial is not None:
            with sqlite3.connect(self.path) as db:
                db.execute('CREATE TABLE anchor(identity TEXT PRIMARY KEY,sequence INTEGER,digest TEXT)')
                db.execute('INSERT INTO anchor VALUES(?,?,?)',(IDENTITY,*initial))
        elif not self.path.is_file():
            raise FileNotFoundError(path)

    def connect(self):
        return sqlite3.connect(self.path.as_uri()+'?mode=rw',uri=True)

    def read(self,identity):
        with self.connect() as db:
            row=db.execute('SELECT sequence,digest FROM anchor WHERE identity=?',(identity,)).fetchone()
        if row is None:
            raise PermissionError('unknown anchor')
        return row

    def advance(self,identity,expected,digest):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('UPDATE anchor SET sequence=?,digest=? WHERE identity=? AND sequence=? AND digest=?',
                          (expected[0]+1,digest,identity,*expected)).rowcount!=1:
                raise PermissionError('CAS conflict')
        return expected[0]+1,digest


class AuthorityAnchorLab(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base=Path(temp.name)
        d=self.base/'authority'; d.mkdir(mode=0o700)
        remote=self.base/'external'; remote.mkdir(mode=0o700)
        self.path=d/'witness.db'
        self.key=b'K'*32
        self.store=WitnessStore.provision(self.path,self.key,{S:A,T:A})
        self.external=remote/'anchor.db'
        self.anchor=LaboratoryAnchor(self.external,fresh_commitment(self.store,IDENTITY))
        self.a=self.reopen()

    def reopen(self):
        return AnchoredWitnessStore(WitnessStore(self.path,self.key,{S,T}),IDENTITY,
                                    anchor=LaboratoryAnchor(self.external))

    def test_multiscope_and_restart(self):
        self.assertEqual(self.a.advance(S,(0,A),B),(1,B))
        self.assertEqual(self.a.advance(T,(0,A),C),(1,C))
        self.assertEqual(self.a.anchor.read(IDENTITY)[0],2)
        a=self.reopen()
        self.assertEqual(a.read(S),(1,B))
        self.assertEqual(a.read(T),(1,C))

    def test_complete_authority_replay_denied(self):
        old=self.path.read_bytes()
        self.a.advance(S,(0,A),B)
        self.path.write_bytes(old)
        with self.assertRaises(PermissionError): self.reopen()
        with self.assertRaises(PermissionError): self.a.read(S)
        self.assertEqual(self.a.anchor.read(IDENTITY)[0],1)

    def test_same_sequence_divergent_state_denied(self):
        old=self.path.read_bytes()
        self.a.advance(S,(0,A),B)
        self.path.write_bytes(old)
        # Model a validly authenticated alternate branch at the SAME sequence.
        self.store.advance(T,(0,A),C)
        with self.assertRaises(PermissionError): self.reopen()

    def test_same_scope_alternate_digest_denied(self):
        old=self.path.read_bytes()
        self.a.advance(S,(0,A),B)
        self.path.write_bytes(old)
        self.store.advance(S,(0,A),C)
        with self.assertRaises(PermissionError): self.a.read(T)

    def test_external_unavailability_does_not_write(self):
        raw=self.path.read_bytes()
        with patch.object(self.a.anchor,'read',side_effect=OSError('unavailable')):
            with self.assertRaises(OSError): self.a.advance(S,(0,A),B)
        self.assertEqual(self.path.read_bytes(),raw)
        self.assertEqual(self.reopen().read(S),(0,A))

    def test_post_external_ack_loss_fails_closed(self):
        advance=self.a.anchor.advance
        def lose(*args):
            advance(*args)
            raise OSError('lost acknowledgement')
        with patch.object(self.a.anchor,'advance',side_effect=lose):
            with self.assertRaises(OSError): self.a.advance(S,(0,A),B)
        self.assertEqual(self.store.read(S),(0,A))
        self.assertEqual(self.a.anchor.read(IDENTITY)[0],1)
        with self.assertRaises(PermissionError): self.reopen()

    def test_local_validation_failure_after_external_advance(self):
        validate=self.a._store._validate
        calls=0
        def fail(db):
            nonlocal calls
            calls+=1
            result=validate(db)
            if calls==2: raise OSError('simulated local post-write failure')
            return result
        with patch.object(self.a._store,'_validate',side_effect=fail):
            with self.assertRaises(OSError): self.a.advance(S,(0,A),B)
        self.assertEqual(self.store.read(S),(0,A))
        self.assertEqual(self.a.anchor.read(IDENTITY)[0],1)
        with self.assertRaises(PermissionError): self.reopen()

    def test_stale_cas_does_not_advance_external(self):
        self.a.advance(S,(0,A),B)
        before=self.a.anchor.read(IDENTITY)
        with self.assertRaises(PermissionError): self.a.advance(S,(0,A),C)
        self.assertEqual(self.a.anchor.read(IDENTITY),before)

    def test_nonfresh_bootstrap_and_wrong_identity(self):
        with self.assertRaises(PermissionError):
            AnchoredWitnessStore(self.store,'8'*64,anchor=self.anchor)
        self.a.advance(S,(0,A),B)
        with self.assertRaises(PermissionError): fresh_commitment(self.store,IDENTITY)

    def test_exhausted_global_sequence_refused(self):
        from qryptpath.msp_authority_state_anchor import _commitment
        rows={S:(MAX_REV-1,A),T:(1,A)}
        with self.store._transaction() as db:
            for scope,(counter,digest) in rows.items():
                db.execute('UPDATE witness SET counter=?,digest=?,tag=? WHERE scope=?',
                           (counter,digest,self.store._tag(self.key,(scope,counter,digest)),scope))
        with self.anchor.connect() as db:
            db.execute('UPDATE anchor SET sequence=?,digest=?',(MAX_REV,_commitment(IDENTITY,rows)))
        a=self.reopen()
        with self.assertRaises(PermissionError): a.advance(T,(1,A),B)
        self.assertEqual(a.read(T),(1,A))

    def test_replay_of_both_stores_not_detected_negative_control(self):
        """Explicit limitation: no permanence claim for the test backend."""
        old=self.path.read_bytes()
        external=self.external.read_bytes()
        self.a.advance(S,(0,A),B)
        self.path.write_bytes(old)
        self.external.write_bytes(external)
        self.assertEqual(self.reopen().read(S),(0,A))


if __name__=='__main__':
    unittest.main()
