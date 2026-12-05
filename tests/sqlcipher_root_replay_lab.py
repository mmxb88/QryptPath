"""R5.52 real SQLCipher integration; independent SQLite witness test double.

The witness file is intentionally NOT a hardware or production backend.
Tests replay local service roots while leaving the witness untouched.
"""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sqlcipher_backup_operator_ipc_lab as operator_lab
from qryptpath.msp_anchored_portfolio import AnchoredPortfolio
from qryptpath.msp_cipher_restore import RestoreRegistry
from qryptpath.msp_backup_keys import key_id
from qryptpath.msp_root_replay_witness import (
    ReplayWitness, WitnessedMutationAnchor, WitnessedRestoreExternal, enroll_fresh)
from qryptpath.msp_sqlite import MAX_REV
from test_msp_portfolio import document


class LaboratoryWitness(ReplayWitness):
    def __init__(self, path, *, create=False):
        self.path = Path(path)
        if create:
            with sqlite3.connect(self.path) as db:
                db.execute('CREATE TABLE witness(scope TEXT PRIMARY KEY, counter INTEGER, digest TEXT)')
        elif not self.path.is_file():
            raise FileNotFoundError(path)

    def connect(self):
        return sqlite3.connect(self.path.as_uri()+'?mode=rw', uri=True)

    def enroll(self, scope, digest):
        with self.connect() as db:
            db.execute('INSERT INTO witness VALUES (?,0,?)', (scope, digest))
        return 0, digest

    def read(self, scope):
        with self.connect() as db:
            row = db.execute('SELECT counter,digest FROM witness WHERE scope=?',(scope,)).fetchone()
        if row is None:
            raise PermissionError('unprovisioned witness')
        return row

    def advance(self, scope, expected, digest):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            updated = db.execute('UPDATE witness SET counter=?,digest=? WHERE scope=? AND counter=? AND digest=?',
                (expected[0]+1, digest, scope, *expected)).rowcount
            if updated != 1:
                raise PermissionError('witness CAS conflict')
        return expected[0]+1, digest


class ReplayLab(unittest.TestCase):
    def setUp(self):
        f = operator_lab.BackupOperatorLab('test_full_encrypted_roundtrip_and_private_files')
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.f = f
        self.m = f.f
        self.legacy_anchor, self.legacy_external = self.m.anchor, f.external
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.witness_path = Path(temp.name)/'authority.db'
        self.w = LaboratoryWitness(self.witness_path, create=True)
        self.ps = enroll_fresh(self.legacy_anchor, self.w)
        self.bs = enroll_fresh(self.legacy_external, self.w)
        self.assertNotEqual(self.ps, self.bs)
        self.open_profile()

    def open_profile(self):
        f, m = self.f, self.m
        self.a = WitnessedMutationAnchor(m.root,m.identity,m.client,m.key,witness=self.w)
        self.b = WitnessedRestoreExternal(f.external_dir/'root.db',
            m.identity,m.client,f.service_key,witness=self.w)
        self.p = AnchoredPortfolio(m.f.path,m.f.a,m.f.s,m.f.clock,
            anchor=self.a,context=m.context)
        self.r = RestoreRegistry(f.registry.path,self.b,f.r)
        m.anchor, m.p, f.external, f.registry = self.a,self.p,self.b,self.r
        f.server = f.make_server()

    def mutate(self):
        return self.p.put(self.m.f.token,'a',document('a'),1)

    def publish(self):
        self.f.call('stage')
        self.f.call('finish')

    def test_witnessed_full_roundtrip(self):
        self.assertEqual(self.mutate(),2)
        self.publish()
        self.assertTrue(self.f.call('restore')['restore_executed'])
        self.assertEqual(self.w.read(self.ps)[0],2)
        self.assertEqual(self.w.read(self.bs)[0],6)
        self.assertEqual((self.f.out/'restored.db').read_bytes(),self.m.f.path.read_bytes())

    def test_replay_whole_portfolio_root_denied(self):
        old = [(p,p.read_bytes()) for p in (self.m.root,self.m.f.path)]
        self.mutate()
        for p,raw in old:
            p.write_bytes(raw)
        with self.assertRaises(PermissionError):
            self.open_profile()

    def test_replayed_policy_and_root_do_not_resurrect_revoked_key(self):
        self.publish()
        old = [(p,p.read_bytes()) for p in (self.b.path,self.r.path)]
        self.r.change(self.b.read(),revoke=key_id(self.f.b))
        for p,raw in old:
            p.write_bytes(raw)
        with self.assertRaises(PermissionError):
            self.open_profile()
        self.assertFalse(any(self.f.out.iterdir()))

    def test_ready_replay_at_same_generation_after_pending_denied(self):
        old = self.m.root.read_bytes()
        with patch.object(self.a,'_finish_mutation',side_effect=OSError('lost')):
            with self.assertRaises(OSError):
                self.mutate()
        self.assertEqual(self.a.read()[0],0)
        self.assertTrue(self.a.read()[2])
        self.assertEqual(self.w.read(self.ps)[0],1)
        self.m.root.write_bytes(old)
        with self.assertRaises(PermissionError):
            self.a.read()

    def test_pending_replay_after_policy_completion_denied(self):
        before = []
        finish = self.b.end_backup
        def capture(*args):
            before.append(self.b.path.read_bytes())
            return finish(*args)
        with patch.object(self.b,'end_backup',side_effect=capture):
            self.f.call('stage')
        self.assertEqual(self.w.read(self.bs)[0],2)
        self.b.path.write_bytes(before[0])
        with self.assertRaises(PermissionError):
            self.b.read()

    def test_unavailable_witness_blocks_before_mutation(self):
        old = self.m.f.checkpoint()
        with patch.object(self.w,'read',side_effect=OSError('offline')):
            with self.assertRaises(OSError):
                self.mutate()
        self.assertEqual(self.m.f.checkpoint(),old)
        self.assertEqual(self.w.read(self.ps)[0],0)

    def test_cas_ack_loss_fails_closed(self):
        old = self.m.f.checkpoint()
        advance = self.w.advance
        def lose(*args):
            advance(*args)
            raise OSError('ack lost')
        with patch.object(self.w,'advance',side_effect=lose):
            with self.assertRaises(OSError):
                self.mutate()
        self.assertEqual(self.m.f.checkpoint(),old)
        self.assertEqual(self.w.read(self.ps)[0],1)
        with self.assertRaises(PermissionError):
            self.open_profile()

    def test_duplicate_enrollment_and_unprovisioned_scope_denied(self):
        with self.assertRaises(sqlite3.IntegrityError):
            enroll_fresh(self.legacy_anchor,self.w)
        with self.assertRaises(PermissionError):
            self.w.read('0'*64)
        self.assertEqual(self.w.read(self.ps)[0],0)

    def test_exhausted_counter_blocks_mutation(self):
        old = self.m.f.checkpoint()
        with self.w.connect() as db:
            db.execute('UPDATE witness SET counter=? WHERE scope=?',(MAX_REV,self.ps))
        with self.assertRaises(PermissionError):
            self.mutate()
        self.assertEqual(self.m.f.checkpoint(),old)

    def test_independent_witness_reopen_and_mixed_profile_denied(self):
        self.mutate()
        self.w = LaboratoryWitness(self.witness_path)
        self.open_profile()
        self.assertEqual(self.w.read(self.ps)[0],2)
        self.f.registry = RestoreRegistry(self.r.path,self.legacy_external,self.f.r)
        with self.assertRaises(PermissionError):
            self.f.make_server()
