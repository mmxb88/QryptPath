"""Read-only diagnosis: never repair or authorize runtime."""
import unittest
from unittest.mock import patch
import sqlite3

import test_authority_state_anchor as lab
from qryptpath.msp_authority_diagnostics import diagnose_authority

I,S,T,A,B,C=lab.IDENTITY,lab.S,lab.T,lab.A,lab.B,lab.C


class DiagnosticsLab(unittest.TestCase):
    def setUp(self):
        self.f=lab.AuthorityAnchorLab('test_multiscope_and_restart')
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.anchor=self.f.a.anchor

    def check(self,status,local,external):
        paths=(self.f.path,self.f.external)
        before=[p.read_bytes() for p in paths]
        with patch.object(self.anchor,'advance',side_effect=AssertionError('no mutation')):
            result=diagnose_authority(self.f.store,I,anchor=self.anchor)
        self.assertEqual(result,dict(schema='qryptpath-authority-diagnostic-v1',
            status=status,local_sequence=local,external_sequence=external,
            recovery_authorized=False,runtime_authorized=False))
        self.assertEqual([p.read_bytes() for p in paths],before)

    def test_matched_does_not_authorize(self):
        self.f.a.advance(S,(0,A),B)
        self.check('matched',1,1)

    def test_external_ahead(self):
        old=self.f.path.read_bytes()
        self.f.a.advance(S,(0,A),B)
        self.f.path.write_bytes(old)
        self.check('external_ahead',0,1)
        with self.assertRaises(PermissionError): self.f.reopen()

    def test_local_ahead(self):
        self.f.store.advance(S,(0,A),B)
        self.check('local_ahead',1,0)
        with self.assertRaises(PermissionError): self.f.reopen()

    def test_equal_sequence_divergence(self):
        old=self.f.path.read_bytes()
        self.f.a.advance(S,(0,A),B)
        self.f.path.write_bytes(old)
        self.f.store.advance(T,(0,A),C)
        self.check('same_sequence_divergence',1,1)

    def test_tampered_local_refuses_external_observation(self):
        with sqlite3.connect(self.f.path) as db:
            db.execute('UPDATE witness SET digest=? WHERE scope=?',(B,S))
        with patch.object(self.anchor,'read',side_effect=AssertionError('invalid local')):
            self.check('local_unverified',None,None)

    def test_unavailable_external(self):
        with patch.object(self.anchor,'read',side_effect=OSError('offline')):
            self.check('external_unverified',0,None)

    def test_malformed_external_receipt(self):
        with patch.object(self.anchor,'read',return_value=(True,A)):
            self.check('external_unverified',0,None)

    def test_untrusted_input_denied(self):
        with self.assertRaises(PermissionError):
            diagnose_authority(self.f.store,I,anchor=object())
        with self.assertRaises(PermissionError):
            diagnose_authority(object(),I,anchor=self.anchor)

    def test_dual_rollback_is_not_detected(self):
        local=self.f.path.read_bytes()
        remote=self.f.external.read_bytes()
        self.f.a.advance(S,(0,A),B)
        self.f.path.write_bytes(local)
        self.f.external.write_bytes(remote)
        self.check('matched',0,0)
