"""Real subprocess termination at durable transition boundaries."""
import json
import os
import subprocess
import sys
import unittest
from qryptpath.msp_backup_transition import TransitionExternal, TransitionRegistry, recover_transition
from qryptpath.msp_backup_keys import key_id
from qryptpath.msp_backup_diagnostic import diagnose
import test_msp_backup_transition

CHILD = '''
import json, os, sys
from qryptpath.msp_backup_transition import TransitionExternal, TransitionRegistry
p,e,identity,client,service,new,phase=json.load(sys.stdin)
class Crash(TransitionExternal):
    def reserve(self, expected, successor):
        super().reserve(expected, successor)
        if phase == "reserved": os._exit(81)
    def complete(self, expected, successor):
        if phase == "committed": os._exit(82)
        result=super().complete(expected, successor)
        os._exit(83)
ext=Crash(e,identity,bytes.fromhex(client),bytes.fromhex(service))
TransitionRegistry(p,ext).change(ext.read(),new_key=bytes.fromhex(new))
'''

@unittest.skipUnless(sys.platform == 'linux', 'Linux crash lab')
class BackupCrashTests(unittest.TestCase):
    def setUp(self):
        self.f=test_msp_backup_transition.BackupTransitionTests('test_normal')
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()

    def crash(self, phase, code):
        f=self.f
        args=[str(f.path),str(f.ext.path),f.f.identity,f.f.client.hex(),f.f.service.hex(),f.f.new.hex(),phase]
        result=subprocess.run([sys.executable,'-c',CHILD],input=json.dumps(args),text=True,timeout=15,capture_output=True)
        self.assertEqual(result.returncode,code,result.stderr)
        return TransitionExternal(f.ext.path,f.f.identity,f.f.client,f.f.service)

    def test_exit_after_reservation(self):
        ext=self.crash('reserved',81)
        self.assertEqual(diagnose(self.f.path,ext)['status'],'pending_same')
        with self.assertRaises(PermissionError): recover_transition(self.f.path,ext,ext.read())
        with self.assertRaises(PermissionError): TransitionRegistry(self.f.path,ext)

    def test_exit_after_local_commit(self):
        ext=self.crash('committed',82)
        self.assertEqual(diagnose(self.f.path,ext)['status'],'pending_different')
        pending=ext.read()
        recover_transition(self.f.path,ext,pending)
        self.assertEqual(TransitionRegistry(self.f.path,ext).read()['policy']['keys'][key_id(self.f.f.new)],'active')
        with self.assertRaises(PermissionError): recover_transition(self.f.path,ext,pending)

    def test_exit_after_external_completion(self):
        ext=self.crash('completed',83)
        self.assertEqual(diagnose(self.f.path,ext)['status'],'ready_match')
        self.assertEqual(TransitionRegistry(self.f.path,ext).read()['generation'],1)
