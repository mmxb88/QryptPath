import json
import subprocess
import unittest
from unittest.mock import patch
from msp_cert_inventory_lab import fixture
from qryptpath.msp_local_discovery import collect_windows

class LocalDiscoveryTests(unittest.TestCase):
    def test_invalid_scope(self):
        with self.assertRaises(ValueError): collect_windows('Remote','Root')

    def test_non_windows(self):
        with patch('qryptpath.msp_local_discovery.sys.platform','linux'):
            with self.assertRaises(OSError): collect_windows('CurrentUser','Root')

    def invoke(self,stdout,returncode=0):
        with patch('qryptpath.msp_local_discovery.sys.platform','win32'), \
             patch.dict('os.environ',{'SystemRoot':str(__import__('pathlib').Path.cwd())}), \
             patch('pathlib.Path.is_file',return_value=True), \
             patch('qryptpath.msp_local_discovery.subprocess.run',return_value=subprocess.CompletedProcess([],returncode,stdout,b'')) as run:
            result=collect_windows('CurrentUser','Root')
            args,kwargs=run.call_args
            self.assertNotIn('-ExecutionPolicy',args[0])
            self.assertFalse(kwargs['shell'])
            self.assertEqual(kwargs['timeout'],20)
            self.assertEqual(args[0][-4:],['-Location','CurrentUser','-Store','Root'])
            return result

    def test_success(self):
        r=self.invoke(json.dumps(fixture()).encode())
        self.assertEqual(r['total'],3)
        self.assertFalse(r['migration_authorized'])

    def test_scope_mismatch(self):
        with self.assertRaises(ValueError): self.invoke(json.dumps(dict(fixture(),store='CA')).encode())

    def test_failed_command(self):
        with self.assertRaises(ValueError): self.invoke(b'',2)

    def test_invalid_output(self):
        with self.assertRaises(ValueError): self.invoke(b'not json')

if __name__=='__main__': unittest.main()
