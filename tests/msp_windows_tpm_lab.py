import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from qryptpath.msp_windows_tpm import classify,probe,main

class TPMCapabilityTests(unittest.TestCase):
    def test_unavailable(self):
        r=classify(-2146893802)
        self.assertEqual(r['status'],'unavailable')
        self.assertFalse(r['provider_opened'])
        self.assertEqual(r['native_status'],'0x80090016')

    def test_property_error(self):
        r=classify(0,5)
        self.assertEqual(r['status'],'implementation-unknown')
        self.assertTrue(r['provider_opened'])

    def test_hardware_report_is_not_proof(self):
        r=classify(0,0,1)
        self.assertEqual(r['status'],'hardware-reported')
        self.assertTrue(r['hardware_reported'])
        self.assertFalse(r['physical_tpm_verified'])
        self.assertFalse(r['key_protection_verified'])
        self.assertFalse(r['attestation_verified'])

    def test_software(self):
        self.assertEqual(classify(0,0,2)['status'],'software-reported')

    def test_mixed(self):
        self.assertEqual(classify(0,0,3)['status'],'implementation-ambiguous')

    def test_virtual(self):
        r=classify(0,0,33)
        self.assertTrue(r['virtual_isolation_reported'])
        self.assertFalse(r['physical_tpm_verified'])

    def test_bad_flags(self):
        for value in (None,-1,True,2**32,'1'):
            self.assertEqual(classify(0,0,value)['status'],'implementation-unknown')

    def test_non_windows(self):
        with patch('qryptpath.msp_windows_tpm.sys.platform','linux'):
            self.assertEqual(probe()['status'],'unsupported-platform')

    def test_exclusive_output(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'report.json'
            with patch('qryptpath.msp_windows_tpm.probe',return_value=classify(0,0,1)):
                self.assertEqual(main(['--output',str(p)]),0)
                before=p.read_bytes()
                self.assertEqual(main(['--output',str(p)]),2)
                self.assertEqual(p.read_bytes(),before)
                self.assertFalse(json.loads(before)['physical_tpm_verified'])

    @unittest.skipUnless(sys.platform=='win32','native Windows required')
    def test_actual_provider(self):
        r=probe()
        print('TPM_CAPABILITY',json.dumps(r,sort_keys=True),flush=True)
        self.assertIn(r['status'],('unavailable','implementation-unknown','hardware-reported','software-reported','implementation-ambiguous'))
        self.assertEqual(r['keys_created'],0)
        for field in ('system_modified','physical_tpm_verified','key_protection_verified','attestation_verified'):
            self.assertIs(r[field],False)

if __name__=='__main__':unittest.main()
