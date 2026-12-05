import subprocess
import unittest
from unittest.mock import patch
import tpm_readonly_admission as probe

GOOD = b'TPM2_PT_FAMILY_INDICATOR:\n  raw: 0x322E3000\n  value: "2.0"\n'

class AdmissionTests(unittest.TestCase):
    def check_denied(self, result):
        for name in ('hardware_verified','provisioning_authorized','runtime_authorized'):
            self.assertIs(result[name], False)

    @patch.object(probe.sys, 'platform', 'win32')
    def test_unsupported(self):
        self.assertEqual(probe.assess(True)['status'], 'unsupported_platform')

    @patch.object(probe, 'node_matches', side_effect=FileNotFoundError)
    @patch.object(probe.subprocess, 'run')
    def test_missing(self, run, node):
        self.check_denied(probe.assess(True)); run.assert_not_called()

    @patch.object(probe, 'node_matches', return_value=False)
    @patch.object(probe.subprocess, 'run')
    def test_mismatch(self, run, node):
        self.assertEqual(probe.assess(True)['status'], 'device_mismatch'); run.assert_not_called()

    @patch.object(probe, 'node_matches', return_value=True)
    @patch.object(probe.subprocess, 'run')
    def test_default_never_queries(self, run, node):
        self.assertEqual(probe.assess()['status'], 'device_present_unqueried'); run.assert_not_called()

    @patch.object(probe, 'node_matches', return_value=True)
    @patch.object(probe.subprocess, 'run', return_value=subprocess.CompletedProcess([],0,GOOD,b''))
    def test_fixed_command(self, run, node):
        result = probe.assess(True)
        self.assertEqual(result['status'], 'tpm2_reported_identity_unverified')
        self.check_denied(result)
        self.assertEqual(run.call_args.args[0], ['/usr/bin/tpm2_getcap','-T','device:/dev/tpmrm0','properties-fixed'])
        self.assertNotIn('TPM2TOOLS_TCTI',run.call_args.kwargs['env'])

    def test_invalid_properties(self):
        for raw in (b'', GOOD+GOOD, GOOD.replace(b'322E3000',b'312E3200'),
                    GOOD.replace(b'"2.0"',b'"1.2"'), b'X'*65537, b'\xff'):
            self.assertFalse(probe.family_is_tpm2(raw))

    @patch.object(probe, 'node_matches', return_value=True)
    @patch.object(probe.subprocess, 'run', side_effect=subprocess.TimeoutExpired('fixed',5))
    def test_timeout(self, run, node):
        self.assertEqual(probe.assess(True)['status'], 'capability_unverified')

    @patch.object(probe, 'node_matches', return_value=True)
    @patch.object(probe.subprocess, 'run', return_value=subprocess.CompletedProcess([],1,GOOD,b''))
    def test_nonzero(self, run, node):
        self.assertEqual(probe.assess(True)['status'], 'capability_unverified')

if __name__ == '__main__': unittest.main()
