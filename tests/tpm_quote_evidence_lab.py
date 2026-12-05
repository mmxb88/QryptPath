"""Actual simulator quote integration; all PCR policies are synthetic."""
import unittest
from unittest.mock import patch
import tpm_credential_activation_lab as fixture
from tpm_quote_evidence import QuoteChallenge,qualification,verify_quote

class Lab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.Lab.setUpClass.__func__(cls)
        cls.dev.run('pcrread','sha256:0,7','-F','values','-o','baseline.pcr')
        cls.baseline=(cls.dev.p/'baseline.pcr').read_bytes()
        assert len(cls.baseline)==64

    def setUp(self):
        self.c=QuoteChallenge(self.baseline)
        self.args=(self.leaf,self.root,self.pin,self.dev.spki,self.dev.public)

    def quote(self,nonce,*,handle='0x81010002',selection='sha256:0,7',device=None):
        device=device or self.dev
        device.run('quote','-c',handle,'-l',selection,'-g','sha256',
                   '-q',nonce.hex(),'-m','quote.msg','-s','quote.sig','-f','tss')
        return (device.p/'quote.msg').read_bytes(),(device.p/'quote.sig').read_bytes()

    def begin(self):
        token,blob=self.c.issue(*self.args)
        return token,self.dev.activate(blob)

    def finish(self,token,response,message,signature,*,expected=False,activation=True):
        result=self.c.complete(token,self.dev.public,self.dev.spki,response,message,signature)
        self.assertIs(result['quote_verified'],expected)
        self.assertIs(result['activation_verified'],activation)
        for k in ('hardware_verified','provisioning_authorized','runtime_authorized'):
            self.assertIs(result[k],False)

    def test_valid_and_replay(self):
        t,s=self.begin(); m,g=self.quote(qualification(t,s))
        self.finish(t,s,m,g,expected=True)
        self.finish(t,s,m,g,activation=False)

    def test_wrong_nonce_signed(self):
        t,s=self.begin(); m,g=self.quote(b'\x42'*32)
        self.finish(t,s,m,g)

    def test_wrong_ak_signed(self):
        t,s=self.begin(); m,g=self.quote(qualification(t,s),handle='0x81010003')
        self.finish(t,s,m,g)

    def test_wrong_pcr_selection_signed(self):
        t,s=self.begin(); m,g=self.quote(qualification(t,s),selection='sha256:0,8')
        self.finish(t,s,m,g)

    def test_wrong_pcr_policy(self):
        self.c=QuoteChallenge(bytes([self.baseline[0]^1])+self.baseline[1:])
        t,s=self.begin(); m,g=self.quote(qualification(t,s))
        self.finish(t,s,m,g)

    def test_signature_tampered(self):
        t,s=self.begin(); m,g=self.quote(qualification(t,s))
        self.finish(t,s,m,g[:-1]+bytes([g[-1]^1]))

    def test_message_tampered(self):
        t,s=self.begin(); m,g=self.quote(qualification(t,s))
        self.finish(t,s,m[:-1]+bytes([m[-1]^1]),g)

    def test_trailing_bytes(self):
        t,s=self.begin(); m,g=self.quote(qualification(t,s))
        self.assertFalse(verify_quote(self.dev.public,m+b'\0',g,qualification(t,s),self.baseline))
        self.finish(t,s,m,g+b'\0')

    def test_activation_failure(self):
        t,s=self.begin(); m,g=self.quote(qualification(t,s))
        self.finish(t,b'\0'*32,m,g,activation=False)
        self.finish(t,s,m,g,activation=False)

    def test_expired_activation(self):
        t,s=self.begin(); m,g=self.quote(qualification(t,s))
        with patch('tpm_credential_challenge.time.monotonic',return_value=float('inf')):
            self.finish(t,s,m,g,activation=False)

    def test_quote_from_previous_activation(self):
        t,s=self.begin(); m,g=self.quote(qualification(t,s))
        self.finish(t,s,m,g,expected=True)
        t2,s2=self.begin()
        self.finish(t2,s2,m,g)

    def test_z_real_pcr_change(self):
        # Last case mutates only the ephemeral simulator, never a host TPM.
        t,s=self.begin()
        self.dev.run('pcrextend','7:sha256='+'a5'*32)
        m,g=self.quote(qualification(t,s))
        self.finish(t,s,m,g)

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Lab)
    assert suite.countTestCases()==12
    r=unittest.TextTestRunner(verbosity=2).run(suite)
    if not r.wasSuccessful() or r.testsRun!=12 or r.skipped or r.expectedFailures:
        raise SystemExit(1)
