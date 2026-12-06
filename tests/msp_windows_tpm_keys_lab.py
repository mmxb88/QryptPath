import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch,MagicMock
from qryptpath.msp_windows_tpm_keys import (encode,decode,protect_key,load_protected_key,
    provision,PlatformKeyStore,NativeRefusal,MAGIC,SIZE)

NAME='QryptPath-TPM-'+'a'*32
KEY=b'x'*32
CIPHER=b'y'*SIZE
TARGET='qryptpath.msp_windows_tpm_keys.PlatformKeyStore'

class EnvelopeTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'workspace.tpm'
        self.fake=MagicMock()
        self.store=self.fake.return_value.__enter__.return_value
        self.store.wrap.return_value=CIPHER
        self.store.unwrap.return_value=KEY

    def test_codec(self):
        self.assertEqual(decode(encode(NAME,CIPHER)),(NAME,CIPHER))

    def test_wrong_format(self):
        raw=encode(NAME,CIPHER)
        for v in (raw[:-1],raw+b'x',b'bad'+raw,raw[:len(MAGIC)]+b'!'+raw[len(MAGIC)+1:],b'x'*32):
            with self.assertRaises(ValueError):decode(v)

    def test_name_and_length(self):
        for name in ('other',NAME.upper(),NAME+'x','../'+NAME):
            with self.assertRaises(ValueError):encode(name,CIPHER)
        with self.assertRaises(ValueError):encode(NAME,CIPHER[:-1])

    def test_consent(self):
        with patch(TARGET,self.fake):
            with self.assertRaises(ValueError):protect_key(KEY,NAME,self.path)
            with self.assertRaises(ValueError):provision(NAME)
            self.fake.assert_not_called()
            self.assertFalse(self.path.exists())

    def test_roundtrip_contract(self):
        # Mock deliberately tests orchestration, not cryptography.
        with patch(TARGET,self.fake):
            protect_key(KEY,NAME,self.path,authorized=True)
            self.assertEqual(self.path.read_bytes(),encode(NAME,CIPHER))
            self.assertEqual(load_protected_key(self.path),KEY)
            self.store.wrap.assert_called_once_with(NAME,KEY)

    def test_roundtrip_mismatch(self):
        self.store.unwrap.return_value=b'z'*32
        with patch(TARGET,self.fake):
            with self.assertRaises(NativeRefusal):protect_key(KEY,NAME,self.path,authorized=True)
        self.assertFalse(self.path.exists())

    def test_no_fallback(self):
        with patch(TARGET,side_effect=NativeRefusal('provider refused')):
            with self.assertRaises(NativeRefusal):protect_key(KEY,NAME,self.path,authorized=True)
            self.assertFalse(self.path.exists())
            self.path.write_bytes(encode(NAME,CIPHER))
            with self.assertRaises(NativeRefusal):load_protected_key(self.path)

    def test_exclusive(self):
        self.path.write_bytes(b'original')
        with patch(TARGET,self.fake):
            with self.assertRaises(FileExistsError):protect_key(KEY,NAME,self.path,authorized=True)
            self.fake.assert_not_called()
        self.assertEqual(self.path.read_bytes(),b'original')

    def test_bad_unwrapped_length(self):
        self.path.write_bytes(encode(NAME,CIPHER))
        self.store.unwrap.return_value=b'short'
        with patch(TARGET,self.fake):
            with self.assertRaises(NativeRefusal):load_protected_key(self.path)

    def test_provision_contract(self):
        with patch(TARGET,self.fake):
            provision(NAME,authorized=True)
            self.store.provision.assert_called_once_with(NAME)

    def test_platform_refusal(self):
        with patch('qryptpath.msp_windows_tpm_keys.sys.platform','linux'):
            with self.assertRaises(NativeRefusal):PlatformKeyStore()

    @unittest.skipUnless(sys.platform=='win32','native Windows only')
    def test_native_unavailable_provider_refused(self):
        from qryptpath.msp_windows_tpm import probe
        r=probe()
        if r['status']=='hardware-reported' and not r['virtual_isolation_reported']:
            with PlatformKeyStore():pass
            print('TPM_NATIVE_PROVIDER_OPENED_NO_KEY_CREATED')
        else:
            with self.assertRaises(NativeRefusal):PlatformKeyStore()
            print('TPM_NATIVE_PROVIDER_REFUSED_NO_KEY_CREATED')

if __name__=='__main__':unittest.main()
