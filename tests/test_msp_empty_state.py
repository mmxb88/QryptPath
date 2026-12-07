"""Actual SQLCipher fresh-state initialization. No service, fake history or key files."""
import secrets,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from qryptpath.msp_empty_state import initialize,verify_initial,START,DONE,FILES
from qryptpath.msp_save_receipts import ReceiptWorkspace
from qryptpath.msp_access import AccessRegistry
from qryptpath.msp_receipt_rpc import ReceiptBroker

class Tests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.root=Path(t.name).absolute()
        self.keys=tuple(secrets.token_bytes(32) for _ in range(3))
        self.password=secrets.token_urlsafe(32)
    def init(self):
        return initialize(self.root,*self.keys,'owner',self.password,authorized=True)
    def test_empty_reopen_and_authentication(self):
        report=self.init()
        self.assertEqual(report,verify_initial(self.root,*self.keys,'owner'))
        self.assertEqual((report['tenants'],report['revisions'],report['audit_events']),(0,0,0))
        self.assertFalse(report['production_authorized'])
        self.assertEqual({p.name for p in self.root.iterdir()},{START,DONE,*FILES})
        for n in FILES:self.assertNotEqual((self.root/n).read_bytes()[:16],b'SQLite format 3\0')
        b=ReceiptBroker(ReceiptWorkspace(self.root/'workspace.db',self.keys[0]),AccessRegistry(self.root/'registry.db',self.keys[1]))
        try:
            with self.assertRaises(PermissionError):b.login('owner','incorrect-password-123')
            token=b.login('owner',self.password)
            self.assertEqual(b.clients(token),[])
            b.logout(token)
            with self.assertRaises(PermissionError):b.clients(token)
        finally:b.close()
    def test_no_consent(self):
        with self.assertRaises(PermissionError):initialize(self.root,*self.keys,'owner',self.password)
        self.assertEqual(list(self.root.iterdir()),[])
    def test_duplicate_keys_or_invalid_password_no_mutation(self):
        with self.assertRaises(ValueError):initialize(self.root,self.keys[0],self.keys[0],self.keys[2],'owner',self.password,authorized=True)
        with self.assertRaises(ValueError):initialize(self.root,*self.keys,'owner','short',authorized=True)
        self.assertEqual(list(self.root.iterdir()),[])
    def test_existing_directory_content_preserved(self):
        p=self.root/'keep';p.write_bytes(b'keep')
        with self.assertRaises(FileExistsError):self.init()
        self.assertEqual(p.read_bytes(),b'keep')
    def test_partial_failure_not_replayed(self):
        with patch('qryptpath.msp_empty_state.AccessRegistry.create',side_effect=OSError('controlled interruption')):
            with self.assertRaises(OSError):self.init()
        self.assertTrue((self.root/START).is_file())
        self.assertTrue((self.root/'workspace.db').is_file())
        self.assertFalse((self.root/DONE).exists())
        with self.assertRaises(FileExistsError):self.init()
        with self.assertRaises(ValueError):verify_initial(self.root,*self.keys,'owner')
    def test_wrong_key_and_altered_receipt_refused(self):
        self.init()
        with self.assertRaises((ValueError,PermissionError)):verify_initial(self.root,secrets.token_bytes(32),*self.keys[1:],'owner')
        (self.root/DONE).write_bytes(b'{}')
        with self.assertRaises(ValueError):verify_initial(self.root,*self.keys,'owner')
    def test_no_second_initialization(self):
        report=self.init()
        with self.assertRaises(FileExistsError):self.init()
        self.assertEqual(verify_initial(self.root,*self.keys,'owner'),report)
if __name__=='__main__':unittest.main(verbosity=2)
