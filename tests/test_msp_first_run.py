"""Native Windows first-run provisioning and actual Tk controls."""
import tempfile
import secrets
import time
import tkinter as tk
import unittest
from pathlib import Path
from unittest.mock import patch
from qryptpath.msp_first_run import provision, RECOVERY_KEY_NAME
from qryptpath.msp_first_run_desktop import FirstRunDesktop
from qryptpath.msp_initial_key_custody import load, NAME
from qryptpath.msp_initial_key_recovery import read_recovery, RECOVERY_NAME
from qryptpath.msp_empty_state import verify_initial, START, DONE
from qryptpath.msp_save_receipts import ReceiptWorkspace
from qryptpath.msp_access import AccessRegistry
from qryptpath.msp_receipt_rpc import ReceiptBroker

class FirstRun(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name).absolute()
        self.paths={name:root/name for name in ("state","vault","recovery","key_directory")}
        for p in self.paths.values():p.mkdir()
        self.password=secrets.token_urlsafe(32)
        self.args=dict(**self.paths,administrator="owner",password=self.password)
        self.confirm=dict(confirmed=True,synthetic=True,private_acl_confirmed=True)

    def verify(self):
        keys=load(self.paths["vault"])
        key=(self.paths["key_directory"]/RECOVERY_KEY_NAME).read_bytes()
        self.assertEqual(read_recovery(self.paths["recovery"],key),keys)
        self.assertEqual(len(set((*keys,key))),4)
        report=verify_initial(self.paths["state"],*keys,"owner")
        self.assertEqual((report["tenants"],report["audit_events"]),(0,0))
        broker=ReceiptBroker(ReceiptWorkspace(self.paths["state"]/"workspace.db",keys[0]),AccessRegistry(self.paths["state"]/"registry.db",keys[1]))
        try:
            token=broker.login("owner",self.password)
            self.assertEqual(broker.clients(token),[])
        finally:broker.close()

    def test_provision_and_no_replay(self):
        result=provision(**self.args,**self.confirm)
        self.assertTrue(result["complete"])
        self.assertFalse(result["service_started"])
        self.verify()
        with self.assertRaises(FileExistsError):provision(**self.args,**self.confirm)
        self.verify()

    def test_preflight_no_mutation(self):
        for key in self.confirm:
            flags=dict(self.confirm);flags[key]=False
            with self.assertRaises(PermissionError):provision(**self.args,**flags)
        with self.assertRaises(ValueError):provision(**dict(self.args,password="short"),**self.confirm)
        with self.assertRaises(ValueError):provision(**dict(self.args,recovery=self.paths["vault"]),**self.confirm)
        self.assertTrue(all(not list(p.iterdir()) for p in self.paths.values()))

    def test_partial_preserved_and_retry_refused(self):
        with patch("qryptpath.msp_first_run.initialize",side_effect=OSError("fixture interruption")):
            with self.assertRaises(OSError):provision(**self.args,**self.confirm)
        self.assertTrue((self.paths["vault"]/NAME).is_file())
        self.assertTrue((self.paths["recovery"]/RECOVERY_NAME).is_file())
        self.assertTrue((self.paths["key_directory"]/RECOVERY_KEY_NAME).is_file())
        self.assertFalse((self.paths["state"]/DONE).exists())
        with self.assertRaises(FileExistsError):provision(**self.args,**self.confirm)

    def test_native_gui_provision(self):
        root=tk.Tk()
        root.withdraw()
        d=FirstRunDesktop(root)
        try:
            for k,v in self.args.items():d.fields[k].set(str(v))
            d.fields["repeat"].set("different")
            d.run_button.invoke()
            self.assertIn("Refus",d.status.cget("text"))
            for v in (d.confirmed,d.synthetic,d.private_acl):v.set(True)
            d.run_button.invoke()
            self.assertFalse(d.pending)
            self.assertTrue(all(not list(p.iterdir()) for p in self.paths.values()))
            d.fields["repeat"].set(self.password)
            d.run_button.invoke()
            deadline=time.monotonic()+30
            while d.pending and time.monotonic()<deadline:
                root.update()
                time.sleep(.01)
            self.assertFalse(d.pending)
            self.assertIn("Initialisation terminée",d.status.cget("text"))
            self.assertEqual(d.fields["password"].get(),"")
            self.assertEqual(d.fields["repeat"].get(),"")
            self.assertFalse(any(v.get() for v in (d.confirmed,d.synthetic,d.private_acl)))
            self.verify()
            print("FIRST_RUN_GUI_OK tenants=0 recovery_verified=true native_tk=true service_started=false")
        finally:
            if not d.pending:d.close()

if __name__=="__main__":
    unittest.main(verbosity=2)
