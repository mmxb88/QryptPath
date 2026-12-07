"""Unified local suite navigation and receipt-backed portfolio lifecycle."""
import json
import tempfile
import secrets
import tkinter as tk
import unittest
from pathlib import Path
from qryptpath.msp_first_run import provision
from qryptpath.msp_local_suite import LocalSuite
from qryptpath.msp_local_receipt_client import LocalClient, Refused
from qryptpath.msp_initial_key_custody import load
from qryptpath.msp_active_portfolio_recovery import verify_receipted_state

class SuiteTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name).absolute()
        self.state,self.vault,self.recovery,self.key_directory=(self.base/n for n in ("state","vault","recovery","keys"))
        for p in (self.state,self.vault,self.recovery,self.key_directory):p.mkdir()
        self.password=secrets.token_urlsafe(32)
        self.flags=dict(offline=True,synthetic=True,private_acl_confirmed=True)

    def test_receipt_client_lifecycle(self):
        provision(self.state,self.vault,self.recovery,self.key_directory,"owner",self.password,confirmed=True,synthetic=True,private_acl_confirmed=True)
        with self.assertRaises(PermissionError):LocalClient(self.state,self.vault)
        c=LocalClient(self.state,self.vault,**self.flags)
        try:
            self.assertEqual(c.login("owner",self.password),[])
            raw=json.loads((Path(__file__).resolve().parents[1]/"examples"/"synthetic.json").read_bytes())
            raw["tenant"]="alpha"
            path=self.base/"inventory.json"
            path.write_text(json.dumps(raw),encoding="utf-8")
            draft=c.prepare_tenant("alpha",path,[60,180])
            self.assertEqual(c.commit_import(draft),1)
            self.assertEqual(c.read("alpha")["analysis"]["tenant"],"alpha")
            c.logout()
        finally:c.close()
        with self.assertRaises(Refused):c.call("clients",token="x"*43)
        self.assertEqual(verify_receipted_state(self.state,load(self.vault))["receipt_count"],1)

    def test_native_navigation_and_local_admission(self):
        provision(self.state,self.vault,self.recovery,self.key_directory,"owner",self.password,confirmed=True,synthetic=True,private_acl_confirmed=True)
        root=tk.Tk()
        root.withdraw()
        s=LocalSuite(root)
        try:
            s.buttons[0].invoke()
            self.assertIsNotNone(s.child)
            child=s.child
            s.buttons[2].invoke()
            self.assertIs(s.child,child)
            s.close()
            self.assertIs(s.child,child)
            s.view.close()
            self.assertIsNone(s.child)
            s.buttons[2].invoke()
            self.assertIsNotNone(s.child)
            s.view.close()
            s.buttons[1].invoke()
            s.paths["state"].set(str(self.state))
            s.paths["vault"].set(str(self.vault))
            s.open_button.invoke()
            self.assertIn("Refus",s.prompt_status.cget("text"))
            for v in s.flags:v.set(True)
            s.open_button.invoke()
            self.assertIsNotNone(s.client)
            c=s.client
            self.assertIn("portefeuille local",s.child.title())
            s.view.close()
            self.assertTrue(c.closed)
            self.assertIsNone(s.child)
            print("UNIFIED_LOCAL_SUITE_OK native_tk=true receipt_client=true service_started=false")
        finally:
            if s.child is not None and s.view is not None:s.view.close()
            if s.child is None:s.close()

if __name__=="__main__":unittest.main(verbosity=2)
