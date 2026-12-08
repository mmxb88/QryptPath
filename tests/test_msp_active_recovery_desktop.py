"""Native Tk widgets invoking the active recovery adapter with real SQLCipher."""
import time
import tkinter as tk
import unittest
from pathlib import Path
import test_msp_active_portfolio_recovery as fixtures
from qryptpath.msp_active_recovery_desktop import ActiveRecoveryDesktop
from qryptpath.msp_active_recovery_admin import execute
from qryptpath.msp_initial_key_custody import load, NAME
from qryptpath.msp_active_portfolio_recovery import verify_receipted_state

class DesktopTests(unittest.TestCase):
    def setUp(self):
        fixtures.ActiveRecovery.setUp(self)
        self.keyroot=self.state.parent/"offline-key"
        self.keyroot.mkdir()
        self.keyfile=self.keyroot/"recovery.key"
        self.keyfile.write_bytes(self.recovery_key)
        self.calls=[]
        self.window=tk.Tk()
        self.window.withdraw()
        self.addCleanup(self.cleanup)
        def runner(*args,**kwargs):
            self.calls.append(args[0])
            return execute(*args,**kwargs)
        self.d=ActiveRecoveryDesktop(self.window,runner)
        self.fill("backup",self.state,self.archive,self.vault)
    open=fixtures.ActiveRecovery.open
    call=fixtures.ActiveRecovery.call
    save=fixtures.ActiveRecovery.save

    def cleanup(self):
        if hasattr(self,"d") and not self.d.closed:
            self.wait()
            self.d.close()

    def fill(self,op,source,destination,vault):
        self.d.operation.set(op)
        for name,value in dict(source=source,destination=destination,vault=vault,recovery=self.recovery,recovery_key=self.keyfile).items():
            self.d.fields[name].set(str(value))

    def authorize(self):
        self.d.offline.set(True)
        self.d.synthetic.set(True)
        self.d.private_acl.set(True)

    def wait(self):
        end=time.monotonic()+30
        while self.d.pending and time.monotonic()<end:
            self.window.update()
            time.sleep(.01)
        self.assertFalse(self.d.pending)

    def test_worker_start_failure_requires_new_confirmation(self):
        from unittest.mock import patch
        self.authorize()
        with patch('qryptpath.msp_active_recovery_desktop.threading.Thread.start',side_effect=RuntimeError('synthetic refusal')):
            self.d.run_button.invoke()
        self.assertFalse(self.d.pending)
        self.assertFalse(self.d.offline.get())
        self.assertFalse(self.d.synthetic.get())
        self.assertEqual(str(self.d.run_button.cget('state')),'normal')
        self.assertIn('non démarrée',self.d.status.cget('text'))
        self.assertEqual(self.calls,[])
        self.d.run_button.invoke()
        self.assertEqual(self.calls,[])

    def test_native_backup_restore(self):
        self.authorize()
        self.d.run_button.invoke()
        self.wait()
        self.assertIn("Opération terminée",self.d.status.cget("text"))
        self.assertFalse(any(v.get() for v in (self.d.offline,self.d.synthetic,self.d.private_acl)))
        (self.vault/NAME).unlink()
        self.fill("restore",self.archive,self.restored,self.new_vault)
        self.authorize()
        self.d.run_button.invoke()
        self.wait()
        self.assertIn("Opération terminée",self.d.status.cget("text"))
        self.assertEqual(self.calls,["backup","restore"])
        self.assertEqual(load(self.new_vault),self.keys)
        self.assertEqual(verify_receipted_state(self.restored,self.keys)["receipt_count"],3)
        print("ACTIVE_RECOVERY_GUI_OK snapshots=3 native_tk=true service_started=false")

    def test_confirmation_and_missing_path(self):
        self.d.offline.set(True)
        self.d.synthetic.set(True)
        self.d.run_button.invoke()
        self.assertIn("Refus",self.d.status.cget("text"))
        self.assertFalse(self.calls)
        self.authorize()
        self.d.fields["source"].set("")
        self.d.run_button.invoke()
        self.assertFalse(self.calls)
        self.assertFalse(self.archive.exists())

    def test_existing_destination_and_key_location(self):
        self.archive.mkdir()
        marker=self.archive/"keep"
        marker.write_bytes(b"keep")
        self.authorize()
        self.d.run_button.invoke()
        self.wait()
        self.assertIn("Opération refusée",self.d.status.cget("text"))
        self.assertEqual(marker.read_bytes(),b"keep")
        self.assertNotIn(str(self.archive),self.d.status.cget("text"))
        self.fill("backup",self.state,self.state.parent/"other",self.vault)
        self.d.fields["recovery_key"].set(str(self.state/"wrong.key"))
        self.authorize()
        self.d.run_button.invoke()
        self.wait()
        self.assertIn("Opération refusée",self.d.status.cget("text"))
        self.assertFalse((self.state.parent/"other").exists())

if __name__=="__main__":
    unittest.main(verbosity=2)
