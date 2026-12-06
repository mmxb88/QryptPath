"""Native Windows Tk and DPAPI acceptance; synthetic data only."""
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import tkinter as tk
from qryptpath.msp_workspace_desktop import open_window
from qryptpath.msp_windows_dpapi import load_protected_key

ROOT=Path(__file__).resolve().parents[1]

class DPAPIUITests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.root=tk.Tk()
        self.addCleanup(self.root.destroy)
        self.root.withdraw()
        self.view=open_window(self.root)
        self.db=self.base/'workspace.db'
        self.key=self.base/'protected.dpapi'

    def generate(self,key):
        with patch('tkinter.filedialog.asksaveasfilename',return_value=str(key)),patch('tkinter.messagebox.askyesno',return_value=True):
            self.view.new_protected_key()

    def open(self,create,key=None):
        key=key or self.key
        with patch('tkinter.filedialog.asksaveasfilename',return_value=str(self.db)),patch('tkinter.filedialog.askopenfilename',side_effect=[str(key)] if create else [str(self.db),str(key)]):
            self.view.choose_encrypted(create)

    def save(self):
        self.view.tenant.set('demo-only')
        self.view.expected.set('0')
        with patch('tkinter.filedialog.askopenfilename',return_value=str(ROOT/'examples/synthetic.json')),patch('tkinter.messagebox.askyesno',return_value=True):
            self.view.save_inventory()

    def test_generate_create_reopen(self):
        self.generate(self.key)
        self.open(True)
        self.save()
        self.view.lock()
        self.open(False)
        self.assertEqual(self.view.controller.workspace.read('demo-only',1)['report']['inventory_size'],5)
        self.assertTrue(self.view.controller.workspace.integrity())

    def test_wrap_and_recovery(self):
        raw=self.base/'recovery.key'
        key=secrets.token_bytes(32)
        raw.write_bytes(key)
        with patch('tkinter.filedialog.askopenfilename',return_value=str(raw)),patch('tkinter.filedialog.asksaveasfilename',return_value=str(self.key)),patch('tkinter.messagebox.askyesno',return_value=True):
            self.view.wrap_key()
        self.assertEqual(raw.read_bytes(),key)
        self.assertEqual(load_protected_key(self.key),key)
        self.open(True)
        self.save()
        self.open(False,raw)
        self.assertEqual(len(self.view.clients.get_children()),1)

    def test_protected_backup(self):
        self.generate(self.key)
        self.open(True)
        self.save()
        backup=self.base/'backup.db'
        key=self.base/'backup.dpapi'
        self.generate(key)
        with patch('tkinter.filedialog.asksaveasfilename',return_value=str(backup)),patch('tkinter.filedialog.askopenfilename',return_value=str(key)),patch('tkinter.messagebox.askyesno',return_value=True):
            self.view.copy_dialog(False)
        self.assertIn('Sauvegarde vérifiée',self.view.status.get())
        self.view.controller.open(backup,False,key_file=key)
        self.assertTrue(self.view.controller.workspace.integrity())

    def test_bad_envelope_no_fallback(self):
        self.generate(self.key)
        self.open(True)
        self.save()
        wrong=self.base/'wrong.dpapi'
        wrong.write_bytes(secrets.token_bytes(32))
        with patch('tkinter.messagebox.showerror') as error:
            self.open(False,wrong)
            error.assert_called_once()
        self.assertIsNone(self.view.controller.workspace)
        self.assertFalse(self.view.clients.get_children())

if __name__=='__main__':unittest.main()
