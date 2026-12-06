"""Actual Tk widgets backed by SQLCipher, synthetic data only."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import tkinter as tk
from qryptpath.msp_workspace_desktop import open_window
from qryptpath.msp_encrypted_workspace import generate_key

ROOT=Path(__file__).resolve().parents[1]

class EncryptedUITests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.base=Path(t.name)
        self.root=tk.Tk()
        self.addCleanup(self.root.destroy)
        self.view=open_window(self.root)
        self.db=self.base/'encrypted.db'
        self.key=self.base/'private.key'
        generate_key(self.key)

    def open(self,create,key=None):
        key=key or self.key
        with patch('tkinter.filedialog.asksaveasfilename',return_value=str(self.db)),patch('tkinter.filedialog.askopenfilename',side_effect=[str(key)] if create else [str(self.db),str(key)]):
            self.view.choose_encrypted(create)

    def save(self):
        self.view.tenant.set('demo-only')
        self.view.expected.set('0')
        with patch('tkinter.filedialog.askopenfilename',return_value=str(ROOT/'examples/synthetic.json')),patch('tkinter.messagebox.askyesno',return_value=True):
            self.view.save_inventory()

    def test_create_save_reopen_integrity(self):
        self.open(True)
        self.assertTrue(self.view.controller.encrypted)
        self.save()
        self.assertEqual(len(self.view.clients.get_children()),1)
        self.assertNotIn(b'synthetic-ca',self.db.read_bytes())
        self.open(False)
        self.assertTrue(self.view.controller.encrypted)
        self.assertEqual(len(self.view.clients.get_children()),1)
        self.view.integrity()
        self.assertIn('contrôle réussi',self.view.status.get())

    def test_wrong_key_clears_workspace(self):
        self.open(True)
        self.save()
        wrong=self.base/'wrong.key'
        generate_key(wrong)
        with patch('tkinter.messagebox.showerror') as error:
            self.open(False,wrong)
            error.assert_called_once()
        self.assertIsNone(self.view.controller.workspace)
        self.assertFalse(self.view.clients.get_children())
        self.assertFalse(self.view.history.get_children())
        self.assertIn('refusée',self.view.status.get())
        self.open(False)
        self.assertEqual(len(self.view.clients.get_children()),1)

    def test_generate_key_no_overwrite(self):
        path=self.base/'new.key'
        with patch('tkinter.messagebox.askyesno',return_value=True),patch('tkinter.filedialog.asksaveasfilename',return_value=str(path)):
            self.view.new_key()
            before=path.read_bytes()
            self.assertEqual(len(before),32)
            with patch('tkinter.messagebox.showerror') as error:
                self.view.new_key()
                error.assert_called_once()
            self.assertEqual(path.read_bytes(),before)

if __name__=='__main__': unittest.main()
