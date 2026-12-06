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

    def test_backup_and_restore_dialogs(self):
        self.open(True)
        self.save()
        original=self.db.read_bytes()
        backup=self.base/'backup.db'
        key=self.base/'backup.key'
        generate_key(key)
        with patch('tkinter.filedialog.asksaveasfilename',return_value=str(backup)),patch('tkinter.filedialog.askopenfilename',return_value=str(key)),patch('tkinter.messagebox.askyesno',return_value=True):
            self.view.copy_dialog(False)
        self.assertIn('Sauvegarde vérifiée',self.view.status.get())
        self.assertEqual(self.db.read_bytes(),original)
        self.assertEqual(self.view.controller.workspace.path,self.db.absolute())
        self.view.controller.open(backup,False,key_file=key)
        recovered=self.base/'recovered.db'
        with patch('tkinter.filedialog.asksaveasfilename',return_value=str(recovered)),patch('tkinter.filedialog.askopenfilename',return_value=str(self.key)),patch('tkinter.messagebox.askyesno',return_value=True):
            self.view.copy_dialog(True)
        self.assertIn('Restauration vérifiée',self.view.status.get())
        self.view.controller.open(recovered,False,key_file=self.key)
        self.assertEqual(self.view.controller.workspace.read('demo-only',1)['report']['inventory_size'],5)

    def test_backup_cancel_and_no_overwrite(self):
        self.open(True)
        self.save()
        dest=self.base/'keep.db'
        dest.write_bytes(b'keep')
        with patch('tkinter.filedialog.asksaveasfilename',return_value=str(dest)),patch('tkinter.filedialog.askopenfilename',return_value=str(self.key)),patch('tkinter.messagebox.askyesno',return_value=False):
            self.view.copy_dialog(False)
        self.assertEqual(dest.read_bytes(),b'keep')
        with patch('tkinter.filedialog.asksaveasfilename',return_value=str(dest)),patch('tkinter.filedialog.askopenfilename',return_value=str(self.key)),patch('tkinter.messagebox.askyesno',return_value=True),patch('tkinter.messagebox.showerror') as error:
            self.view.copy_dialog(False)
            error.assert_called_once()
        self.assertEqual(dest.read_bytes(),b'keep')
        self.assertTrue(self.view.controller.encrypted)

    def test_plaintext_backup_refused_before_dialog(self):
        plain=self.base/'plain.sqlite'
        self.view.controller.open(plain,True)
        with patch('tkinter.filedialog.asksaveasfilename') as dialog,patch('tkinter.messagebox.showerror') as error:
            self.view.copy_dialog(False)
            dialog.assert_not_called()
            error.assert_called_once()

    def test_manual_lock_clears_data_and_requires_key(self):
        self.open(True)
        self.save()
        self.view.show('sensitive display')
        self.view.lock()
        self.assertIsNone(self.view.controller.workspace)
        self.assertFalse(self.view.clients.get_children())
        self.assertFalse(self.view.history.get_children())
        self.assertEqual(self.view.output.get('1.0','end').strip(),'')
        self.assertEqual(self.view.tenant.get(),'')
        with patch('tkinter.filedialog.askopenfilename') as dialog,patch('tkinter.messagebox.showerror'):
            self.view.save_inventory()
            dialog.assert_not_called()
        self.open(False)
        self.assertEqual(len(self.view.clients.get_children()),1)

    def test_consultation_refuses_write_and_export(self):
        self.open(True)
        self.save()
        self.view.consultation.set(True)
        self.open(False)
        self.assertTrue(self.view.controller.read_only)
        with patch('tkinter.filedialog.askopenfilename') as dialog,patch('tkinter.filedialog.asksaveasfilename') as dest,patch('tkinter.messagebox.showerror'):
            self.view.save_inventory()
            self.view.copy_dialog(False)
            self.view.export()
            dialog.assert_not_called()
            dest.assert_not_called()
        self.assertEqual(len(self.view.controller.workspace.history('demo-only')),1)

    def test_idle_lock(self):
        self.open(True)
        self.save()
        self.view.last_activity-=301
        self.view.window.after_cancel(self.view.timer)
        self.view.tick()
        self.assertIsNone(self.view.controller.workspace)
        self.assertIn('verrouillée',self.view.status.get())

    def test_pending_save_after_lock_refused(self):
        self.open(True)
        self.save()
        self.view.tenant.set('demo-only')
        self.view.expected.set('1')
        def confirmation(*a,**kw):
            self.view.lock()
            return True
        with patch('tkinter.filedialog.askopenfilename',return_value=str(ROOT/'examples/synthetic.json')),patch('tkinter.messagebox.askyesno',side_effect=confirmation),patch('tkinter.messagebox.showerror'):
            self.view.save_inventory()
        self.open(False)
        self.assertEqual(len(self.view.controller.workspace.history('demo-only')),1)

if __name__=='__main__': unittest.main()
