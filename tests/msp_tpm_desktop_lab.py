import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
import tkinter as tk
from qryptpath.msp_windows_tpm import classify
from qryptpath.msp_workspace_desktop import open_window,read_selected_key

class TPMDialogTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.path=Path(t.name)
        self.root=tk.Tk()
        self.addCleanup(self.root.destroy)
        self.view=open_window(self.root)
        self.dialog=self.view.open_tpm()
        self.root.update()

    def complete(self):
        deadline=time.monotonic()+3
        while self.dialog.pending is not None and time.monotonic()<deadline:
            self.root.update();time.sleep(.01)
        self.assertIsNone(self.dialog.pending)

    def test_native_diagnostic(self):
        self.assertEqual(str(self.dialog.export_button.cget('state')),'disabled')
        self.dialog.run_button.invoke()
        self.complete()
        self.assertIsNotNone(self.dialog.report)
        self.assertFalse(self.dialog.report['key_protection_verified'])
        self.assertEqual(self.dialog.report['keys_created'],0)
        self.assertIn('Aucune protection matérielle qualifiée',self.dialog.status.get())
        print('TPM_UI_NATIVE',self.dialog.report['status'])

    def test_hardware_not_qualified(self):
        with patch('qryptpath.msp_tpm_desktop.probe',return_value=classify(0,0,1)):
            self.dialog.run_button.invoke()
            self.complete()
        self.assertIn('non attesté',self.dialog.status.get())
        self.assertFalse(self.dialog.report['physical_tpm_verified'])
        self.assertIs(self.view.open_tpm(),self.dialog)

    def test_export_no_overwrite(self):
        with patch('qryptpath.msp_tpm_desktop.probe',return_value=classify(1)):
            self.dialog.run_button.invoke()
            self.complete()
        p=self.path/'report.json'
        with patch('tkinter.filedialog.asksaveasfilename',return_value=str(p)),patch('tkinter.messagebox.showerror') as err:
            self.dialog.export_button.invoke()
            before=p.read_bytes()
            self.dialog.export_button.invoke()
            err.assert_called_once()
        self.assertEqual(before,p.read_bytes())
        self.assertEqual(json.loads(before)['keys_created'],0)

    def test_failure_clears_previous_report(self):
        with patch('qryptpath.msp_tpm_desktop.probe',return_value=classify(1)):
            self.dialog.run_button.invoke()
            self.complete()
        with patch('qryptpath.msp_tpm_desktop.probe',side_effect=OSError('refused')):
            self.dialog.run_button.invoke()
            self.complete()
        self.assertIsNone(self.dialog.report)
        self.assertEqual(str(self.dialog.export_button.cget('state')),'disabled')
        self.assertEqual(self.dialog.output.get('1.0','end').strip(),'')

    def test_tpm_key_not_raw_fallback(self):
        p=self.path/'bad.tpm'
        p.write_bytes(b'x'*32)
        with self.assertRaisesRegex(ValueError,'TPM key usage not qualified'):
            read_selected_key(p)

if __name__=='__main__':unittest.main()
