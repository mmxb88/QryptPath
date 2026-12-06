"""Native Tk and temporary I/O smoke. No retained archives or real installation."""
import json
from pathlib import Path
import platform
import tempfile
import tkinter as tk
import unittest
from unittest.mock import patch

from v8_pilot_assistant import PilotAssistant
from v8_environment_probe import probe
from v8_scratch_permissions import check_scratch


class Tests(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.addCleanup(self.root.destroy)
        self.a = PilotAssistant(self.root)
        self.root.update_idletasks()
        self.root.update()

    def test_native_window(self):
        self.assertEqual(self.root.tk.call('tk', 'windowingsystem'), 'win32')
        self.assertTrue(self.root.winfo_ismapped())
        self.assertEqual(str(self.a.rehearsal['state']), 'disabled')
        self.assertEqual(str(self.a.remove_button['state']), 'disabled')

    def test_real_environment(self):
        info = probe(tempfile.gettempdir())
        self.assertTrue(info['windows_x64_candidate'])
        self.assertTrue(info['scratch_space_sufficient'])
        self.assertFalse(info['installation_authorized'])
        self.assertTrue(self.a.run_environment())
        self.assertIn('Windows x64 candidat', self.a.environment_status['text'])

    def test_real_scratch_io(self):
        with tempfile.TemporaryDirectory() as base:
            result = check_scratch(base)
            self.assertTrue(result['temporary_create_read_delete_verified'])
            self.assertTrue(result['cleanup_confirmed'])
            self.assertFalse(result['windows_acl_verified'])
            self.assertFalse(result['installation_authorized'])
            self.assertEqual(list(Path(base).iterdir()), [])
        with patch('tkinter.messagebox.askyesno', return_value=True):
            self.a.run_scratch()
        self.assertTrue(self.a.scratch_result['cleanup_confirmed'])
        self.assertFalse(self.a.scratch_result['installation_authorized'])

    def test_wrong_archives_refused(self):
        with tempfile.TemporaryDirectory() as base:
            for role in ('client', 'server'):
                path = Path(base) / (role + '.zip')
                path.write_bytes(b'not an original archive')
                self.a.paths[role].set(str(path))
            self.a.check.invoke()
            self.assertIsNone(self.a.result)
            self.assertEqual(str(self.a.rehearsal['state']), 'disabled')
            self.assertEqual(str(self.a.remove_button['state']), 'disabled')

    def test_cancel_scratch(self):
        with patch('tkinter.messagebox.askyesno', return_value=False), patch.object(self.a, 'scratch') as scratch:
            self.a.run_scratch()
            scratch.assert_not_called()
        self.assertIsNone(self.a.scratch_result)

    def test_scratch_denial(self):
        with patch('tkinter.messagebox.askyesno', return_value=True), patch.object(self.a, 'scratch', side_effect=PermissionError('synthetic denial')):
            self.a.run_scratch()
        self.assertIsNone(self.a.result)
        self.assertIsNone(self.a.scratch_result)
        self.assertEqual(str(self.a.remove_button['state']), 'disabled')


if __name__ == '__main__':
    print(json.dumps({'system': platform.system(), 'scope': 'native Tk and scratch I/O; no retained archive qualification'}), flush=True)
    unittest.main(verbosity=2)
