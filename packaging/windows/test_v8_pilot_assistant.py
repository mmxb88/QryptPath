import os
import tkinter as tk
import unittest
from unittest.mock import patch
from v8_pilot_assistant import PilotAssistant


class Tests(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.root.withdraw()
        self.addCleanup(self.root.destroy)
        self.a = PilotAssistant(self.root)
        self.a.paths['client'].set(os.environ['QRYPTPATH_V8_CLIENT_ZIP'])
        self.a.paths['server'].set(os.environ['QRYPTPATH_V7_SERVER_ZIP'])

    def prepare(self):
        self.a.run()
        with patch('tkinter.messagebox.askyesno', return_value=True):
            self.a.run_stage()
        self.assertIsNotNone(self.a.stage_result)

    def test_unprepared_removal_refused(self):
        with patch.object(self.a, 'removal') as removal:
            self.a.run_removal()
            removal.assert_not_called()
        self.assertEqual(str(self.a.remove_button['state']), 'disabled')

    def test_real_rehearsals(self):
        self.prepare()
        self.assertTrue(self.a.scratch_result['cleanup_confirmed'])
        with patch('tkinter.messagebox.askyesno', return_value=True):
            self.a.remove_button.invoke()
        self.assertEqual(self.a.removal_result['synthetic_data_preserved'], 8)
        self.assertFalse(self.a.removal_result['real_uninstall_authorized'])
        self.a.paths['client'].set('wrong.zip')
        self.assertIsNone(self.a.removal_result)
        self.assertEqual(str(self.a.remove_button['state']), 'disabled')

    def test_cancel(self):
        self.prepare()
        with patch('tkinter.messagebox.askyesno', return_value=False), patch.object(self.a, 'removal') as removal:
            self.a.run_removal()
            removal.assert_not_called()
        self.assertEqual(str(self.a.remove_button['state']), 'normal')

    def test_change_during_consent(self):
        self.prepare()
        def changed(*args, **kwargs):
            self.a.paths['server'].set('wrong.zip')
            return True
        with patch('tkinter.messagebox.askyesno', side_effect=changed), patch.object(self.a, 'removal') as removal:
            self.a.run_removal()
            removal.assert_not_called()
        self.assertIsNone(self.a.result)

    def test_scratch_failure_blocks_stage(self):
        self.a.run()
        with patch('tkinter.messagebox.askyesno', return_value=True), patch.object(self.a, 'scratch', side_effect=PermissionError('synthetic')):
            self.a.run_stage()
        self.assertIsNone(self.a.stage_result)
        self.assertIsNone(self.a.result)
        self.assertEqual(str(self.a.remove_button['state']), 'disabled')

    def test_bad_removal_evidence(self):
        self.prepare()
        with patch('tkinter.messagebox.askyesno', return_value=True), patch.object(self.a, 'removal', return_value={'real_uninstall_authorized': True}):
            self.a.run_removal()
        self.assertIsNone(self.a.removal_result)
        self.assertIsNone(self.a.result)

    def test_scratch_consent(self):
        with patch('tkinter.messagebox.askyesno', return_value=False), patch.object(self.a, 'scratch') as scratch:
            self.a.run_scratch()
            scratch.assert_not_called()


if __name__ == '__main__':
    unittest.main()
