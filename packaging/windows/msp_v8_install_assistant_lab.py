"""Local Tk UI acceptance; no Windows service or executable launched."""
import os
from pathlib import Path
import tkinter as tk
import unittest
from unittest.mock import patch
from v8_install_assistant import Assistant
from v8_environment_probe import MIN_FREE


class AssistantTests(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.root.withdraw()
        self.addCleanup(self.root.destroy)
        self.a = Assistant(self.root)
        self.client = os.environ['QRYPTPATH_V8_CLIENT_ZIP']
        self.server = os.environ['QRYPTPATH_V7_SERVER_ZIP']

    def select(self):
        self.a.paths['client'].set(self.client)
        self.a.paths['server'].set(self.server)

    def test_initial_disabled(self):
        self.assertEqual(str(self.a.check['state']), 'disabled')
        self.assertIsNone(self.a.result)

    def test_real_archives(self):
        self.select()
        self.a.check.invoke()
        self.assertIsNotNone(self.a.result)
        self.assertFalse(self.a.result['installation_authorized'])
        self.assertIn('Intégrité confirmée', self.a.status['text'])

    def test_change_invalidates(self):
        self.select()
        self.a.run()
        self.assertIsNotNone(self.a.result)
        self.a.paths['client'].set('wrong.zip')
        self.assertIsNone(self.a.result)
        self.a.run()
        self.assertIn('refusée', self.a.status['text'])

    def test_swapped_refused(self):
        self.a.paths['client'].set(self.server)
        self.a.paths['server'].set(self.client)
        self.a.run()
        self.assertIsNone(self.a.result)
        self.assertIn('refusée', self.a.status['text'])

    def test_cancel_preserves_selection(self):
        self.select()
        with patch('v8_install_assistant.filedialog.askopenfilename', return_value=''):
            self.a.choose('client')
        self.assertEqual(self.a.paths['client'].get(), self.client)

    def test_unexpected_authorization_refused(self):
        self.select()
        self.a.verify = lambda *args: {'installation_authorized': True}
        self.a.run()
        self.assertIsNone(self.a.result)
        self.assertIn('refusée', self.a.status['text'])


    def test_stage_requires_preflight(self):
        self.select()
        self.assertEqual(str(self.a.rehearsal['state']), 'disabled')
        with patch.object(self.a, 'stage') as stage:
            self.a.run_stage()
            stage.assert_not_called()

    def test_stage_cancel(self):
        self.select(); self.a.run()
        with patch('v8_install_assistant.messagebox.askyesno', return_value=False), patch.object(self.a, 'stage') as stage:
            self.a.run_stage()
            stage.assert_not_called()
        self.assertIsNone(self.a.stage_result)

    def test_stage_real(self):
        self.select(); self.a.run()
        with patch('v8_install_assistant.messagebox.askyesno', return_value=True):
            self.a.rehearsal.invoke()
        self.assertTrue(self.a.stage_result['cleanup_confirmed'])
        self.assertFalse(self.a.stage_result['installation_authorized'])
        self.a.paths['server'].set('wrong.zip')
        self.assertIsNone(self.a.stage_result)
        self.assertEqual(str(self.a.rehearsal['state']), 'disabled')

    def test_stage_failure_invalidates(self):
        self.select(); self.a.run()
        with patch('v8_install_assistant.messagebox.askyesno', return_value=True), patch.object(self.a, 'stage', side_effect=OSError('synthetic')):
            self.a.run_stage()
        self.assertIsNone(self.a.result)
        self.assertIsNone(self.a.stage_result)
        self.assertIn('Nettoyage non confirmé', self.a.status['text'])

    def test_stage_changed_during_consent(self):
        self.select(); self.a.run()
        def changed(*args, **kwargs):
            self.a.paths['server'].set('wrong.zip')
            return True
        with patch('v8_install_assistant.messagebox.askyesno', side_effect=changed), patch.object(self.a, 'stage') as stage:
            self.a.run_stage()
            stage.assert_not_called()
        self.assertIsNone(self.a.result)

    def test_stage_incomplete_cleanup_refused(self):
        self.select(); self.a.run()
        result = dict(schema='qryptpath-stage-rehearsal-1', files={'client':73,'server':92}, cleanup_confirmed=False, installation_authorized=False, executed=False)
        with patch('v8_install_assistant.messagebox.askyesno', return_value=True), patch.object(self.a, 'stage', return_value=result):
            self.a.run_stage()
        self.assertIsNone(self.a.stage_result)
        self.assertIsNone(self.a.result)


    def test_environment_real(self):
        self.a.run_environment()
        self.assertIn('Installation bloquée', self.a.environment_status['text'])

    def test_low_space_blocks_staging(self):
        self.select(); self.a.run()
        self.a.environment = lambda path: dict(schema='qryptpath-environment-probe-1', scratch_free_bytes=MIN_FREE-1, scratch_min_bytes=MIN_FREE, scratch_space_sufficient=False, windows_x64_candidate=True, installation_authorized=False)
        with patch('v8_install_assistant.messagebox.askyesno', return_value=True), patch.object(self.a, 'stage') as stage:
            self.a.run_stage()
            stage.assert_not_called()
        self.assertIsNone(self.a.result)
        self.assertIn('insuffisant', self.a.environment_status['text'])

    def test_invalid_environment_refused(self):
        self.a.environment = lambda path: {'installation_authorized': True}
        self.assertFalse(self.a.run_environment())
        self.assertIn('refusé', self.a.environment_status['text'])


if __name__ == '__main__':
    unittest.main()
