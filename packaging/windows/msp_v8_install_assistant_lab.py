"""Local Tk UI acceptance; no Windows service or executable launched."""
import os
from pathlib import Path
import tkinter as tk
import unittest
from unittest.mock import patch
from v8_install_assistant import Assistant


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


if __name__ == '__main__':
    unittest.main()
