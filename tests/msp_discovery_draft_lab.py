"""Reviewed certificate-to-asset draft contracts, with genuine existing inventory preservation."""
import hashlib,json,unittest
from unittest.mock import patch
import msp_account_gui_lab as gui
from msp_access_lab import raw_for
from msp_certificate_review_lab import raw,row
from qryptpath.msp_discovery_session import DiscoverySession
from qryptpath.msp_discovery_draft import append_draft
from qryptpath.msp_pilot import read_inventory

class DraftTests(unittest.TestCase):
    def setUp(self):
        self.base=raw_for('alpha')
        self.args=dict(observation=raw([row()]),fingerprint='a'*64,base=self.base,fmt='json',tenant='alpha',revision=1,horizon=(60,180),source_sha256=hashlib.sha256(self.base).hexdigest(),asset_id='new-app',role='signature',duration=3,criticality=4,confidentiality=None,dependencies=[],confirmed=True)
    def draft(self,**kw):return append_draft(**dict(self.args,**kw))
    def test_append_preserves_every_existing_field(self):
        p=self.draft()
        before=json.loads(self.base);after=json.loads(p.raw)
        self.assertEqual(after['assets'][:-1],before['assets'])
        self.assertEqual(after['assets'][-1],dict(id='new-app',role='signature',algorithm='RSA',duration_months=3,criticality=4,confidentiality_months=None,depends_on=[],evidence='cert-'+'a'*64+'-key'))
        self.assertEqual(p.expected_revision,1)
    def test_consent_and_exact_source(self):
        for changes in (dict(confirmed=False),dict(source_sha256='0'*64),dict(tenant='beta'),dict(fingerprint='b'*64)):
            with self.subTest(changes=changes),self.assertRaises(ValueError):self.draft(**changes)
    def test_manual_inputs_and_dependencies(self):
        for changes in (dict(role='symmetric'),dict(duration=0),dict(criticality=True),dict(dependencies=['missing']),dict(confidentiality=12),dict(asset_id=json.loads(self.base)['assets'][0]['id'])):
            with self.subTest(changes=changes),self.assertRaises(ValueError):self.draft(**changes)
    def test_unknown_not_safe_and_incompatible_role(self):
        obs=raw([row(key='1.2.3.4.5')])
        with self.assertRaises(ValueError):self.draft(observation=obs)
        p=self.draft(observation=obs,role='unknown')
        self.assertEqual(json.loads(p.raw)['assets'][-1]['algorithm'],'UNKNOWN')
    def test_ec_role_is_declared_not_inferred(self):
        obs=raw([row(key='1.2.840.10045.2.1')])
        self.assertEqual(json.loads(self.draft(observation=obs,role='signature').raw)['assets'][-1]['algorithm'],'ECDSA')
        self.assertEqual(json.loads(self.draft(observation=obs,role='key-establishment',confidentiality=48).raw)['assets'][-1]['algorithm'],'ECDH')

class DraftGuiTests(gui.AccountGuiTests):
    def test_discovery_draft_and_confirmed_save(self):
        self.login()
        d=self.d
        source=self.fixture.r.path.parent/'base.json';source.write_bytes(raw_for('alpha'))
        d.discovery=DiscoverySession(lambda *a,**kw:raw([row()]))
        with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
            d.discovery_button.invoke();self.wait()
        item=d.discovery_tree.get_children()[0];d.discovery_tree.selection_set(item);self.root.update()
        self.assertEqual(str(d.discovery_draft['state']),'normal')
        with patch('tkinter.simpledialog.askstring',side_effect=['new-app','signature','']),patch('tkinter.simpledialog.askinteger',side_effect=[3,4]),patch('qryptpath.msp_windows_client_desktop.filedialog.askopenfilename',return_value=str(source)),patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
            d.discovery_draft.invoke();self.wait()
        self.assertIsNotNone(d.prepared);self.assertEqual(d.prepared.expected_revision,1)
        self.assertNotIn('save',self.calls)
        with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=False):
            d.save_button.invoke()
        self.assertNotIn('save',self.calls)
        with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True):
            d.save_button.invoke();self.wait()
        self.assertEqual(self.calls.count('save'),1)
        self.assertEqual(self.fixture.w.read('alpha',2)['report']['inventory_size'],6)
        self.assertEqual(self.fixture.w.read('alpha',1)['report']['inventory_size'],5)
