"""Native encrypted workspace authenticated report export regression."""
import secrets
import tempfile
import unittest
from pathlib import Path
from qryptpath.msp_workspace_desktop import Controller
from qryptpath.msp_encrypted_workspace import generate_key
from qryptpath.msp_report_cli import _decode
from qryptpath.msp_report_manifest import verify_bundle

SOURCE=Path(__file__).resolve().parents[1]/'examples/synthetic.json'

class NativeExportTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.db=self.base/'workspace.db'
        self.key=self.base/'workspace.key'
        self.report_key=self.base/'report.key'
        generate_key(self.key)
        generate_key(self.report_key)
        self.c=Controller()
        self.c.open(self.db,True,key_file=self.key)
        self.addCleanup(self.c.lock)
        self.c.save(SOURCE,'demo-only',[60,180],0)
        self.dst=self.base/'report.bundle.json'

    def export(self,key=None,generation=None):
        return self.c.authenticated_export('demo-only',1,SOURCE,key or self.report_key,
            self.dst,generation=self.c.generation if generation is None else generation)

    def test_real_encrypted_export_roundtrip(self):
        before=self.db.read_bytes()
        self.assertTrue(self.c.encrypted)
        self.assertEqual(self.export(),1)
        data,manifest=_decode(self.dst.read_bytes())
        result=verify_bundle(data,manifest,SOURCE.read_bytes(),'json','demo-only',
                             1,[60,180],'html','fr',self.report_key.read_bytes())
        self.assertTrue(result['authenticated'])
        self.assertFalse(result['migration_authorized'])
        self.assertEqual(self.db.read_bytes(),before)

    def test_storage_key_reuse_refused(self):
        # Same key bytes in a separately named file must also be refused.
        alias=self.base/'alias.key'
        alias.write_bytes(self.key.read_bytes())
        with self.assertRaisesRegex(ValueError,'dedicated report key'):
            self.export(alias)
        self.assertFalse(self.dst.exists())

    def test_stale_generation_after_reopen_refused(self):
        generation=self.c.generation
        self.c.lock()
        self.c.open(self.db,key_file=self.key)
        with self.assertRaisesRegex(ValueError,'session changed'):
            self.export(generation=generation)
        self.assertFalse(self.dst.exists())
