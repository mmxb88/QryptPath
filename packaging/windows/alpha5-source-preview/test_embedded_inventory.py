"""Metadata-only inventory controls."""
import tempfile,unittest,zipfile
from pathlib import Path
from embedded_inventory import module_category,bounded_names,zip_rows
class Tests(unittest.TestCase):
    def test_names_are_candidates_not_approval(self):
        self.assertEqual(module_category('qryptpath.core'),'project-name-candidate')
        self.assertEqual(module_category('json.decoder'),'stdlib-name-candidate')
        self.assertEqual(module_category('pyimod01_archive'),'pyinstaller-name-candidate')
        self.assertEqual(module_category('vendor_package.core'),'third-party-or-unknown-review-required')
        self.assertEqual(module_category('invalid/path'),'unclassified-review-required')
    def test_duplicate_and_control_character(self):
        for v in (['a','a'],['a\n'],['a'*513]):
            with self.assertRaises(ValueError):bounded_names(v)
    def test_zip_metadata_only(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'base.zip'
            with zipfile.ZipFile(path,'w') as z:
                z.writestr('json/__init__.pyc',b'not actual bytecode')
                z.writestr('json/decoder.pyc',b'not actual bytecode')
            rows=zip_rows(path)
            self.assertEqual([x['module'] for x in rows],['json','json.decoder'])
            self.assertTrue(all(x['category']=='stdlib-name-candidate' for x in rows))
    def test_traversal_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'base.zip'
            with zipfile.ZipFile(path,'w') as z:z.writestr('../bad.pyc',b'inert')
            with self.assertRaises(ValueError):zip_rows(path)
if __name__=='__main__':unittest.main(verbosity=2)
