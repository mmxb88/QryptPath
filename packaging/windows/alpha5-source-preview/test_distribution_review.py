"""Review invariants; no legal or provenance assertion."""
import io,os,tempfile,unittest
from pathlib import Path
from distribution_review import digest_stream,notice_path,classify,runtime_candidates

class Tests(unittest.TestCase):
    def test_bounded_hash(self):
        h,n=digest_stream(io.BytesIO(b'abc'),3)
        self.assertEqual(h,'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
        self.assertEqual(n,3)
        with self.assertRaises(ValueError):digest_stream(io.BytesIO(b'abcd'),3)
    def test_notice_paths(self):
        self.assertTrue(notice_path('foo-1.dist-info/LICENSE.txt'))
        self.assertTrue(notice_path('foo-1.dist-info/licenses/vendor.txt'))
        self.assertFalse(notice_path('foo/LICENSE.py'))
        self.assertFalse(notice_path('foo-1.dist-info/METADATA'))
    def test_unmatched_fails_to_claim_origin(self):
        result=classify({'sha256':'a'*64},{},{})
        self.assertEqual(result['origin_status'],'unmapped-review-required')
    def test_all_exact_candidates_retained(self):
        h='b'*64
        w=[{'distribution':'one'},{'distribution':'two'}]
        p=[{'path':'python.dll'}]
        result=classify({'sha256':h},{h:w},{h:p})
        self.assertEqual(result['wheel_byte_matches'],w)
        self.assertEqual(result['python_runtime_byte_matches'],p)
        self.assertEqual(result['origin_status'],'exact-byte-match-candidate')
    def test_hardlinked_runtime_reference_excluded_not_matched(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);(root/'DLLs').mkdir()
            good=root/'good.dll';good.write_bytes(b'ordinary')
            linked=root/'linked.dll';linked.write_bytes(b'shared')
            os.link(linked,root/'DLLs'/'alias.dll')
            matches,excluded=runtime_candidates(root)
            self.assertEqual(len(matches),1)
            self.assertEqual({r['path'] for r in excluded},{'linked.dll','DLLs/alias.dll'})
            self.assertEqual(linked.read_bytes(),b'shared')
            self.assertEqual((root/'DLLs'/'alias.dll').read_bytes(),b'shared')
if __name__=='__main__':unittest.main(verbosity=2)
