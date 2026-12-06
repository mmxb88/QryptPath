import copy
import unittest
from qryptpath.msp_archive_chain import ZERO,extend_chain,verify_chain

KEY=b'k'*32
STREAM='1'*64

class Tests(unittest.TestCase):
    def setUp(self):
        self.chain=[]
        for i,n in enumerate((100000,42,100),2):
            self.chain=extend_chain(self.chain,KEY,STREAM,expected_segments=len(self.chain),
                expected_tip=self.chain[-1]['tag'] if self.chain else ZERO,
                events=n,head=f'{i:064x}',archive_sha256=f'{i+100:064x}',authorized=True)
        self.tip=self.chain[-1]['tag']

    def verify(self,entries=None,key=KEY,stream=STREAM,segments=3,tip=None):
        return verify_chain(self.chain if entries is None else entries,key,stream,
                            expected_segments=segments,expected_tip=self.tip if tip is None else tip)

    def test_valid(self):
        self.assertEqual(self.verify()['events'],100142)
        self.assertEqual(self.chain[1]['first'],100001)
        self.assertFalse(self.verify()['external_freshness_verified'])

    def test_empty(self):
        self.assertEqual(self.verify([],segments=0,tip=ZERO)['events'],0)

    def test_missing(self):
        with self.assertRaises(ValueError):self.verify(self.chain[:1]+self.chain[2:])

    def test_reordered(self):
        with self.assertRaises(ValueError):self.verify(list(reversed(self.chain)))

    def test_truncated(self):
        with self.assertRaises(ValueError):self.verify(self.chain[:2],segments=2)

    def test_substituted(self):
        other=copy.deepcopy(self.chain);other[1]['archive_sha256']='a'*64
        with self.assertRaises(ValueError):self.verify(other)

    def test_range(self):
        other=copy.deepcopy(self.chain);other[1]['first']+=1
        with self.assertRaises(ValueError):self.verify(other)

    def test_wrong_context(self):
        for key,stream in ((b'x'*32,STREAM),(KEY,'2'*64)):
            with self.assertRaises(ValueError):self.verify(key=key,stream=stream)

    def test_duplicate_archive(self):
        for field in ('head','archive_sha256'):
            data=dict(events=10,head='b'*64,archive_sha256='c'*64)
            data[field]=self.chain[0][field]
            with self.assertRaises(ValueError):extend_chain(self.chain,KEY,STREAM,expected_segments=3,expected_tip=self.tip,authorized=True,**data)

    def test_authorization_and_stale_tip(self):
        data=dict(events=10,head='b'*64,archive_sha256='c'*64)
        with self.assertRaises(PermissionError):extend_chain(self.chain,KEY,STREAM,expected_segments=3,expected_tip=self.tip,**data)
        with self.assertRaises(ValueError):extend_chain(self.chain,KEY,STREAM,expected_segments=3,expected_tip=ZERO,authorized=True,**data)

    def test_input_unchanged(self):
        old=copy.deepcopy(self.chain)
        new=extend_chain(self.chain,KEY,STREAM,expected_segments=3,expected_tip=self.tip,events=10,head='b'*64,archive_sha256='c'*64,authorized=True)
        new[0]['head']='d'*64
        self.assertEqual(self.chain,old)

    def test_malformed(self):
        for bad in (True,0,100001,'42'):
            with self.assertRaises(ValueError):extend_chain(self.chain,KEY,STREAM,expected_segments=3,expected_tip=self.tip,events=bad,head='b'*64,archive_sha256='c'*64,authorized=True)

if __name__=='__main__':unittest.main(verbosity=2)
