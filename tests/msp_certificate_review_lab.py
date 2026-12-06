"""Synthetic review queue contracts and native collector scope tests."""
import json,unittest
from qryptpath.msp_certificate_review import review_queue,compare_queues

def row(ch='a',key='1.2.840.113549.1.1.1',sig='1.2.840.113549.1.1.11'):
    return dict(sha256=ch*64,public_key_oid=key,signature_oid=sig)
def raw(rows,**changes):
    d=dict(schema='qryptpath-windows-certificates-2',location='CurrentUser',store='My',total=len(rows),rows=rows)
    d.update(changes)
    return json.dumps(d).encode()

class ReviewTests(unittest.TestCase):
    def test_metadata_only(self):
        q=review_queue(raw([row()]))
        self.assertEqual(q['total'],1)
        r=q['rows'][0]
        self.assertEqual(r['sha256'],'a'*64)
        self.assertTrue(r['review_required'])
        for k in ('usage','owner','duration_months','criticality'):self.assertIsNone(r[k])
        self.assertFalse(q['evidence_verified']);self.assertFalse(q['migration_authorized']);self.assertFalse(q['chain_verified'])
    def test_unknown_oid(self):
        r=review_queue(raw([row(key='1.2.3.4.5')]))['rows'][0]
        self.assertEqual(r['algorithms'][0]['classification'],'unknown-review-required')
    def test_duplicate_and_extra(self):
        for rows in ([row(),row()],[dict(row(),subject='private')],[dict(row(),sha256='invalid')]):
            with self.assertRaises(ValueError):review_queue(raw(rows))
    def test_scope_and_count(self):
        for data in (raw([],total=1),raw([],location='Remote'),raw([],store='Other'),raw([],total=True),raw([row(key='not-oid')])):
            with self.assertRaises(ValueError):review_queue(data)
    def test_empty_not_safe(self):
        q=review_queue(raw([]));self.assertEqual(q['coverage'],'unknown');self.assertFalse(q['evidence_verified'])
    def test_compare(self):
        r=compare_queues(raw([row('a'),row('b')]),raw([row('c'),row('b')]))
        self.assertEqual(r['added'],['c'*64]);self.assertEqual(r['removed'],['a'*64]);self.assertEqual(r['retained'],1)
        self.assertFalse(r['migration_authorized'])
    def test_compare_refusals(self):
        with self.assertRaises(ValueError):compare_queues(raw([row()]),raw([row()],store='Root'))
        with self.assertRaises(ValueError):compare_queues(raw([row()]),raw([row(key='1.2.3.4')]))
    def test_encodings(self):
        r=raw([row()])
        self.assertEqual(review_queue(r)['rows'],review_queue(r.decode().encode('utf-16'))['rows'])
if __name__=='__main__':unittest.main()
