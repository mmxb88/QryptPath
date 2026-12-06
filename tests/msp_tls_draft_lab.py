import hashlib,json,unittest
from qryptpath.msp_tls_draft import append_tls_draft
from qryptpath.msp_pilot import assess

class TLSDraftTests(unittest.TestCase):
    def setUp(self):
        self.base=json.dumps(dict(tenant='alpha',assets=[dict(id='existing',role='signature',algorithm='RSA',duration_months=2,confidentiality_months=None,criticality=2,depends_on=[],evidence='manual')])).encode()
        self.obs=dict(schema='qryptpath-msp-tls-observation-1',host='example.test',port=443,protocol='TLSv1.3',certificate_sha256='a'*64,handshake_completed=True,certificate_hostname_verified=True,pqc_status='unknown',migration_authorized=False,negotiated_key_exchange='X25519',key_exchange_classification='classical-group-observed')
        self.args=dict(observation=self.obs,base=self.base,fmt='json',tenant='alpha',revision=1,horizon=(60,180),source_sha256=hashlib.sha256(self.base).hexdigest(),asset_id='web-kex',duration=3,criticality=4,confidentiality=120,dependencies=['existing'],confirmed=True)
    def draft(self,**kw):return append_tls_draft(**dict(self.args,**kw))
    def test_classical_preserves_base_and_prioritizes(self):
        p=self.draft();d=json.loads(p.raw)
        self.assertEqual(d['assets'][:-1],json.loads(self.base)['assets'])
        self.assertEqual(d['assets'][-1]['algorithm'],'X25519')
        self.assertEqual(p.expected_revision,1)
        self.assertNotIn(b'example.test',p.raw)
        r=assess(p.raw,'json',(60,180))
        row=next(x for x in r['analysis']['assets'] if x['id']=='web-kex')
        self.assertEqual(row['classification'],'quantum-vulnerable')
        self.assertEqual(row['margin_months'],[-55,65])
        self.assertFalse(r['evidence_verified'])
    def test_hybrid_not_pure_mlkem(self):
        p=self.draft(observation=dict(self.obs,negotiated_key_exchange='X25519MLKEM768',key_exchange_classification='hybrid-pqc-group-observed'))
        self.assertEqual(json.loads(p.raw)['assets'][-1]['algorithm'],'X25519MLKEM768')
        r=assess(p.raw,'json',(60,180))
        row=next(x for x in r['analysis']['assets'] if x['id']=='web-kex')
        self.assertEqual(row['classification'],'unknown-review-required')
        self.assertFalse(r['migration_authorized'])
    def test_unknown_and_tls12(self):
        for changes in (dict(negotiated_key_exchange='not-observed',key_exchange_classification='unknown'),dict(protocol='TLSv1.2',key_exchange_classification='unknown')):
            p=self.draft(observation=dict(self.obs,**changes))
            self.assertEqual(json.loads(p.raw)['assets'][-1]['algorithm'],'UNKNOWN')
    def test_scope_revision_and_confirmation(self):
        for changes in (dict(confirmed=1),dict(tenant='beta'),dict(source_sha256='b'*64),dict(revision=0),dict(asset_id='existing'),dict(dependencies=['missing']),dict(criticality=True)):
            with self.subTest(changes=changes),self.assertRaises(ValueError):self.draft(**changes)
    def test_inconsistent_observations_refused(self):
        for changes in (dict(handshake_completed=1),dict(certificate_hostname_verified=False),dict(migration_authorized=True),dict(pqc_status='safe'),dict(certificate_sha256='bad'),dict(host='Example.TEST'),dict(key_exchange_classification='hybrid-pqc-group-observed')):
            with self.subTest(changes=changes),self.assertRaises(ValueError):self.draft(observation=dict(self.obs,**changes))
    def test_reference_binds_observation(self):
        first=json.loads(self.draft().raw)['assets'][-1]['evidence']
        second=json.loads(self.draft(observation=dict(self.obs,port=8443)).raw)['assets'][-1]['evidence']
        self.assertRegex(first,r'^tls-[0-9a-f]{64}-kex$')
        self.assertNotEqual(first,second)
if __name__=='__main__':unittest.main()
