"""Conservative local migration advice; no network or automatic migration."""
import unittest
from qryptpath.msp_tls_discovery import migration_action,render_tls

def report(**changes):
    r=dict(schema='qryptpath-msp-tls-observation-1',host='example.test',port=443,
           observed_at='2026-12-06T00:00:00+00:00',protocol='TLSv1.3',
           cipher_suite='TLS_AES_256_GCM_SHA384',certificate_sha256='a'*64,
           trust_profile='runtime-default-trust',handshake_completed=True,
           certificate_hostname_verified=True,negotiated_key_exchange='X25519',
           key_exchange_classification='classical-group-observed',
           pqc_status='unknown',migration_authorized=False)
    r.update(changes);return r

class AdviceTests(unittest.TestCase):
    def test_classical(self):
        r=report();before=dict(r)
        self.assertIn('revue de migration',migration_action(r))
        self.assertIn('classical exchange',migration_action(r,'en'))
        self.assertEqual(r,before)
    def test_hybrid_not_full_assurance(self):
        r=report(negotiated_key_exchange='X25519MLKEM768',key_exchange_classification='hybrid-pqc-group-observed')
        self.assertIn('examiner encore les signatures',migration_action(r))
        self.assertIn('fallback paths',migration_action(r,'en'))
        self.assertFalse(r['migration_authorized'])
        self.assertEqual(r['pqc_status'],'unknown')
    def test_missing_or_inconsistent_evidence(self):
        for changes in ({'handshake_completed':False},{'certificate_hostname_verified':1},{'schema':'other'},{'protocol':'TLSv1.2'},{'negotiated_key_exchange':'FutureGroup'},{'negotiated_key_exchange':[]},{'key_exchange_classification':'hybrid-pqc-group-observed'},{'negotiated_key_exchange':'not-observed'}):
            with self.subTest(changes=changes):
                self.assertIn('Compléter les preuves',migration_action(report(**changes)))
        self.assertIn('Complete the evidence',migration_action({},'en'))
    def test_html_advice_and_escaping(self):
        r=report(host='<script>alert(1)</script>')
        html=render_tls(r)
        self.assertIn('revue de migration',html)
        self.assertNotIn('<script>',html)
        self.assertIn('&lt;script&gt;',html)
        self.assertIn('Inconnu',html)
    def test_unsupported_language(self):
        with self.assertRaises(ValueError):migration_action(report(),'xx')

if __name__=='__main__':unittest.main()
