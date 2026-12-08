"""Regression tests for TLS report provenance and conservative input boundaries."""
import hashlib,json,unittest
from qryptpath.msp_tls_discovery import validate_endpoint, migration_action,render_tls
from qryptpath.msp_tls_draft import append_tls_draft

class AuditA06Tests(unittest.TestCase):
    def report(self,**changes):
        value=dict(schema='qryptpath-msp-tls-observation-1',host='example.test',port=443,
                   observed_at='2026-12-06T00:00:00+00:00',protocol='TLSv1.3',
                   cipher_suite='TLS_AES_256_GCM_SHA384',certificate_sha256='a'*64,
                   trust_profile='runtime-default-trust',handshake_completed=True,
                   certificate_hostname_verified=True,negotiated_key_exchange='X25519',
                   key_exchange_classification='classical-group-observed',
                   pqc_status='unknown',migration_authorized=False)
        value.update(changes)
        return value

    def test_report_claims_are_not_independent_verification(self):
        self.assertIn('does not independently verify',render_tls(self.report(),'en'))
        self.assertIn('ne vérifie pas indépendamment',render_tls(self.report(),'fr'))
        self.assertIn('classical exchange',migration_action(self.report(),'en'))

    def test_inconsistent_assurance_fails_conservative(self):
        for changes in (dict(pqc_status='safe'),dict(migration_authorized=True),
                        dict(migration_authorized=0),dict(pqc_status=None)):
            with self.subTest(changes=changes):
                self.assertIn('Complete the evidence',migration_action(self.report(**changes),'en'))

    def test_scoped_ipv6_not_supported(self):
        for host in ('fe80::1%eth0','fe80::1%12','fe80::1%invalid zone'):
            with self.subTest(host=host),self.assertRaises(ValueError):
                validate_endpoint(host,443)
        self.assertEqual(validate_endpoint('::1',443),('::1',443))

    def test_group_identifier_syntax(self):
        raw=json.dumps(dict(tenant='alpha',assets=[])).encode()
        args=dict(base=raw,fmt='json',tenant='alpha',revision=1,horizon=(60,180),
                  source_sha256=hashlib.sha256(raw).hexdigest(),asset_id='tls',
                  duration=1,criticality=3,confidentiality=120,dependencies=[],confirmed=True)
        for group in ('','X25519\nMLKEM768','é','x'*129,'X25519/unknown'):
            with self.subTest(group=group),self.assertRaisesRegex(ValueError,'invalid TLS metadata'):
                append_tls_draft(self.report(negotiated_key_exchange=group,key_exchange_classification='unknown'),**args)
        draft=append_tls_draft(self.report(negotiated_key_exchange='FutureGroup',key_exchange_classification='unknown'),**args)
        self.assertEqual(json.loads(draft.raw)['assets'][0]['algorithm'],'UNKNOWN')

if __name__=='__main__':unittest.main()
