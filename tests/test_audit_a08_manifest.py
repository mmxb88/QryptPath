"""Authenticated report scope, source, and tampering regressions."""
import json
import unittest
from pathlib import Path
from qryptpath.msp_report_manifest import create_bundle,verify_bundle

RAW=(Path(__file__).resolve().parents[1]/'examples/synthetic.json').read_bytes()
KEY=b'k'*32


class ManifestTests(unittest.TestCase):
    def args(self, **changes):
        args=dict(raw=RAW,input_format='json',tenant='demo-only',revision=2,
                  horizon=[60,180],output_format='json',language='en',key=KEY)
        args.update(changes)
        return args

    def test_roundtrip_formats(self):
        for fmt in ('json','html'):
            args=self.args(output_format=fmt)
            data,manifest=create_bundle(**args)
            result=verify_bundle(data,manifest,**args)
            self.assertTrue(result['authenticated'])
            self.assertTrue(result['source_recomputed'])
            for field in ('evidence_verified','migration_authorized','external_freshness_verified'):
                self.assertFalse(result[field])
            self.assertEqual((data,manifest),create_bundle(**args))

    def test_modified_report(self):
        args=self.args()
        data,manifest=create_bundle(**args)
        with self.assertRaises(PermissionError):
            verify_bundle(data+b'!',manifest,**args)

    def test_modified_manifest(self):
        args=self.args()
        data,manifest=create_bundle(**args)
        changed=json.loads(manifest)
        changed['manifest']['revision']=3
        tampered=json.dumps(changed,sort_keys=True,separators=(',',':')).encode('ascii')
        with self.assertRaises(PermissionError):
            verify_bundle(data,tampered,**args)

    def test_wrong_key(self):
        data,manifest=create_bundle(**self.args())
        with self.assertRaises(PermissionError):
            verify_bundle(data,manifest,**self.args(key=b'x'*32))

    def test_scope_mismatch(self):
        data,manifest=create_bundle(**self.args())
        for changes in (dict(revision=3),dict(horizon=[60,181]),dict(language='fr'),dict(output_format='html'),dict(raw=RAW+b' ')):
            with self.subTest(changes=changes):
                with self.assertRaises(PermissionError):
                    verify_bundle(data,manifest,**self.args(**changes))

    def test_wrong_tenant(self):
        with self.assertRaises(ValueError):
            create_bundle(**self.args(tenant='other'))

    def test_noncanonical_envelope(self):
        data,manifest=create_bundle(**self.args())
        for bad in (manifest+b'\n',b'{"manifest":{},"mac":"a","mac":"b"}',b' '*8193):
            with self.assertRaises(ValueError):
                verify_bundle(data,bad,**self.args())

    def test_invalid_parameters(self):
        for changes in (dict(key=b'x'),dict(revision=True),dict(output_format='pdf'),dict(language='es')):
            with self.assertRaises(ValueError):
                create_bundle(**self.args(**changes))
