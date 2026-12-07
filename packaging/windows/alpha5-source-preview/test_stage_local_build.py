"""Native staging qualification against the actual freshly frozen build."""
import json,os,sys,tempfile,unittest
from pathlib import Path
from stage_local_build import verify,stage,receipt,inventory,sha,safe_name

ROOT=Path(sys.argv.pop(1)).absolute()
REPORT=ROOT/'build-receipt.json'
PACKAGE=ROOT/'source/dist/QryptPath-MSP-Server'
EXPECTED=sha(REPORT)

class Tests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
    def test_stage_real_package(self):
        dst=self.root/'staged'
        result=stage(PACKAGE,REPORT,EXPECTED,dst,authorized=True)
        self.assertEqual(result['files'],len(verify(PACKAGE,REPORT,EXPECTED)))
        self.assertEqual(verify(dst,REPORT,EXPECTED),verify(PACKAGE,REPORT,EXPECTED))
        self.assertFalse(result['service_installed'])
        self.assertFalse(result['data_modified'])
    def test_no_overwrite_and_no_authorization(self):
        dst=self.root/'occupied';dst.mkdir()
        f=dst/'private.db';f.write_bytes(b'untouched synthetic data')
        with self.assertRaises(FileExistsError):stage(PACKAGE,REPORT,EXPECTED,dst,authorized=True)
        with self.assertRaises(PermissionError):stage(PACKAGE,REPORT,EXPECTED,self.root/'absent')
        self.assertEqual(f.read_bytes(),b'untouched synthetic data')
        self.assertFalse((self.root/'absent').exists())
    def test_receipt_digest_refused(self):
        dst=self.root/'absent'
        with self.assertRaisesRegex(ValueError,'receipt digest mismatch'):
            stage(PACKAGE,REPORT,'0'*64,dst,authorized=True)
        self.assertFalse(dst.exists())
    def test_modified_and_extra_file(self):
        dst=self.root/'staged'
        stage(PACKAGE,REPORT,EXPECTED,dst,authorized=True)
        exe=dst/'QryptPath-MSP-Server.exe'
        with exe.open('ab') as f:f.write(b'\0')
        with self.assertRaisesRegex(ValueError,'inventory mismatch'):verify(dst,REPORT,EXPECTED)
        exe.write_bytes((PACKAGE/exe.name).read_bytes())
        (dst/'unknown.dll').write_bytes(b'x')
        with self.assertRaisesRegex(ValueError,'inventory mismatch'):verify(dst,REPORT,EXPECTED)
    def test_unsafe_receipt_path(self):
        d=json.loads(REPORT.read_bytes())
        for bad in ('../outside.dll','C:/outside.dll','x/CON.txt','x/file.dll.','x\\file.dll'):
            self.assertFalse(safe_name(bad))
            changed=dict(d,files=dict(d['files']))
            changed['files'][bad]=dict(bytes=1,sha256='a'*64)
            r=self.root/'altered.json';r.write_text(json.dumps(changed))
            with self.assertRaisesRegex(ValueError,'unsafe or duplicate'):receipt(r,sha(r))
    def test_hardlink_refused(self):
        dst=self.root/'staged'
        stage(PACKAGE,REPORT,EXPECTED,dst,authorized=True)
        os.link(dst/'QryptPath-MSP-Server.exe',self.root/'linked.exe')
        with self.assertRaises(ValueError):verify(dst,REPORT,EXPECTED)

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    result=unittest.main(verbosity=2,exit=False).result
    if not result.wasSuccessful():raise SystemExit(1)
    print('ALPHA55_STAGE_TESTS_OK tests=6 original_files='+str(len(verify(PACKAGE,REPORT,EXPECTED))),flush=True)
