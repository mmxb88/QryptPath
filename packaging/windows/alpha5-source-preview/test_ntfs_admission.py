"""Native NTFS stream and receipt admission, using inert disposable fixtures."""
import hashlib,json,os,sys,tempfile,unittest
from pathlib import Path
from stage_local_build import verify,stage,receipt,LOCK_SHA
from local_build import SOURCE_SHA
from ntfs_streams import refuse_named_streams

class Tests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.base=Path(t.name);self.pkg=self.base/'package';self.pkg.mkdir()
        self.exe=self.pkg/'QryptPath-MSP-Server.exe';self.exe.write_bytes(b'INERT NOT AN EXECUTABLE')
        self.rows={self.exe.name:dict(bytes=self.exe.stat().st_size,sha256=hashlib.sha256(self.exe.read_bytes()).hexdigest())}
        self.report=self.base/'receipt.json'
        self.write()
    def write(self,rows=None,schema=1):
        self.report.write_text(json.dumps(dict(schema=schema,kind='unsigned-local-synthetic-build',
            source_sha256=SOURCE_SHA,wheel_lock_sha256=LOCK_SHA,files=self.rows if rows is None else rows)),encoding='utf-8')
        self.digest=hashlib.sha256(self.report.read_bytes()).hexdigest()
    def stream(self,p):
        target=str(p)+':qp-inert'
        with open(target,'wb') as f:f.write(b'inert alternate stream')
        with open(target,'rb') as f:self.assertEqual(f.read(),b'inert alternate stream')
        return target
    def test_normal_verify_stage(self):
        self.assertEqual(verify(self.pkg,self.report,self.digest),self.rows)
        dst=self.base/'staged'
        self.assertTrue(stage(self.pkg,self.report,self.digest,dst,authorized=True)['staged'])
        self.assertEqual(verify(dst,self.report,self.digest),self.rows)
    def test_file_stream_refused_untouched(self):
        stream=self.stream(self.exe);dst=self.base/'staged'
        with self.assertRaisesRegex(ValueError,'named data stream refused'):
            stage(self.pkg,self.report,self.digest,dst,authorized=True)
        self.assertFalse(dst.exists())
        with open(stream,'rb') as f:self.assertEqual(f.read(),b'inert alternate stream')
    def test_receipt_stream_refused(self):
        self.stream(self.report)
        with self.assertRaisesRegex(ValueError,'named data stream refused'):
            verify(self.pkg,self.report,self.digest)
    def test_directory_stream_refused(self):
        self.stream(self.pkg)
        with self.assertRaisesRegex(ValueError,'named data stream refused'):
            verify(self.pkg,self.report,self.digest)
    def test_staged_stream_refused(self):
        dst=self.base/'staged';stage(self.pkg,self.report,self.digest,dst,authorized=True)
        self.stream(dst/self.exe.name)
        with self.assertRaisesRegex(ValueError,'named data stream refused'):
            verify(dst,self.report,self.digest)
    def test_schema_and_root_refused(self):
        self.write(schema=True)
        with self.assertRaisesRegex(ValueError,'qualified build context required'):
            receipt(self.report,self.digest)
        self.report.write_bytes(b'[]')
        with self.assertRaisesRegex(ValueError,'qualified build context required'):
            receipt(self.report,hashlib.sha256(b'[]').hexdigest())
    def test_ambiguous_prefixes_refused(self):
        r=dict(bytes=1,sha256='a'*64)
        for additions in ({'A/x':r,'a/y':r},{'A':r,'a/y':r}):
            self.write(dict(self.rows,**additions))
            with self.assertRaisesRegex(ValueError,'ambiguous receipt directory'):
                receipt(self.report,self.digest)
    def test_traversal_destination_refused(self):
        dst=self.pkg/'..'/'staged'
        with self.assertRaisesRegex(ValueError,'parent traversal refused'):
            stage(self.pkg,self.report,self.digest,dst,authorized=True)
        self.assertFalse((self.base/'staged').exists())
if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows NTFS qualification only')
    result=unittest.main(verbosity=2,exit=False).result
    if not result.wasSuccessful():raise SystemExit(1)
    print('ALPHA57_NTFS_ADMISSION_OK tests='+str(result.testsRun)+' real_streams=true no_stream_removal=true')
