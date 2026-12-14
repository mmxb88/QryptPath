"""Patch only the authorized ephemeral copy of two C08 lab tests."""
import argparse
import subprocess
from pathlib import Path

REF="6cd252f5558d933a81f832dbd0cd4f0427916794"
def alter(file,pairs):
    s=file.read_text(encoding="utf-8")
    for old,new in pairs:
        if s.count(old)!=1:
            raise SystemExit(f"Unexpected C08 test source: {file.name}")
        s=s.replace(old,new)
    file.write_text(s,encoding="utf-8",newline="\n")

def apply(root):
    if subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()!=REF:
        raise SystemExit("Unexpected C08 base")
    if subprocess.check_output(["git","-C",str(root),"status","--porcelain"],text=True):
        raise SystemExit("C08 checkout already changed")
    tests=root/"tests"
    alter(tests/"test_followup_persistence_consol04.py",[
        ("import sqlite3","from contextlib import closing\nimport os\nimport secrets\nimport sqlite3"),
        ("from qryptpath.desktop_cipher_backend_04 import CipherReviewBackend",
         "from qryptpath.desktop_windows_review_05 import WindowsRevocableReview"),
        ("self.backend=CipherReviewBackend(self.index,lambda:self.grant)",
         "self.backend=WindowsRevocableReview(self.index,lambda:self.grant)"),
        ('        self.assertFalse(self.index.db.in_transaction)\n'
         '        self.assertIsNone(self.index.db.execute("SELECT 1 FROM sqlite_master WHERE name=?",(TABLE,)).fetchone())',
         '        self.assertIsNone(self.index.db)  # Revocation closes the native handle and rolls back.\n'
         '        with self.open_index() as restored:\n'
         '            self.assertFalse(restored.db.in_transaction)\n'
         '            self.assertIsNone(restored.db.execute("SELECT 1 FROM sqlite_master WHERE name=?",(TABLE,)).fetchone())'),
        ("from qryptpath.quality_cipher_index_04 import EncryptedQualityIndex",
         "from qryptpath.quality_cipher_index_04 import wrap_dpapi\n"
         "from qryptpath.quality_windows_index_05 import WindowsEncryptedQualityIndex, create_windows_private_root"),
        ("class NativeFollowup(unittest.TestCase):",
         "@unittest.skipUnless(os.name == 'nt' and os.environ.get('QRYPTPATH_CONSOL04_EPHEMERAL_WINDOWS') == 'yes',\n"
         "                     'requires disposable native Windows')\nclass NativeFollowup(unittest.TestCase):"),
        ('        self.path=Path(t.name)/"index.qpi"\n        self.key=bytes(range(32))',
         '        from test_windows_quality_index05 import set_runner_private_token_owner\n'
         '        set_runner_private_token_owner()\n'
         '        self.path=create_windows_private_root(Path(t.name)/"private",authorized=True)/"index.qpi"\n'
         '        self.key=wrap_dpapi(secrets.token_bytes(32),"test-org",authorized=True)'),
        ('        x=EncryptedQualityIndex(self.path,"test-org",key=self.key,create=create,authorized=True)',
         '        x=WindowsEncryptedQualityIndex(self.path,"test-org",wrapped_key=self.key,create=create,authorized=True)\n'
         '        if not x.attest_storage() or not x.verify_integrity():\n'
         '            x.close()\n'
         '            self.fail("NTFS/SQLCipher attestation failed")'),
        ("        with sqlite3.connect(self.path) as plain:",
         '        with closing(sqlite3.connect(self.path.as_uri()+"?mode=ro",uri=True)) as plain:'),
    ])
    alter(tests/"test_backup_continuity_consol01.py",[
        ('    _worker(Path(sys.argv[2]))','''    # argv and error detail are not echoed. No credentials appear in the proof.
        try:
            _worker(Path(sys.argv[2]))
        except Exception as exc:
            sys.stderr.write("C09_WORKER_FAILURE:"+type(exc).__name__+"\\n")
            raise SystemExit(71) from None'''),
        ('            env = dict(os.environ, PYTHONPATH=os.pathsep.join((str(repo), str(file.parent))))',
         '''            root_pin = os.environ.get("Q09_PINNED_WHEEL_ROOT", "")
            expected = os.environ.get("Q09_PINNED_PYD_SHA256", "")
            from sqlcipher3 import _sqlite3
            actual = Path(_sqlite3.__file__).resolve()
            with actual.open("rb") as fp:
                from hashlib import file_digest
                self.assertEqual(file_digest(fp,"sha256").hexdigest(),expected)
            self.assertEqual(actual.parent.parent, Path(root_pin).resolve())
            env = dict(os.environ, PYTHONNOUSERSITE="1",
                       PYTHONPATH=os.pathsep.join((root_pin,str(repo),str(file.parent))))'''),
        ('stderr=subprocess.DEVNULL) as child:', 'stderr=subprocess.PIPE) as child:'),
        ('                    self.assertEqual(reached.replace(b"\\r\\n",b"\\n"), BARRIER)',
         '''                    if not reached:
                        self.assertIsNotNone(child.stderr)
                        code=child.wait(timeout=5)
                        summary=child.stderr.read(256)
                        import re
                        safe=re.search(rb"C09_WORKER_FAILURE:([A-Za-z0-9_]{1,40})",summary)
                        self.fail(f"worker quit before NTFS barrier: exit={code} "
                                  f"category={safe[1].decode('ascii') if safe else 'unclassified'}")
                    self.assertEqual(reached.replace(b"\\r\\n",b"\\n"), BARRIER)'''),
        ('    set_runner_private_token_owner()\n    raw = sys.stdin.buffer.read(32769)',
         '''    set_runner_private_token_owner()
    from sqlcipher3 import _sqlite3
    from hashlib import file_digest
    native=Path(_sqlite3.__file__).resolve()
    expected=os.environ.get("Q09_PINNED_PYD_SHA256","")
    expected_root=os.environ.get("Q09_PINNED_WHEEL_ROOT","")
    with native.open("rb") as fp:
        actual=file_digest(fp,"sha256").hexdigest()
    if not expected_root or native.parent.parent != Path(expected_root).resolve() or actual!=expected:
        raise RuntimeError("pinned wheel not inherited")
    print("C09_CHILD_NATIVE_SHA256="+actual,file=sys.stderr,flush=True)
    raw = sys.stdin.buffer.read(32769)'''),
        ('                    watcher.join(3)\n                    self.assertFalse(watcher.is_alive())',
         '''                    watcher.join(3)
                    self.assertFalse(watcher.is_alive())
                    self.assertIsNotNone(child.stderr)
                    summary=child.stderr.read(256)
                    self.assertIn(("C09_CHILD_NATIVE_SHA256="+expected).encode("ascii"),summary)
                    print("C09_PARENT_CHILD_SQLCIPHER_MATCH "+expected,flush=True)'''),
    ])

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("root",type=Path)
    apply(p.parse_args().root.resolve())
