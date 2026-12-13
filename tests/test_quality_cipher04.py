"""Actual SQLCipher on Linux plus separate native DPAPI primitive check on Windows."""
import os,secrets,sqlite3,tempfile,unittest
from pathlib import Path
from qryptpath.offline_observation_register import encode
from qryptpath.quality_cipher_index_04 import EncryptedQualityIndex,derive_key,wrap_dpapi,unwrap_dpapi
from qryptpath.quality_index_03 import QualityIndex

MARK="native-cipher-wal-marker-for-qryptpath-laboratory"
def sample():
    return encode(dict(schema="qryptpath-public-certificates-1",total=1,rows=[
        dict(sha256="a"*64,public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11")]))

@unittest.skipUnless(os.name=="posix","POSIX isolated SQLCipher profile")
class Cipher04(unittest.TestCase):
    def setUp(self):
        self.d=tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        self.p=Path(self.d.name)/"index.qpi"
        self.key=secrets.token_bytes(32)
        self.ix=EncryptedQualityIndex(self.p,"scope",key=self.key,create=True,authorized=True)
        self.addCleanup(self.ix.close)

    def ingest(self):
        return self.ix.add_source(MARK,"machine",sample(),tenant="scope",authorized=True)

    def test_actual_key_wrong_key_plaintext_and_wal(self):
        self.assertEqual(self.ingest(),1)
        self.assertTrue(self.ix.cipher_version.startswith("4."))
        print("native SQLCipher:",self.ix.cipher_version,"SQLite:",self.ix.db.execute("select sqlite_version()").fetchone()[0],flush=True)
        wal=Path(str(self.p)+"-wal")
        self.assertGreater(wal.stat().st_size,32)
        self.assertNotIn(MARK.encode(),wal.read_bytes())
        self.assertNotIn(MARK.encode(),self.p.read_bytes())
        self.assertNotEqual(self.p.read_bytes()[:16],b"SQLite format 3\0")
        with sqlite3.connect(self.p) as wrong:
            with self.assertRaises(sqlite3.DatabaseError):
                wrong.execute("SELECT * FROM meta").fetchall()
        with self.assertRaisesRegex(ValueError,"authentication"):
            EncryptedQualityIndex(self.p,"scope",key=secrets.token_bytes(32),authorized=True)
        with self.assertRaisesRegex(ValueError,"tenant"):
            EncryptedQualityIndex(self.p,"other",key=self.key,authorized=True)
        self.assertTrue(self.ix.verify_integrity())
        self.assertEqual(self.ix.counts()["observation"],1)

    def test_snapshot_new_key_restore_and_collision(self):
        self.assertEqual(self.ingest(),1)
        back=self.p.with_name("backup.qpi")
        k=secrets.token_bytes(32)
        self.assertEqual(self.ix.backup(back,backup_key=k,authorized=True)["observation"],1)
        before=back.read_bytes()
        with self.assertRaises(FileExistsError):
            self.ix.backup(back,backup_key=k,authorized=True)
        self.assertEqual(before,back.read_bytes())
        self.assertNotIn(MARK.encode(),before)
        with self.assertRaises(ValueError):
            EncryptedQualityIndex(back,"scope",key=self.key,authorized=True)
        with EncryptedQualityIndex(back,"scope",key=k,authorized=True) as r:
            row=r.find("certificate","a"*64)[0]
            self.assertEqual(r.source_bytes(row["sources"][0],authorized=True),sample())
            self.assertEqual(r.counts(),self.ix.counts())

    def test_no_plaintext_bypass_or_export(self):
        with self.assertRaises(PermissionError):
            self.ix.export_evidence(None,authorized=True)
        raw=self.p.with_name("old")
        with QualityIndex(raw,"scope",create=True,authorized=True):
            pass
        before=raw.read_bytes()
        with self.assertRaisesRegex(ValueError,"encrypted database header"):
            EncryptedQualityIndex(raw,"scope",key=self.key,authorized=True)
        self.assertEqual(before,raw.read_bytes())
        self.assertEqual(self.ix.db.execute("PRAGMA temp_store").fetchone(),(2,))

    def test_encrypted_schema_v1_migrates_and_no_data_lost(self):
        self.ingest()
        with self.ix.db:
            self.ix.db.execute("DROP INDEX locate_index_machine")
            self.ix.db.execute("PRAGMA user_version=1")
        before=self.ix.find("certificate","a"*64)
        with self.assertRaises(PermissionError):
            self.ix.migrate()
        self.assertTrue(self.ix.migrate(authorized=True))
        self.assertFalse(self.ix.migrate(authorized=True))
        self.assertEqual(before,self.ix.find("certificate","a"*64))
        self.assertEqual(self.ix.db.execute("PRAGMA user_version").fetchone(),(2,))
        self.assertTrue(self.ix.verify_integrity())

    def test_encrypted_adapter_search_and_revocation(self):
        from qryptpath.desktop_review_04 import Grant,ReviewModel
        from qryptpath.desktop_cipher_backend_04 import CipherReviewBackend
        self.ingest()
        session=[Grant("scope","reviewer","session-1")]
        backend=CipherReviewBackend(self.ix,lambda:session[0])
        model=ReviewModel(backend,lambda:session[0])
        rows=model.search("a"*64)
        self.assertEqual(len(rows),1)
        actions=model.decisions(rows[0]["oid"],"2026-12-13T20:00:00Z")
        self.assertEqual(len(actions),1)
        self.assertTrue(model.evidence(rows[0]["oid"],"2026-12-13T20:00:00Z",actions[0]["evidence"][0]["source"]))
        session[0]=Grant("scope","reviewer","session-2")
        with self.assertRaises(PermissionError):
            model.more()
        self.assertEqual(model.rows,[])
        other=Grant("other","reviewer","session-3")
        with self.assertRaises(PermissionError):
            CipherReviewBackend(self.ix,lambda:other).search(other,"a"*64,"",0,10)

    def test_live_tk_widget_with_encrypted_index(self):
        if not os.environ.get("QRYPTPATH_TEST_TK"):
            self.skipTest("real test display not configured")
        import tkinter as tk
        from tkinter import ttk
        from qryptpath.desktop_review_04 import Grant,ReviewModel,attach_review
        from qryptpath.desktop_cipher_backend_04 import CipherReviewBackend
        self.ingest()
        session=[Grant("scope","reviewer","session-1")]
        root=tk.Tk()
        self.addCleanup(root.destroy)
        model=ReviewModel(CipherReviewBackend(self.ix,lambda:session[0]),lambda:session[0])
        frame=attach_review(root,model,clock=lambda:"2026-12-13T20:00:00Z")
        frame.pack()
        root.update()
        next(x for x in frame.winfo_children() if isinstance(x,ttk.Entry)).insert(0,"a"*64)
        search=next(x for x in frame.winfo_children() if isinstance(x,ttk.Button) and x.cget("text")=="Rechercher")
        search.invoke()
        root.update()
        views=[x for x in frame.winfo_children() if isinstance(x,ttk.Treeview)]
        row=views[0].get_children()[0]
        views[0].selection_set(row)
        views[0].event_generate("<<TreeviewSelect>>")
        root.update()
        action=views[1].get_children()[0]
        views[1].selection_set(action)
        views[1].event_generate("<<TreeviewSelect>>")
        root.update()
        self.assertTrue(views[2].get_children())
        self.assertEqual(views[0].item(row,"values")[1],"a"*64)
        session[0]=Grant("other","reviewer","session-2")
        search.invoke()
        root.update()
        self.assertFalse(views[0].get_children())
        self.assertFalse(views[2].get_children())

    def test_scrypt_existing_kdf_domain_and_fresh_salt(self):
        a,b=secrets.token_bytes(16),secrets.token_bytes(16)
        p="synthetic quality test passphrase"
        k=derive_key(p,a,"scope")
        self.assertEqual(k,derive_key(p,a,"scope"))
        self.assertNotEqual(k,derive_key(p,b,"scope"))
        self.assertNotEqual(k,derive_key(p,a,"other"))

@unittest.skipUnless(os.name=="nt","native current-user DPAPI")
class WindowsKeyProtection(unittest.TestCase):
    def test_current_user_key_primitive_scoped(self):
        key=secrets.token_bytes(32)
        blob=wrap_dpapi(key,"scope",authorized=True)
        self.assertNotIn(key,blob)
        self.assertEqual(unwrap_dpapi(blob,"scope",authorized=True),key)
        with self.assertRaises((PermissionError,ValueError)):
            unwrap_dpapi(blob,"wrong-org",authorized=True)
        with self.assertRaises(PermissionError):
            unwrap_dpapi(blob,"scope")
