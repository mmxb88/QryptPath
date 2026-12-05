"""Opt-in SQLCipher laboratory; no live QryptPath database is accessed."""
import os
import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path
from sqlcipher3 import dbapi2 as cipher

def keyed(path, key):
    if type(key) is not bytes or len(key) != 32:
        raise ValueError("32-byte key required")
    db = cipher.connect(str(path))
    try:
        db.execute("PRAGMA key = \"x'%s'\"" % key.hex())
        version = db.execute("PRAGMA cipher_version").fetchone()
        if not version or not version[0].startswith("4."):
            raise RuntimeError("SQLCipher 4 required")
        db.execute("PRAGMA cipher_compatibility=4")
        db.execute("PRAGMA temp_store=MEMORY")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("SELECT count(*) FROM sqlite_master").fetchone()
        return db
    except BaseException:
        db.close()
        raise

class SQLCipherLab(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"synthetic.db"
        os.close(os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        self.key = secrets.token_bytes(32)
        self.marker = "QRYPTPATH-LAB-" + secrets.token_hex(48)
        db = keyed(self.path,self.key)
        try:
            db.execute("CREATE TABLE sample(id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
            db.executemany("INSERT INTO sample(value) VALUES(?)", [(self.marker,)]*100)
            db.commit()
        finally:
            db.close()

    def test_engine_and_reopen(self):
        db = keyed(self.path,self.key)
        try:
            print("SQLCipher version:", db.execute("PRAGMA cipher_version").fetchone()[0], flush=True)
            self.assertEqual(db.execute("SELECT count(*) FROM sample WHERE value=?", (self.marker,)).fetchone(), (100,))
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchall(), [("ok",)])
            self.assertEqual(db.execute("PRAGMA cipher_integrity_check").fetchall(), [])
        finally:
            db.close()

    def test_encrypted_file(self):
        raw = self.path.read_bytes()
        self.assertGreater(len(raw),4096)
        self.assertNotEqual(raw[:16], b"SQLite format 3\x00")
        self.assertNotIn(self.marker.encode(),raw)

    def test_plain_sqlite_refused(self):
        db = sqlite3.connect(self.path)
        try:
            with self.assertRaises(sqlite3.DatabaseError):
                db.execute("SELECT value FROM sample").fetchall()
        finally:
            db.close()

    def test_wrong_key_refused(self):
        with self.assertRaises(cipher.DatabaseError):
            keyed(self.path,secrets.token_bytes(32))

    def test_no_key_refused(self):
        db = cipher.connect(str(self.path))
        try:
            with self.assertRaises(cipher.DatabaseError):
                db.execute("SELECT value FROM sample").fetchall()
        finally:
            db.close()

    def test_tampered_page_detected(self):
        db = keyed(self.path,self.key)
        try:
            page_size = int(db.execute("PRAGMA page_size").fetchone()[0])
            self.assertIn(page_size, (512,1024,2048,4096,8192,16384,32768,65536))
            self.assertEqual(db.execute("PRAGMA cipher_integrity_check").fetchall(), [])
        finally:
            db.close()
        with self.path.open("r+b") as f:
            f.seek(page_size+100)
            original=f.read(1)
            self.assertEqual(len(original),1)
            f.seek(-1,1)
            f.write(bytes([original[0]^1]))
        try:
            db=keyed(self.path,self.key)
            try:
                errors=db.execute("PRAGMA cipher_integrity_check").fetchall()
                self.assertTrue(errors,"page authentication must detect corruption")
            finally:
                db.close()
        except cipher.DatabaseError:
            pass

    def test_wal_and_rollback(self):
        db=keyed(self.path,self.key)
        wal_marker="QRYPTPATH-WAL-"+secrets.token_hex(48)
        try:
            self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower(),"wal")
            db.execute("PRAGMA wal_autocheckpoint=0")
            db.execute("INSERT INTO sample(value) VALUES(?)",(wal_marker,))
            db.commit()
            wal=Path(str(self.path)+"-wal")
            self.assertTrue(wal.exists())
            self.assertGreater(wal.stat().st_size,32)
            self.assertNotIn(wal_marker.encode(),wal.read_bytes())
            self.assertNotIn(wal_marker.encode(),self.path.read_bytes())
            db.execute("DELETE FROM sample")
            db.rollback()
            self.assertEqual(db.execute("SELECT count(*) FROM sample").fetchone(),(101,))
        finally:
            db.close()
        db=keyed(self.path,self.key)
        try:
            self.assertEqual(db.execute("SELECT count(*) FROM sample WHERE value=?",(wal_marker,)).fetchone(),(1,))
        finally:
            db.close()

if __name__ == "__main__":
    unittest.main(verbosity=2)
