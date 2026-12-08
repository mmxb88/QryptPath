"""Native SQLCipher audit read admission; synthetic events only."""
import secrets
import tempfile
import unittest
from pathlib import Path

from qryptpath.msp_service_audit import AuditJournal, ZERO


class AuditReadTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.j=AuditJournal.create(Path(tmp.name)/'audit.db',secrets.token_bytes(32))
        self.c=secrets.token_hex(16)
        self.j.append(self.c,'read','intent')
        self.j.append(self.c,'read','success')

    def test_authenticated_listing(self):
        self.assertEqual([e['state'] for e in self.j.events()],['intent','success'])
        self.assertTrue(self.j.verify()['valid'])
        self.assertFalse(self.j.verify()['external_freshness_verified'])

    def test_live_object_rejects_modified_history(self):
        with self.j.connection() as db:
            db.execute("UPDATE audit SET state='permission-refused' WHERE seq=2")
        self.assertFalse(self.j.verify()['valid'])
        with self.assertRaisesRegex(ValueError,'verification refused'):
            self.j.events()

    def test_live_object_rejects_truncation(self):
        with self.j.connection() as db:
            db.execute('DELETE FROM audit WHERE seq=2')
        with self.assertRaises(ValueError):
            self.j.events()

    def test_live_object_rejects_malformed_mac(self):
        with self.j.connection() as db:
            db.execute("UPDATE audit SET mac='not binary' WHERE seq=2")
        self.assertFalse(self.j.verify()['valid'])
        with self.assertRaises(ValueError):
            self.j.events()

    def test_authenticated_but_invalid_correlation_refused(self):
        with self.j.connection() as db:
            stamp='2026-12-08T00:00:00+00:00'
            mac=self.j.digest(1,stamp,'bad','read','intent',ZERO)
            db.execute('DELETE FROM audit')
            db.execute('INSERT INTO audit VALUES(?,?,?,?,?,?,?)',(1,stamp,'bad','read','intent',ZERO,mac))
            db.execute('UPDATE head SET seq=1,mac=?',(mac,))
        self.assertFalse(self.j.verify()['valid'])
        with self.assertRaises(ValueError):
            self.j.events()

    def test_valid_pending_intent_visible_but_not_fresh(self):
        self.j.append(secrets.token_hex(16),'save','intent')
        self.assertEqual(len(self.j.events()),3)
        self.assertEqual(self.j.verify()['unresolved_intents'],1)
        self.assertFalse(self.j.verify()['external_freshness_verified'])
