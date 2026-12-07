"""Active portfolio recovery with real SQLCipher, authenticated audit and DPAPI."""
import base64
import json
import secrets
import tempfile
import unittest
from pathlib import Path
from qryptpath.msp_empty_state import initialize
from qryptpath.msp_initial_key_custody import create, load, NAME
from qryptpath.msp_initial_key_recovery import export_recovery
from qryptpath.msp_active_portfolio_recovery import backup_active, restore_active, verify_receipted_state
from qryptpath.msp_save_receipts import ReceiptWorkspace
from qryptpath.msp_access import AccessRegistry
from qryptpath.msp_service_audit import AuditJournal
from qryptpath.msp_receipt_rpc import ReceiptBroker, ReceiptDispatcher
from qryptpath.msp_windows_rpc import encode_frame, decode_frame

FIXTURE = Path(__file__).resolve().parents[1] / "examples" / "synthetic.json"

class ActiveRecovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).absolute()
        self.state,self.vault,self.recovery,self.new_vault,self.archive,self.restored = (root/n for n in ("state","vault","recovery","new-vault","backup","restored"))
        for p in (self.state,self.vault,self.recovery,self.new_vault):
            p.mkdir()
        self.keys = create(self.vault, authorized=True)
        self.recovery_key = secrets.token_bytes(32)
        self.password = secrets.token_urlsafe(32)
        self.analyst_password = secrets.token_urlsafe(32)
        initialize(self.state,*self.keys,"owner",self.password,authorized=True)
        export_recovery(self.vault,self.recovery,self.recovery_key,authorized=True)
        w,r,j,b,d = self.open(self.state,self.keys)
        try:
            token=self.call(d,"login",username="owner",password=self.password)["result"]
            for tenant in ("alpha","beta"):
                self.assertEqual(self.save(d,token,tenant,0),{"ok":True,"result":1})
            self.assertTrue(self.call(d,"add_user",token=token,username="analyst",password=self.analyst_password,role="analyst",tenant="alpha")["ok"])
            analyst=self.call(d,"login",username="analyst",password=self.analyst_password)["result"]
            self.assertEqual(self.save(d,analyst,"alpha",1),{"ok":True,"result":2})
            self.assertEqual(self.save(d,analyst,"beta",1)["error"],"permission-refused")
        finally:
            b.close()

    def open(self,root,keys):
        w=ReceiptWorkspace(root/"workspace.db",keys[0])
        r=AccessRegistry(root/"registry.db",keys[1])
        j=AuditJournal(root/"audit.db",keys[2])
        b=ReceiptBroker(w,r)
        return w,r,j,b,ReceiptDispatcher(b,j)

    def call(self,d,operation,**args):
        return decode_frame(d.exchange(encode_frame(dict(operation=operation,args=args))))

    def save(self,d,token,tenant,revision):
        data=json.loads(FIXTURE.read_bytes())
        data["tenant"]=tenant
        return self.call(d,"save",token=token,tenant=tenant,raw_b64=base64.b64encode(json.dumps(data).encode()).decode(),fmt="json",horizon=[60,180],expected_revision=revision)

    def backup(self):
        return backup_active(self.state,self.vault,self.recovery,self.archive,self.recovery_key,offline=True)

    def restore(self,key=None):
        return restore_active(self.archive,self.recovery,self.restored,self.new_vault,self.recovery_key if key is None else key,offline=True)

    def test_active_roundtrip_and_resume(self):
        proof=self.backup()
        self.assertEqual(proof["receipt_count"],3)
        (self.vault/NAME).unlink()  # disposable fixture; original DPAPI unavailable
        restored=self.restore()
        self.assertEqual(restored["receipt_count"],3)
        self.assertEqual(restored["audit_head"],proof["audit_head"])
        keys=load(self.new_vault)
        self.assertEqual(keys,self.keys)
        self.assertEqual(verify_receipted_state(self.restored,keys),verify_receipted_state(self.state,keys))
        w,r,j,b,d=self.open(self.restored,keys)
        try:
            analyst=self.call(d,"login",username="analyst",password=self.analyst_password)["result"]
            self.assertEqual(self.save(d,analyst,"beta",1)["error"],"permission-refused")
            self.assertEqual(self.save(d,analyst,"alpha",2),{"ok":True,"result":3})
            self.assertEqual(len(w.history("alpha")),3)
            self.assertEqual(len(w.history("beta")),1)
            self.assertEqual(j.verify()["unresolved_intents"],0)
        finally:
            b.close()
        self.assertEqual(verify_receipted_state(self.restored,keys)["receipt_count"],4)
        print("ACTIVE_RECOVERY_RESUME_OK snapshots_before=3 snapshots_after=4 cross_tenant_denied=true unresolved=0 service_started=false")

    def test_missing_receipt_refused_before_backup(self):
        w=ReceiptWorkspace(self.state/"workspace.db",self.keys[0])
        with w.connection() as db:
            db.execute("DELETE FROM save_receipts_v1 WHERE tenant='alpha' AND revision=1")
        with self.assertRaises(ValueError):
            self.backup()
        self.assertFalse(self.archive.exists())

    def test_pending_audit_refused_before_backup(self):
        j=AuditJournal(self.state/"audit.db",self.keys[2])
        j.append(secrets.token_hex(16),"save-receipt-v1","intent")
        with self.assertRaises(ValueError):
            self.backup()
        self.assertFalse(self.archive.exists())

    def test_wrong_key_and_tampered_backup_refused(self):
        self.backup()
        with self.assertRaises(PermissionError):
            self.restore(secrets.token_bytes(32))
        p=self.archive/"workspace.db"
        raw=p.read_bytes()
        p.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
        with self.assertRaises(ValueError):
            self.restore()
        self.assertFalse(self.restored.exists())
        self.assertEqual(list(self.new_vault.iterdir()),[])

    def test_explicit_offline_and_no_overwrite(self):
        with self.assertRaises(PermissionError):
            backup_active(self.state,self.vault,self.recovery,self.archive,self.recovery_key)
        self.backup()
        with self.assertRaises(ValueError):
            self.backup()
        self.restore()
        raw=(self.new_vault/NAME).read_bytes()
        with self.assertRaises(ValueError):
            self.restore()
        self.assertEqual((self.new_vault/NAME).read_bytes(),raw)

if __name__ == "__main__":
    unittest.main(verbosity=2)
