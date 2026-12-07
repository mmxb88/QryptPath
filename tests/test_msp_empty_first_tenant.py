"""First tenant lifecycle from genuinely empty encrypted state; in-process RPC only."""
import base64
import json
import secrets
import tempfile
import unittest
from pathlib import Path

from qryptpath.msp_empty_state import initialize, verify_initial
from qryptpath.msp_access import AccessRegistry
from qryptpath.msp_save_receipts import ReceiptWorkspace
from qryptpath.msp_service_audit import AuditJournal
from qryptpath.msp_receipt_rpc import ReceiptBroker, ReceiptDispatcher
from qryptpath.msp_windows_rpc import encode_frame, decode_frame

FIXTURE = Path(__file__).resolve().parents[1] / "examples" / "synthetic.json"

class FirstTenant(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).absolute()
        self.keys = tuple(secrets.token_bytes(32) for _ in range(3))
        self.password = secrets.token_urlsafe(32)
        self.analyst_password = secrets.token_urlsafe(32)
        result = initialize(self.root, *self.keys, "owner", self.password, authorized=True)
        self.assertEqual((result["tenants"], result["revisions"], result["audit_events"]), (0, 0, 0))
        self.assertEqual(result, verify_initial(self.root, *self.keys, "owner"))
        self.open()
        self.addCleanup(lambda: self.broker.close())

    def open(self):
        self.workspace = ReceiptWorkspace(self.root / "workspace.db", self.keys[0])
        self.registry = AccessRegistry(self.root / "registry.db", self.keys[1])
        self.audit = AuditJournal(self.root / "audit.db", self.keys[2])
        self.broker = ReceiptBroker(self.workspace, self.registry)
        self.dispatcher = ReceiptDispatcher(self.broker, self.audit)

    def call(self, operation, **args):
        return decode_frame(self.dispatcher.exchange(encode_frame(dict(operation=operation, args=args))))

    def login(self, username, password):
        response = self.call("login", username=username, password=password)
        self.assertTrue(response["ok"])
        return response["result"]

    def save(self, token, tenant, revision):
        data = json.loads(FIXTURE.read_bytes())
        data["tenant"] = tenant
        return self.call("save", token=token, tenant=tenant,
                         raw_b64=base64.b64encode(json.dumps(data).encode()).decode(),
                         fmt="json", horizon=[60, 180], expected_revision=revision)

    def test_first_tenant_restart_and_scope(self):
        admin = self.login("owner", self.password)
        self.assertEqual(self.save(admin, "alpha", 0), {"ok": True, "result": 1})
        self.assertEqual(len(self.workspace.history("alpha")), 1)
        events = self.audit.events()
        self.assertEqual((events[-2]["operation"], events[-1]["state"]), ("save-receipt-v1", "success"))
        self.assertEqual(self.audit.verify()["unresolved_intents"], 0)
        self.assertTrue(self.call("add_user", token=admin, username="analyst", password=self.analyst_password, role="analyst", tenant="alpha")["ok"])
        self.broker.close()
        self.open()
        self.assertEqual(len(self.workspace.history("alpha")), 1)
        analyst = self.login("analyst", self.analyst_password)
        self.assertEqual(self.save(analyst, "beta", 0)["error"], "permission-refused")
        self.assertEqual(self.workspace.history("beta"), [])
        self.assertEqual(self.save(analyst, "alpha", 1), {"ok": True, "result": 2})
        self.assertEqual(self.save(analyst, "alpha", 1)["error"], "invalid-request")
        self.broker.close()
        self.open()
        self.assertEqual(len(self.workspace.history("alpha")), 2)
        self.assertEqual(self.workspace.history("beta"), [])
        verified = self.audit.verify()
        self.assertTrue(verified["valid"])
        self.assertEqual(verified["unresolved_intents"], 0)
        print("FIRST_TENANT_LIFECYCLE_OK revisions=2 cross_tenant_denied=true stale_revision_denied=true unresolved=0 service_started=false")

if __name__ == "__main__":
    unittest.main(verbosity=2)
