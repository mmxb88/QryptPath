import json
import os
import subprocess
import threading
import unittest
from unittest.mock import patch

from qryptpath import local_crypto_inventory_ux02 as inventory


def _certificate(location, store, rows=()):
    return {"schema": "qryptpath-windows-pki-1", "location": location, "store": store,
            "total": len(rows), "rows": list(rows)}


def _library(version="10.0.19045.1", name="crypt32.dll"):
    return {"schema": "qryptpath-crypto-components-1", "total": 1,
            "rows": [{"source": "windows-system-file", "name": name, "version": version,
                      "architecture": "unknown"}]}


def _cert(key="1.2.840.113549.1.1.1", signature="1.2.840.113549.1.1.11"):
    return {"public_key_oid": key, "signature_oid": signature,
            "sha256": "DO-NOT-RETURN", "subject": "PRIVATE-SUBJECT"}


class LocalInventoryContracts(unittest.TestCase):
    def setUp(self):
        self.cancel = threading.Event()
        self.stages = []
        self.collect = lambda: inventory.collect_local(cancel=self.cancel, progress=self.stages.append,
                                                       authorized=True)

    def test_refuses_before_platform_detection_without_consent(self):
        with patch.object(inventory, "_windows_supported") as platform:
            with self.assertRaises(PermissionError):
                inventory.collect_local(cancel=self.cancel, progress=self.stages.append)
            platform.assert_not_called()
        self.assertEqual([], self.stages)

    def test_nonwindows_says_unsupported_and_attempts_no_collection(self):
        with patch.object(inventory, "_windows_supported", return_value=False), \
             patch.object(inventory, "_native_certs") as certs, patch.object(inventory, "_native_libraries") as libs:
            result = self.collect()
        self.assertEqual(3, result["summary"]["unsupported"])
        self.assertEqual([], result["observations"])
        certs.assert_not_called()
        libs.assert_not_called()

    def test_fixed_scope_sanitized_groups_and_missing_libraries(self):
        def certs(location, store):
            return _certificate(location, store, [_cert(), _cert(), _cert(key="1.3.6.99999")])
        with patch.object(inventory, "_windows_supported", return_value=True), \
             patch.object(inventory, "_native_certs", side_effect=certs) as cert_calls, \
             patch.object(inventory, "_native_libraries", return_value=_library()) as lib_calls:
            result = self.collect()
        self.assertEqual([(("CurrentUser", "CA"), {}), (("LocalMachine", "Root"), {})], cert_calls.call_args_list)
        lib_calls.assert_called_once_with()
        self.assertEqual(["certificates", "libraries", "finish"], self.stages)
        self.assertEqual({"observed":5,"unknown":2,"missing":6,"unsupported":0,"refused":0}, result["summary"])
        rows = result["observations"]
        self.assertEqual(sorted(kind["count"] for kind in rows if kind["label"]=="RSA / RSA-SHA256"), [2,2])
        self.assertEqual({r["label"] for r in rows if r["status"] == "unknown"}, {"? / RSA-SHA256"})
        encoded = json.dumps(result)
        for blocked in ("PRIVATE-SUBJECT", "DO-NOT-RETURN", "1.3.6.99999", "sha256", "subject"):
            self.assertNotIn(blocked, encoded)
        for k in ("inventory_complete", "active_usage_verified", "certificate_trust_verified", "vulnerabilities_verified"):
            self.assertIs(result[k], False)

    def test_consent_cancellation_before_any_stage(self):
        self.cancel.set()
        with patch.object(inventory, "_native_certs") as certs:
            with self.assertRaises(inventory.InventoryCancelled):
                self.collect()
            certs.assert_not_called()
        self.assertEqual([], self.stages)

    def test_cancellation_after_return_discards_result(self):
        def certs(location, store):
            self.cancel.set()
            return _certificate(location, store, [_cert()])
        with patch.object(inventory, "_windows_supported", return_value=True), \
             patch.object(inventory, "_native_certs", side_effect=certs) as cert_calls, \
             patch.object(inventory, "_native_libraries") as lib_calls:
            with self.assertRaises(inventory.InventoryCancelled):
                self.collect()
        cert_calls.assert_called_once_with("CurrentUser", "CA")
        lib_calls.assert_not_called()

    def test_no_backend_touch_if_cancelled_in_progress_callback(self):
        def callback(stage):
            self.cancel.set()
        with patch.object(inventory, "_windows_supported", return_value=True), \
             patch.object(inventory, "_native_certs") as cert_calls:
            with self.assertRaises(inventory.InventoryCancelled):
                inventory.collect_local(cancel=self.cancel, progress=callback, authorized=True)
        cert_calls.assert_not_called()

    def test_failure_refusal_timeout_scope_are_not_zero_data(self):
        with patch.object(inventory, "_windows_supported", return_value=True), \
             patch.object(inventory, "_native_certs", side_effect=[
                 subprocess.TimeoutExpired("DO-NOT-RETURN", 25),
                 PermissionError("PRIVATE-PATH")]), \
             patch.object(inventory, "_native_libraries", return_value=_library("PRIVATE-VERSION")):
            result = self.collect()
        self.assertEqual(1, result["summary"]["unknown"])
        self.assertEqual(2, result["summary"]["refused"])
        self.assertEqual(0, result["summary"]["missing"])
        self.assertEqual([], result["observations"])
        self.assertTrue(all(row["count"] is None for row in result["coverage"]))
        self.assertNotIn("PRIVATE", json.dumps(result))

    def test_rejects_swapped_certificate_scope_and_unlisted_dll(self):
        with patch.object(inventory, "_windows_supported", return_value=True), \
             patch.object(inventory, "_native_certs", return_value=_certificate("CurrentUser", "My")), \
             patch.object(inventory, "_native_libraries", return_value=_library(name="custom.dll")):
            result = self.collect()
        self.assertEqual(3, result["summary"]["refused"])
        self.assertEqual([], result["observations"])

    def test_successfully_read_empty_store_not_refusal(self):
        with patch.object(inventory, "_windows_supported", return_value=True), \
             patch.object(inventory, "_native_certs", side_effect=_certificate), \
             patch.object(inventory, "_native_libraries", return_value=_library()):
            result = self.collect()
        self.assertEqual([(p["status"],p["count"]) for p in result["coverage"][:2]],
                         [("observed",0),("observed",0)])
        self.assertEqual(0, result["summary"]["refused"])


@unittest.skipUnless(os.name == "nt" and os.environ.get("QRYPTPATH_UX02_EPHEMERAL_WINDOWS") == "yes",
                     "requires explicit opt-in on disposable authorized native Windows")
class WindowsNativeSmoke(unittest.TestCase):
    def test_fixed_native_scope_returns_results_without_personal_metadata(self):
        stages = []
        result = inventory.collect_local(cancel=threading.Event(), progress=stages.append, authorized=True)
        self.assertEqual(["certificates", "libraries", "finish"], stages)
        self.assertEqual({"current_user_ca","local_machine_root","windows_system_files"},
                         {row["scope"] for row in result["coverage"]})
        self.assertTrue(any(row["status"] in ("observed","unknown") and (row["count"] or 0)>0
                            for row in result["coverage"] if row["kind"]=="certificate"))
        self.assertTrue(any(row["kind"] == "library" and row["status"] == "observed"
                            for row in result["observations"]))
        self.assertIs(result["inventory_complete"], False)
        self.assertIs(result["active_usage_verified"], False)
        print("UX02_NATIVE " + json.dumps({"summary": result["summary"],
              "coverage": result["coverage"]}, sort_keys=True), flush=True)


if __name__ == "__main__":
    unittest.main()
