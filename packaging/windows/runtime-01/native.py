"""Run a disposable native scheduler qualification with the embedded interpreter."""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest


def assert_runtime():
    # Do not qualify the non-lab, system, or user interpreter.
    runtime = Path(sys.executable).resolve(strict=True).parent
    root = runtime.parent
    import cryptography
    from qryptpath import offline_inventory_supervisor as supervisor
    if (os.name != "nt" or not sys.flags.ignore_environment or not sys.flags.no_user_site
            or not sys.flags.dont_write_bytecode or runtime.name != "runtime" or not (root / "READY").is_file()
            or not Path(cryptography.__file__).resolve().is_relative_to(root / "vendor")
            or not Path(supervisor.__file__).resolve().is_relative_to(root / "app")):
        raise RuntimeError("exact isolated staged runtime and -E -s -B required")
    print(f"Python={sys.version.split()[0]}; cryptography={cryptography.__version__}; runtime_isolated=true", flush=True)


class RestartCheck(unittest.TestCase):
    def test_native_restart_preserves_checkpoint(self):
        from qryptpath.offline_observation_register import encode
        from qryptpath.offline_inventory_supervisor import (
            create_windows_inventory_workspace, clear_windows_supervisor_stop,
            inspect_windows_inventory, request_supervisor_stop, verify_cycle)
        from qryptpath.offline_windows_task import (
            current_sid, manage_logon_task, prepare_logon_task, register_logon_task,
            scoped_task_name, start_logon_task, _task_service_script)
        with tempfile.TemporaryDirectory(prefix="qryptpath-runtime-fixture-") as directory:
            root = Path(directory)
            inventory = root / "synthetic-packages"
            inventory.write_bytes(b"Package: openssl\nStatus: install ok installed\nVersion: 3.0.1\nArchitecture: amd64\n\n")
            raw = encode(dict(schema="qryptpath-local-collection-1", tenant="runtime-lab", machine="lab",
                              tasks=[dict(kind="dpkg", path=str(inventory.resolve()))]))
            password = "synthetic fixture only"
            state = create_windows_inventory_workspace(root / "workspace", raw, password, authorized=True)
            manifest, history, witness, secret = (Path(state[k]) for k in ("manifest", "history", "witness", "secret"))
            secret_digest = hashlib.sha256(secret.read_bytes()).hexdigest()
            args = (manifest, history, witness, secret, 60)
            name = scoped_task_name(current_sid(), manifest)
            self.assertFalse(manage_logon_task(manifest, authorized=True)["exists"])
            _, task_xml, _, _ = prepare_logon_task(*args, authorized=True)
            from xml.etree import ElementTree as ET
            parsed = ET.fromstring(task_xml)
            expected_command = parsed.findtext(".//{*}Command")
            expected_arguments = parsed.findtext(".//{*}Arguments")
            registered = False
            try:
                # Enable conservative cleanup even if registration result is ambiguous.
                registered = True
                self.assertEqual(register_logon_task(*args, authorized=True), name)

                def start_and_stop(cycle):
                    started = start_logon_task(*args, authorized=True)
                    self.assertTrue(started["start_requested"])
                    receipt = witness / f"head-{cycle:06d}.sha256"
                    deadline = time.monotonic() + 45
                    while not receipt.is_file() and time.monotonic() < deadline:
                        time.sleep(.25)
                    self.assertTrue(receipt.is_file(), "scheduled receipt missing")
                    request_supervisor_stop(history, authorized=True)
                    deadline = time.monotonic() + 25
                    while time.monotonic() < deadline:
                        if manage_logon_task(manifest, authorized=True)["running_instances"] == 0:
                            break
                        time.sleep(.25)
                    self.assertEqual(manage_logon_task(manifest, authorized=True)["running_instances"], 0)
                    verify_cycle(history / f"cycle-{cycle:06d}", raw, password)
                    report = inspect_windows_inventory(manifest, history, witness, secret, authorized=True)
                    self.assertEqual(report["sequence"], cycle)
                    self.assertTrue(report["latest_cycle_authenticated"])
                    self.assertTrue(report["stop_requested"])
                    print(f"scheduled_cycle={cycle} authenticated=true cooperative_stop=true", flush=True)
                    return receipt.read_bytes()

                first = start_and_stop(1)
                first_checkpoint = hashlib.sha256(
                    (history / "cycle-000001" / "checkpoint-0001.qpc").read_bytes()
                ).hexdigest()
                resumed = clear_windows_supervisor_stop(manifest, history, witness, secret, authorized=True)
                self.assertEqual(resumed["sequence"], 1)
                self.assertFalse(resumed["collection_started"])
                self.assertFalse(resumed["scheduler_modified"])
                self.assertNotEqual(start_and_stop(2), first)
                self.assertEqual((witness / "head-000001.sha256").read_bytes(), first)
                self.assertEqual(hashlib.sha256(
                    (history / "cycle-000001" / "checkpoint-0001.qpc").read_bytes()
                ).hexdigest(), first_checkpoint)
                self.assertEqual(hashlib.sha256(secret.read_bytes()).hexdigest(), secret_digest)
                self.assertFalse((history / "cycle-000003").exists())
                print("previous_checkpoint_and_dpapi_preserved=true", flush=True)
            finally:
                if registered:
                    request_supervisor_stop(history, authorized=True)
                    result = _task_service_script(r"""
$ErrorActionPreference='Stop'
$s=New-Object -ComObject Schedule.Service
$s.Connect()
$f=$s.GetFolder('\')
$t=@($f.GetTasks(1)|Where-Object {$_.Name -ceq $env:QRYPT_TEST_TASK})
if($t.Count -gt 1){exit 3}
if($t.Count -eq 1){
 $t=$t[0]
 if($t.Definition.Actions.Count -ne 1 -or
    $t.Definition.Actions.Item(1).Path -cne $env:QRYPT_TEST_CMD -or
    $t.Definition.Actions.Item(1).Arguments -cne $env:QRYPT_TEST_ARGS){exit 4}
 $t.Enabled=$false
 for($i=0; $i -lt 20 -and $t.GetInstances(0).Count -gt 0; $i++){
  Start-Sleep -Milliseconds 250
 }
 $forced=$false
 if($t.GetInstances(0).Count -gt 0){$t.Stop(0);$forced=$true}
 $f.DeleteTask($env:QRYPT_TEST_TASK,0)
 if($forced){exit 5}
}
if(@($f.GetTasks(1)|Where-Object {$_.Name -ceq $env:QRYPT_TEST_TASK}).Count){exit 6}
[Console]::WriteLine('LAB_REMOVED')
""", dict(QRYPT_TEST_TASK=name, QRYPT_TEST_CMD=expected_command, QRYPT_TEST_ARGS=expected_arguments))
                    self.assertEqual(result.strip(), b"LAB_REMOVED")
                    print("exact_disposable_task_removed=true", flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--original-test", type=Path, required=True)
    p.add_argument("--restart", action="store_true")
    args = p.parse_args()
    assert_runtime()
    if importlib.util.find_spec("qryptpath_runtime_foreign_probe") is not None:
        raise RuntimeError("foreign module unexpectedly resolved")
    print("foreign_scope_probe_absent=true", flush=True)
    if args.restart:
        test = RestartCheck("test_native_restart_preserves_checkpoint")
    else:
        spec = importlib.util.spec_from_file_location("pinned_planner_tests", args.original_test)
        tests = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tests)
        test = tests.PlannerTests("test_native_scheduled_inventory_start_and_cooperative_exit")
    return int(not unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([test])).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
