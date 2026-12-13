"""Opt-in recovery guards and the same-account native Windows Desktop path."""
import os
from pathlib import Path
import secrets
import tempfile
import time
import unittest

from qryptpath.desktop_guided_local_07 import attach_guided_windows_local
from qryptpath.desktop_review_04 import Grant
from qryptpath.offline_observation_register import encode
from qryptpath.quality_cipher_index_04 import wrap_dpapi
from qryptpath.quality_windows_index_05 import WindowsEncryptedQualityIndex, create_windows_private_root
from qryptpath.windows_guided_recovery_ux06 import WindowsRecoveryRuntime


class FixedRecoveryCapability12(unittest.TestCase):
    def test_reject_active_alias_shapes_and_require_envelope(self):
        for params in (
            dict(backup_name="../else.qpi"),
            dict(restore_name="backup.QPI"),
            dict(restore_name="backup.qpi"),
            dict(backup_wrapped_key=None),
            dict(source_name="available.qpi"),
        ):
            defaults = dict(backup_name="backup.qpi", backup_wrapped_key=b"fake envelope A",
                            restore_name="new-copy.qpi", restore_wrapped_key=b"fake envelope B")
            defaults.update(params)
            with self.assertRaises(ValueError):
                WindowsRecoveryRuntime(**defaults)
        admitted = WindowsRecoveryRuntime(backup_name="backup.qpi", backup_wrapped_key=b"fake envelope A",
                                          restore_name="new-copy.qpi", restore_wrapped_key=b"fake envelope B")
        self.assertNotIn("envelope", repr(admitted))


@unittest.skipUnless(os.name == "nt", "requires actual Windows DPAPI, SQLCipher, NTFS and Tk")
class NativeGuidedRecovery12(unittest.TestCase):
    def test_keyboard_consent_verify_restore_and_no_active_switch(self):
        from test_windows_quality_index05 import set_runner_private_token_owner
        import tkinter as tk

        set_runner_private_token_owner()
        tenant = "alpha"
        session = [Grant(tenant, "admin", "one")]

        def envelope():
            return wrap_dpapi(secrets.token_bytes(32), tenant, authorized=True)

        def evidence(fp):
            return encode(dict(schema="qryptpath-public-certificates-1", total=1, rows=[dict(
                sha256=fp*64, public_key_oid="1.2.840.113549.1.1.1", signature_oid="1.2.840.113549.1.1.11")]))

        with tempfile.TemporaryDirectory() as tmp:
            home = create_windows_private_root(Path(tmp)/"workspace", authorized=True)
            active = home/"active.qpi"
            runtime = WindowsRecoveryRuntime(backup_name="approved-backup.qpi", backup_wrapped_key=envelope(),
                                             restore_name="new-copy.qpi", restore_wrapped_key=envelope())
            with WindowsEncryptedQualityIndex(active, tenant, wrapped_key=envelope(),
                                              create=True, authorized=True) as index:
                index.add_source("lab", "machine-a", evidence("a"), tenant=tenant, authorized=True)
                root = tk.Tk()

                def press(w, key):
                    w.focus_force()
                    root.update()
                    w.event_generate(key, when="tail")
                    root.update()

                try:
                    root.geometry("1024x768")
                    frame = attach_guided_windows_local(root, index, lambda: session[0], language="fr",
                                                         recovery_runtime=runtime)
                    frame.pack(fill="both", expand=True)
                    root.update()
                    w = frame.nametowidget
                    read = lambda: w("result").get("1.0", "end")
                    press(w("recovery"), "<Return>")
                    self.assertIn("autre machine", read())
                    self.assertTrue(w("restore_copy").instate(["disabled"]))
                    press(w("backup_copy"), "<space>")
                    self.assertIn("approved-backup", read())
                    self.assertFalse((home/runtime.backup_name).exists())
                    press(w("confirm_recovery"), "<Escape>")
                    self.assertFalse((home/runtime.backup_name).exists())
                    press(w("backup_copy"), "<Return>")
                    press(w("confirm_recovery"), "<Return>")
                    self.assertTrue((home/runtime.backup_name).is_file())
                    self.assertIn("Copie chiffrée créée et vérifiée", read())
                    index.add_source("lab", "machine-b", evidence("b"), tenant=tenant, authorized=True)
                    w("language").invoke()
                    press(w("verify_copy"), "<Return>")
                    press(w("confirm_recovery"), "<Return>")
                    self.assertIn("Encrypted copy integrity verified", read())
                    press(w("restore_copy"), "<Return>")
                    self.assertIn("new-copy", read())
                    self.assertFalse((home/runtime.restore_name).exists())
                    press(w("confirm_recovery"), "<Return>")
                    self.assertIn("New encrypted copy restored and verified", read())
                    self.assertEqual(index.path, active)
                    self.assertEqual(index.counts()["observation"], 2)
                    with WindowsEncryptedQualityIndex(home/runtime.restore_name, tenant,
                                                      wrapped_key=runtime.restore_wrapped_key,
                                                      authorized=True) as restored:
                        self.assertEqual(restored.counts()["observation"], 1)
                        self.assertTrue(restored.verify_integrity())
                    before = (home/runtime.restore_name).read_bytes()
                    press(w("restore_copy"), "<Return>")
                    press(w("confirm_recovery"), "<Return>")
                    self.assertIn("Action not confirmed", read())
                    self.assertEqual((home/runtime.restore_name).read_bytes(), before)
                    session[0] = Grant(tenant, "admin", "revoked")
                    until = time.monotonic()+3
                    while index.db is not None and time.monotonic()<until:
                        root.update()
                        time.sleep(.02)
                    self.assertIsNone(index.db)
                    self.assertEqual(read(), "\n")
                    self.assertTrue(w("recovery").instate(["disabled"]))
                    print("Recovery UI: confirmed FR backup, EN verify/restore, separate encrypted snapshot, active unchanged, no overwrite, revocation cleared", flush=True)
                finally:
                    root.destroy()
