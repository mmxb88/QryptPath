"""Native Windows Tk + OpenSSL PKI desktop qualification with disposable lab certs."""
import hashlib
import json
import sys
import tempfile
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox
from unittest.mock import patch

import test_pki_native_chain_02 as fixtures
from qryptpath.offline_planner import TEMPLATE, build_desktop
from qryptpath.pki_lab_desktop_02 import local_fixed_path
from qryptpath.pki_native_chain_02 import CONFIG, _certificate


def refusing(value):
    try:
        local_fixed_path(value)
    except ValueError:
        return
    raise AssertionError("non-local path accepted")


def set_field(root, form, name, value):
    field = form.nametowidget(name)
    variable = field.cget("textvariable") if name != "consent" else field.cget("variable")
    root.setvar(str(variable), value)


def run(*, with_crl=False):
    refusing("relative.pem")
    refusing(r"\\server\share\certificate.pem")
    refusing(r"\\?\C:\file.pem")
    refusing(r"C:\file.pem:stream")
    root = tk.Tk()
    root.withdraw()
    try:
        desktop = build_desktop(root)
        menu = desktop.menu
        index = next(i for i in range(menu.index("end") + 1)
                     if menu.type(i) == "command" and "PKI" in menu.entrycget(i, "label"))
        menu.invoke(index)
        assert desktop.pki_lab_window is None
        with tempfile.TemporaryDirectory(prefix="qrypt-pkigui-") as temp:
            work = Path(temp)
            class Fixture(fixtures.NativeChainTests):
                cwd = work
            (work / "openssl-lab.cnf").write_bytes(CONFIG)
            Fixture.issuer("ec", "gui")
            path = work / "inventory.csv"
            raw = TEMPLATE.replace("ca,signature,RSA,8,,5,,", "ca,signature,RSA,8,,5,root,")
            path.write_text(raw + "root,signature,EC,8,,5,,fixture-root\n", encoding="utf-8")
            desktop.file.set(str(path))
            desktop.tenant.set("local-lab")
            desktop.authorized.set(True)
            desktop.analyze()
            menu.invoke(index)
            window = desktop.pki_lab_window
            assert window and window.winfo_exists()
            menu.invoke(index)
            assert desktop.pki_lab_window is window
            form = window.winfo_children()[0]
            verify = form.nametowidget("verify")
            export = form.nametowidget("export")
            status_var = str(form.nametowidget("status").cget("textvariable"))
            assert export.instate(["disabled"])
            paths = [work / f"gui-{kind}.pem" for kind in ("leaf", "inter", "root")]
            for i, (asset, cert) in enumerate(zip(("gateway", "ca", "root"), paths)):
                set_field(root, form, f"asset{i}", asset)
                with patch.object(filedialog, "askopenfilename", return_value=str(cert)):
                    form.nametowidget(f"choose{i}").invoke()
            set_field(root, form, "hostname", "service.test")
            pin = hashlib.sha256(_certificate(paths[-1].read_bytes())).hexdigest()
            set_field(root, form, "fingerprint", pin)
            with patch("qryptpath.offline_planner.read_selected_file", side_effect=AssertionError("read without consent")):
                verify.invoke()
            assert export.instate(["disabled"])
            set_field(root, form, "consent", True)
            verify.invoke()
            assert not export.instate(["disabled"]), root.getvar(status_var)
            displayed = root.getvar(status_var)
            assert "3 certificats" in displayed and "OpenSSL 3." in displayed
            assert "R\u00e9vocation non contr\u00f4l\u00e9e" in displayed
            target = work / "annex.json"
            with patch.object(messagebox, "askyesno", return_value=False), patch.object(
                    filedialog, "asksaveasfilename", side_effect=AssertionError("save offered without consent")):
                export.invoke()
            assert not target.exists()
            with patch.object(messagebox, "askyesno", return_value=True), patch.object(
                    filedialog, "asksaveasfilename", return_value=str(target)):
                export.invoke()
            props = {p["name"]: p["value"] for p in json.loads(target.read_bytes())["metadata"]["properties"]}
            evidence = json.loads(props["qryptpath:pki-lab-verified-path-02"])
            assert evidence["tenant"] == "local-lab" and evidence["native_verification"]["chain_verified"] is True
            assert evidence["native_verification"]["revocation"] == "not-checked"
            assert evidence["deployed_binding_verified"] is False
            if with_crl:
                from test_pki_leaf_crl import make_crl
                crl_path = work / "listed.crl"
                crl_path.write_bytes(make_crl(work, "gui", listed=True))
                with patch.object(filedialog, "askopenfilename", return_value=str(crl_path)):
                    form.nametowidget("crl_actions.choose_crl").invoke()
                assert export.instate(["disabled"])
                set_field(root, form, "consent", True)
                verify.invoke()
                assert not export.instate(["disabled"]), root.getvar(status_var)
                assert "r\u00e9voqu\u00e9 dans la CRL locale" in root.getvar(status_var)
                out = work / "revoked-annex.json"
                with patch.object(messagebox, "askyesno", return_value=True), patch.object(
                        filedialog, "asksaveasfilename", return_value=str(out)):
                    export.invoke()
                props = {p["name"]: p["value"] for p in json.loads(out.read_bytes())["metadata"]["properties"]}
                crl_proof = json.loads(props["qryptpath:pki-lab-verified-path-02"])["native_verification"]
                assert crl_proof["revocation"] == "revoked-in-verified-lab-crl"
                print("PKI02_CRL_DESKTOP_OK selected_offline_crl=true signed_revocation=true cbom=true")
            set_field(root, form, "hostname", "other.test")
            assert export.instate(["disabled"]) and desktop.session._pki_lab is None
            set_field(root, form, "hostname", "service.test")
            set_field(root, form, "consent", True)
            verify.invoke()
            assert not export.instate(["disabled"]), root.getvar(status_var)
            desktop.analyze()
            assert not window.winfo_exists() and desktop.session._pki_lab is None
            menu.invoke(index)
            next_window = desktop.pki_lab_window
            assert next_window and next_window.winfo_exists()
            desktop.lock()
            assert not next_window.winfo_exists() and desktop.session._pki_lab is None
        print("PKI02_DESKTOP_OK native_openssl=true public_fixtures_only=true offline=true explicit_read=true "
              "explicit_export=true cbom_verified=true change_revokes=true reanalysis_closes=true lock_closes=true")
    finally:
        root.destroy()


if __name__ == "__main__":
    run(with_crl="--with-crl" in sys.argv[1:])
