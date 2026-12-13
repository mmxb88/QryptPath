"""Synthetic fixture collected and verified inside the installed Windows runtime."""
import json
from pathlib import Path
import subprocess
import sys
from qryptpath.offline_inventory_supervisor import create_windows_inventory_workspace, inspect_windows_inventory
from qryptpath.offline_observation_register import encode


def main(operation, root):
    workspace = root / "workspace"
    if operation == "collect":
        packages = root / "disposable-dpkg"
        with packages.open("xb") as stream:
            stream.write(b"Package: openssl\nStatus: install ok installed\nVersion: 3.0.1\nArchitecture: amd64\n\n")
        raw = encode(dict(schema="qryptpath-local-collection-1",tenant="installer-lab",machine="fixture",
                          tasks=[dict(kind="dpkg",path=str(packages.resolve()))]))
        s = create_windows_inventory_workspace(workspace,raw,"disposable local passphrase",authorized=True)
        child = subprocess.run([sys.executable,"-E","-s","-B","-m","qryptpath.offline_inventory_supervisor",
             s["manifest"],"--authorized","--windows-secret-file",s["secret"],"--require-private-windows-acl",
             "--system-lock","--history-directory",s["history"],"--anchor-directory",s["witness"],
             "--interval-seconds","60","--max-cycles","1"],capture_output=True,text=True,timeout=45)
        if child.returncode:
            raise RuntimeError(f"disposable supervisor rc={child.returncode}: {child.stderr[-1200:]}")
    else:
        s = json.loads((root/"fixture-locations.json").read_text(encoding="utf-8"))
    d=inspect_windows_inventory(*(Path(s[k]) for k in ("manifest","history","witness","secret")),authorized=True)
    if d["sequence"]!=1 or not d["latest_cycle_authenticated"] or d["observations"]!=1:
        raise RuntimeError("wrong fixture state")
    if operation=="collect":
        (root/"fixture-locations.json").write_text(json.dumps({k:s[k] for k in ("manifest","history","witness","secret")}),encoding="utf-8")
    print("authenticated_sequence=1; observations=1; private_dpapi=true")


if __name__=="__main__":
    main(sys.argv[1],Path(sys.argv[2]))
