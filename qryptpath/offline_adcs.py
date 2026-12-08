"""AD CS template policy observations; never infer issuance or enrollment rights."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from .__main__ import unique_pairs
from .msp_report_publish import publish_report

SCHEMA="qryptpath-adcs-templates-1"
LIMIT=500_000
MAX_ROWS=1024
FIELDS={"template_id","schema_version","minimum_key_bits","asymmetric_algorithm","request_hash"}
ALGORITHMS=frozenset(("RSA","DH","DS","ECDSA_P256","ECDSA_P384","ECDSA_P521","ECDH_P256","ECDH_P384","ECDH_P521"))
HASHES=frozenset(("MD5","SHA1","SHA256","SHA384","SHA512"))
SERVER=re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}",re.ASCII)
CONFIG=re.compile(r"CN=Configuration(?:,DC=[A-Za-z0-9-]{1,63}){1,16}",re.ASCII|re.IGNORECASE)

def parse_snapshot(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=LIMIT:raise ValueError("invalid template snapshot size")
    enc="utf-16" if raw.startswith((b"\xff\xfe",b"\xfe\xff")) else "utf-8-sig"
    d=json.loads(raw.decode(enc),object_pairs_hook=unique_pairs)
    if type(d) is not dict or set(d)!={"schema","total","rows"} or d["schema"]!=SCHEMA:raise ValueError("invalid template snapshot")
    if type(d["total"]) is not int or not 0<=d["total"]<=MAX_ROWS or type(d["rows"]) is not list or len(d["rows"])!=d["total"]:raise ValueError("invalid template count")
    seen=set()
    for r in d["rows"]:
        if type(r) is not dict or set(r)!=FIELDS:raise ValueError("invalid template fields")
        if type(r["template_id"]) is not str or not re.fullmatch("[0-9a-f]{64}",r["template_id"]) or r["template_id"] in seen:raise ValueError("invalid template ID")
        seen.add(r["template_id"])
        for key,lo,hi in (("schema_version",1,65535),("minimum_key_bits",0,32768)):
            v=r[key]
            if v is not None and (type(v) is not int or not lo<=v<=hi):raise ValueError("invalid policy number")
        for key,allowed in (("asymmetric_algorithm",ALGORITHMS),("request_hash",HASHES)):
            v=r[key]
            if v is not None and (type(v) is not str or v not in allowed or r["schema_version"] not in (3,4)):raise ValueError("invalid declared CNG policy")
    return dict(d,source_sha256=hashlib.sha256(raw).hexdigest(),coverage="selected-template-container-only",
                evidence_verified=False,issuance_verified=False,usage_verified=False,migration_authorized=False)

def collect(server,configuration_dn,*,authorized=False):
    if authorized is not True:raise PermissionError("explicit authorization required")
    if type(server) is not str or not SERVER.fullmatch(server) or type(configuration_dn) is not str or not CONFIG.fullmatch(configuration_dn):
        raise ValueError("explicit directory target required")
    if sys.platform!="win32":raise OSError("Windows and RSAT required")
    root=Path(os.environ["SystemRoot"])
    exe=root/"System32"/"WindowsPowerShell"/"v1.0"/"powershell.exe"
    base=Path(sys._MEIPASS) if getattr(sys,"frozen",False) else Path(__file__).resolve().parents[1]
    script=base/"collectors"/"adcs_templates_readonly.ps1"
    if not root.is_absolute() or not exe.is_file() or not script.is_file():raise OSError("collector unavailable")
    p=subprocess.run([str(exe),"-NoLogo","-NoProfile","-NonInteractive","-File",str(script),"-Server",server,
                      "-ConfigurationDN",configuration_dn,"-AuthorizeReadOnly"],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,shell=False,timeout=60,check=False)
    if p.returncode:raise ValueError("directory collection refused")
    d=parse_snapshot(p.stdout)
    return {k:d[k] for k in ("schema","total","rows")}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--server",required=True)
    p.add_argument("--configuration-dn",required=True)
    p.add_argument("--authorized",action="store_true")
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args(argv)
    try:
        if a.output.suffix.lower()!=".json" or os.path.lexists(a.output):raise ValueError("new JSON required")
        d=collect(a.server,a.configuration_dn,authorized=a.authorized)
        publish_report(a.output,(json.dumps(d,sort_keys=True,indent=2)+"\n").encode())
        print("Declared certificate templates:",d["total"])
        return 0
    except (OSError,ValueError,TypeError,subprocess.SubprocessError,RecursionError):
        print("Collection refused: verify authorization, directory scope, RSAT and output.")
        return 2

if __name__=="__main__":raise SystemExit(main())
