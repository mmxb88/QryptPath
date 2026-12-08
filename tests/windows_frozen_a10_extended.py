"""Execute and strictly validate extended diagnostic of the actual frozen suite."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

EXPECTED=dict(schema='qryptpath-a10-extended-diagnostic-1',complete=True,
              tenants=2,restored_receipts=4,cross_tenant_denied=True,
              nonadmin_directory_denied=True,stale_preview_denied=True,
              report_no_overwrite=True,report_authenticated=True,tampered_report_denied=True,
              revoked_account_denied=True,temporary_directory_removed=True,
              synthetic_only=True,service_started=False,production_authorized=False)

def main(exe,output,source):
    exe=Path(exe).resolve()
    before=hashlib.sha256(exe.read_bytes()).hexdigest()
    refused=subprocess.run([str(exe),'--audit-diagnostics'],capture_output=True,timeout=30)
    if refused.returncode!=2:raise ValueError('synthetic-only gate failed')
    conflict=subprocess.run([str(exe),'--synthetic-only','--diagnostics','--audit-diagnostics'],capture_output=True,timeout=30)
    if conflict.returncode!=2:raise ValueError('conflicting diagnostics accepted')
    p=subprocess.run([str(exe),'--synthetic-only','--audit-diagnostics'],cwd=exe.parent,capture_output=True,text=True,timeout=120,check=True)
    actual=json.loads(p.stdout)
    if json.dumps(actual,sort_keys=True)!=json.dumps(EXPECTED,sort_keys=True):raise ValueError('unexpected extended diagnostic')
    if hashlib.sha256(exe.read_bytes()).hexdigest()!=before:raise ValueError('executable changed')
    with Path(output).open('x',encoding='utf-8') as f:
        json.dump(dict(source=source,executable_sha256=before,diagnostic=actual,redistribution_authorized=False),f,sort_keys=True,indent=2)
    print('A10_FROZEN_EXTENDED_OK tenants=2 restored_receipts=4 cross_tenant_denied=true revoked_account_denied=true report_authenticated=true',flush=True)

if __name__=='__main__':main(*sys.argv[1:])
