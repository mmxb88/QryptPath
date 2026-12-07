"""Alpha5.17: receipt-bound staging of the system-runtime derivative.

This copies only preverified application files. No service registration,
privilege elevation, runtime installation, deletion or production admission.
Exclusive administrator-controlled workspace remains required.
"""
import argparse,hashlib,json
from pathlib import Path
from paired_build import validate,canonical,copy_verified,ROLES,MAX_MANIFEST
from stage_local_build import inventory,directory,ordinary,HEX
from ntfs_streams import refuse_named_streams
from system_runtime_pair import select,verify_derivative

def expected_derivation(original,pair_digest,server_digest):
    retained,omitted=select(original)
    return dict(schema='qryptpath-alpha5-system-runtime-pair-1',
        original_pair_sha256=pair_digest,original_server_receipt_sha256=server_digest,
        retained=retained,omitted=omitted,requires_system_vc_x64=True,
        installation_authorized=False,redistribution_authorized=False)

def verify(original,pair_manifest,pair_digest,receipt,server_digest,derivative,report,digest):
    plan=validate(original,pair_manifest,pair_digest,receipt,server_digest)
    p=ordinary(Path(report).absolute());directory(p.parent);refuse_named_streams(p)
    if type(digest) is not str or not HEX.fullmatch(digest):
        raise ValueError('independent derivation digest required')
    with p.open('rb') as f:raw=f.read(MAX_MANIFEST+1)
    if len(raw)>MAX_MANIFEST or hashlib.sha256(raw).hexdigest()!=digest:
        raise ValueError('derivation digest mismatch')
    expected=expected_derivation(plan,pair_digest,server_digest)
    # Compare canonical bytes, not permissive JSON equality. No mutable authorization flag.
    if raw!=canonical(expected):raise ValueError('derivation binding mismatch')
    verify_derivative(derivative,expected['retained'])
    return expected

def stage_role(original,pair_manifest,pair_digest,receipt,server_digest,derivative,report,digest,role,destination,*,authorized=False):
    if authorized is not True:raise PermissionError('explicit synthetic staging required')
    if role not in ROLES:raise ValueError('unknown package role')
    plan=verify(original,pair_manifest,pair_digest,receipt,server_digest,derivative,report,digest)
    src=directory(Path(derivative).absolute())
    original=directory(Path(original).absolute())
    dst=Path(destination).absolute()
    if '..' in dst.parts:raise ValueError('parent traversal refused')
    for root in (src,original):
        if root==dst or root in dst.parents or dst in root.parents:
            raise ValueError('separate staging destination required')
    directory(dst.parent)
    rows=plan['retained'][role]
    copy_verified(src/role,dst,rows)
    if inventory(dst)!=rows:raise ValueError('staged payload changed')
    verify(original,pair_manifest,pair_digest,receipt,server_digest,derivative,report,digest)
    return dict(staged=True,role=role,files=len(rows),derivation_sha256=digest,
                installation_authorized=False,service_installed=False)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('verify','stage'))
    for k in ('original','pair_manifest','receipt','derivative','report'):p.add_argument(k,type=Path)
    for k in ('pair','server','derivation'):p.add_argument('--'+k+'-sha256',required=True)
    p.add_argument('--role',choices=ROLES);p.add_argument('--destination',type=Path)
    p.add_argument('--synthetic-only',action='store_true')
    a=p.parse_args()
    args=(a.original,a.pair_manifest,a.pair_sha256,a.receipt,a.server_sha256,a.derivative,a.report,a.derivation_sha256)
    if a.action=='verify':
        plan=verify(*args)
        result=dict(verified=True,files=sum(map(len,plan['retained'].values())),installation_authorized=False)
    else:
        if a.role is None or a.destination is None:raise ValueError('role and destination required')
        result=stage_role(*args,a.role,a.destination,authorized=a.synthetic_only)
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
