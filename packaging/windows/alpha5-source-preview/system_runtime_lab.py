"""Separate test-only frozen client derivation using exact reviewed runtime paths."""
import argparse
from pathlib import Path
from frozen_lab_admission import verify,rows,EXE
from paired_build import canonical,copy_verified
from system_runtime_pair import COMMON,CLIENT_ONLY
from stage_local_build import sha,directory

def derive(root,manifest,digest,out,report):
    root=directory(Path(root).absolute());out=Path(out).absolute()
    if root==out or root in out.parents or out in root.parents or '..' in out.parts:
        raise ValueError('separate destination required')
    original=verify(root,manifest,digest)
    observed={n for n in original if Path(n).name.lower().startswith(('api-ms-win-','vcruntime','ucrtbase'))}
    expected=COMMON|{CLIENT_ONLY}
    if observed!=expected:raise ValueError('unexpected laboratory runtime layout')
    kept={n:r for n,r in original.items() if n not in expected}
    copy_verified_subset(root,out,kept)
    if rows(out)!=kept or verify(root,manifest,digest)!=original:
        raise ValueError('lab derivative readback mismatch')
    proof=dict(schema='qryptpath-alpha5-frozen-lab-system-runtime-1',
        original_manifest_sha256=digest,retained=kept,
        omitted={n:original[n] for n in sorted(expected)},
        redistribution_authorized=False)
    with Path(report).open('xb') as f:f.write(canonical(proof))
    print('ALPHA517_LAB_DERIVATION_OK retained='+str(len(kept))+' omitted='+str(len(expected))+' sha256='+sha(Path(report)))

def copy_verified_subset(root,out,kept):
    # The original contains intentionally omitted files, so the full-copy
    # helper cannot compare source inventory against this subset.
    from system_runtime_pair import copy_one
    directory(out.parent);out.mkdir()
    for n,rec in sorted(kept.items()):copy_one(root/n,out/n,rec)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('root','manifest','output','report'):p.add_argument(n,type=Path)
    p.add_argument('--digest',required=True)
    a=p.parse_args();derive(a.root,a.manifest,a.digest,a.output,a.report)
