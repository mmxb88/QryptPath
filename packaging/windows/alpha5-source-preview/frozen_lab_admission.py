"""Alpha5.13 frozen test-only payload admission; no installation or distribution."""
import argparse,json
from pathlib import Path
from paired_build import canonical,copy_verified
from stage_local_build import inventory,ordinary,sha,directory,HEX
from ntfs_streams import refuse_named_streams

EXE='QryptPath-MSP-FrozenLab.exe'

def rows(root):
    r=inventory(root)
    if EXE not in r or any('sqlcipher' in n.casefold() for n in r):
        raise ValueError('unexpected frozen lab inventory')
    return r

def verify(root,manifest,digest):
    m=ordinary(Path(manifest).absolute());directory(m.parent);refuse_named_streams(m)
    if not HEX.fullmatch(digest) or m.stat().st_size>2*1024*1024 or sha(m)!=digest:
        raise ValueError('lab inventory digest mismatch')
    r=rows(root)
    if m.read_bytes()!=canonical(dict(kind='test-only-frozen-client',files=r,redistribution_authorized=False)):
        raise ValueError('lab inventory mismatch')
    return r

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('seal','verify','stage'))
    p.add_argument('root',type=Path);p.add_argument('manifest',type=Path)
    p.add_argument('--digest');p.add_argument('--destination',type=Path)
    a=p.parse_args()
    if a.action=='seal':
        with a.manifest.open('xb') as f:f.write(canonical(dict(kind='test-only-frozen-client',files=rows(a.root),redistribution_authorized=False)))
        print('FROZEN_LAB_MANIFEST_SHA256='+sha(a.manifest))
    else:
        r=verify(a.root,a.manifest,a.digest)
        if a.action=='stage':
            if a.destination is None:raise ValueError('destination required')
            copy_verified(a.root.absolute(),a.destination.absolute(),r)
            verify(a.destination,a.manifest,a.digest)
        print('FROZEN_LAB_'+a.action.upper()+'_OK files='+str(len(r)))
if __name__=='__main__':main()
