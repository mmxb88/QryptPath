"""Offline administrative entry point for experimental coordinated SQLCipher recovery.

Run only after stopping the service and excluding every writer. This command
does not stop, start, or install a service, nor verify Windows ACLs.
Pass key file paths, never raw key material. Use synthetic data only.
"""
import argparse
import json
import stat
import sys
from pathlib import Path
from .msp_coordinated_backup import NAMES,backup,restore,directory,regular
from .msp_encrypted_workspace import load_key

KEY_NAMES={'workspace.db':'workspace.key','registry.db':'registry.key','audit.db':'audit.key'}

def read_keys(key_root,recovery_path,source,destination):
    root=directory(key_root)
    rp=Path(recovery_path).absolute()
    directory(rp.parent)
    source=Path(source).absolute()
    destination=Path(destination).absolute()
    # No key path inside the new backup/restore destination. Recovery key
    # must live separately from the three database key files.
    paths={n:root/KEY_NAMES[n] for n in NAMES}
    if rp.parent==root or root in rp.parents or rp in paths.values():
        raise ValueError('separate recovery key directory required')
    for p in (*paths.values(),rp):
        regular(p,32)
        if p==destination or destination in p.parents:
            raise ValueError('key inside destination')
    # Never place the recovery key in the source database set.
    if rp==source or source in rp.parents:
        raise ValueError('recovery key inside source')
    return {n:load_key(p) for n,p in paths.items()},load_key(rp)

def execute(operation,source,destination,key_root,recovery_path,*,confirmed=False,synthetic=False):
    if confirmed is not True or synthetic is not True:
        raise ValueError('synthetic stopped-service confirmation required')
    if operation not in ('backup','restore'):raise ValueError('unsupported operation')
    keys,recovery=read_keys(key_root,recovery_path,source,destination)
    if operation=='backup':
        m=backup(source,destination,keys,recovery,offline=True)
        return dict(operation='backup',complete=True,backup_id=m['backup_id'],
                    snapshots=m['proof']['snapshots'],audit_events=m['proof']['audit_events'],
                    keys_copied=False,external_freshness_verified=False)
    r=restore(source,destination,keys,recovery,offline=True)
    return dict(operation='restore',complete=True,backup_id=r['backup_id'],
                snapshots=r['snapshots'],audit_events=r['audit_events'],
                keys_copied=False,external_freshness_verified=False)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('operation',choices=('backup','restore'))
    for name in ('source','destination','key-directory','recovery-key'):
        p.add_argument('--'+name,required=True,type=Path)
    p.add_argument('--confirm-offline',action='store_true',required=True)
    p.add_argument('--synthetic-only',action='store_true',required=True)
    a=p.parse_args(argv)
    try:
        result=execute(a.operation,a.source,a.destination,a.key_directory,a.recovery_key,
                       confirmed=a.confirm_offline,synthetic=a.synthetic_only)
    except Exception:
        # Do not echo paths, SQL, keys, or arbitrary exception messages.
        # A partial destination is not a completed backup.
        print(json.dumps({'complete':False,'error':'offline recovery operation refused; inspect isolated destination before retry'}),file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True))
    return 0

if __name__=='__main__':raise SystemExit(main())
