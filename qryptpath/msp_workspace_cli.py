"""Explicit local single-operator workspace command interface."""
import argparse
import csv
import json
import sqlite3
import sys
from pathlib import Path
from .msp_workspace import Workspace
from .msp_pilot import MAX_BYTES
from .msp_encrypted_workspace import EncryptedWorkspace, load_key, generate_key
from .msp_workspace_backup import copy_workspace


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('workspace',type=Path)
    p.add_argument('--key-file',type=Path,help='explicit encrypted SQLCipher profile; no fallback')
    commands=p.add_subparsers(dest='command',required=True)
    commands.add_parser('create')
    commands.add_parser('generate-key')
    commands.add_parser('integrity')
    for operation in ('backup','restore'):
        b=commands.add_parser(operation)
        b.add_argument('destination',type=Path)
        b.add_argument('--destination-key-file',type=Path,required=True)
    commands.add_parser('clients')
    h=commands.add_parser('history'); h.add_argument('tenant')
    s=commands.add_parser('save'); s.add_argument('tenant'); s.add_argument('inventory',type=Path)
    s.add_argument('--input-format',choices=('csv','json'),required=True)
    s.add_argument('--horizon',nargs=2,type=int,required=True)
    s.add_argument('--expected-revision',type=int,required=True)
    r=commands.add_parser('read'); r.add_argument('tenant'); r.add_argument('revision',type=int)
    c=commands.add_parser('compare'); c.add_argument('tenant'); c.add_argument('before',type=int); c.add_argument('after',type=int)
    a=p.parse_args(argv)
    try:
        if a.command=='generate-key':
            if a.key_file is None: raise ValueError('explicit key-file required')
            if a.workspace.absolute()==a.key_file.absolute(): raise ValueError('separate key and database required')
            generate_key(a.key_file)
            result={'key_created':True}
        elif a.command=='create':
            if a.key_file is None:
                Workspace.create(a.workspace)
            else:
                EncryptedWorkspace.create(a.workspace,load_key(a.key_file))
            result={'created':True,'storage':'sqlcipher' if a.key_file else 'local-plaintext','operator':'single'}
        else:
            w=EncryptedWorkspace(a.workspace,load_key(a.key_file)) if a.key_file else Workspace(a.workspace)
            if a.command in ('backup','restore'):
                result=copy_workspace(w,a.destination,load_key(a.destination_key_file))
                result['operation']=a.command
            elif a.command=='integrity':
                if not isinstance(w,EncryptedWorkspace): raise ValueError('encrypted profile required')
                if not w.integrity(): raise ValueError('integrity failed')
                result={'integrity':True}
            elif a.command=='clients': result=w.clients()
            elif a.command=='history': result=w.history(a.tenant)
            elif a.command=='read': result=w.read(a.tenant,a.revision)
            elif a.command=='compare': result=w.compare(a.tenant,a.before,a.after)
            else:
                with a.inventory.open('rb') as f: raw=f.read(MAX_BYTES+1)
                result={'tenant':a.tenant,'revision':w.save(a.tenant,raw,a.input_format,a.horizon,a.expected_revision)}
        print(json.dumps(result,ensure_ascii=False,indent=2,sort_keys=True))
    except (ValueError,TypeError,OSError,RecursionError,csv.Error,sqlite3.Error) as exc:
        print('Workspace operation refused: '+type(exc).__name__,file=sys.stderr)
        return 2
    return 0


if __name__=='__main__': raise SystemExit(main())
