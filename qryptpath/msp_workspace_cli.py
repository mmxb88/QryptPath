"""Explicit local single-operator workspace command interface."""
import argparse
import csv
import json
import sqlite3
import sys
from pathlib import Path
from .msp_workspace import Workspace
from .msp_pilot import MAX_BYTES


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('workspace',type=Path)
    commands=p.add_subparsers(dest='command',required=True)
    commands.add_parser('create')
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
        if a.command=='create':
            Workspace.create(a.workspace)
            result={'created':True,'storage':'local-plaintext','operator':'single'}
        else:
            w=Workspace(a.workspace)
            if a.command=='clients': result=w.clients()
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
