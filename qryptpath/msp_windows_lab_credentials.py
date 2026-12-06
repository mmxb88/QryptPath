"""Bounded one-time credential input for the synthetic Windows lab.

Caller must establish private file ACLs before creating these inputs.
Deletion is not secure erasure. No secret values in diagnostics.
"""
import json
import stat
from pathlib import Path

def pairs(items):
    result={}
    for k,v in items:
        if k in result:raise ValueError('duplicate input field')
        result[k]=v
    return result

def read_private_json(path):
    p=Path(path)
    if not p.is_absolute():raise ValueError('absolute input path required')
    info=p.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info,'st_file_attributes',0)&0x400 or not 1<=info.st_size<=4096:
        raise ValueError('invalid input file')
    with p.open('rb') as f:raw=f.read(4097)
    if not 1<=len(raw)<=4096:raise ValueError('invalid input length')
    try:value=json.loads(raw.decode('utf-8'),object_pairs_hook=pairs)
    except (ValueError,UnicodeError,RecursionError):raise ValueError('invalid credential input') from None
    if type(value) is not dict:raise ValueError('invalid input object')
    return value

def secret(value):
    if type(value) is not str or not 24<=len(value)<=128 or not value.isascii() or any(not 33<=ord(c)<=126 for c in value):
        raise ValueError('explicit printable ASCII password required, 24–128 characters')
    return value

def bootstrap(path):
    data=read_private_json(path)
    if set(data)!={'admin_password','analyst_password'}:raise ValueError('invalid bootstrap fields')
    a=secret(data['admin_password']);b=secret(data['analyst_password'])
    if a==b:raise ValueError('distinct credentials required')
    return a,b

def analyst(path):
    data=read_private_json(path)
    if set(data)!={'analyst_password'}:raise ValueError('invalid client fields')
    return secret(data['analyst_password'])
