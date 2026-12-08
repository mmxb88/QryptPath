"""Offline authenticated report CLI; no network, no key arguments in plaintext.

The output is one canonical JSON container with the report bytes encoded in
base64 and its authenticated manifest. It is not encrypted. Trusted local
paths, source, revision and dedicated key custody are required.
"""
import argparse
import base64
import binascii
import json
import stat
import sys
from pathlib import Path

from .__main__ import unique_pairs
from .msp_encrypted_workspace import load_key
from .msp_pilot import MAX_BYTES
from .msp_report_manifest import create_bundle,verify_bundle,MAX_MANIFEST
from .msp_report_publish import publish_report,MAX_REPORT_BYTES

# The container itself must fit the existing atomic publisher's limit.
MAX_CONTAINER=MAX_REPORT_BYTES


def _read(path,limit):
    path=Path(path)
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError('regular local file required')
    with path.open('rb') as stream:
        raw=stream.read(limit+1)
    if not 1<=len(raw)<=limit:
        raise ValueError('invalid file size')
    return raw


def _encode(data,manifest):
    if len(data)>MAX_CONTAINER*3//4-2*MAX_MANIFEST:
        raise ValueError('report too large for container')
    return json.dumps(dict(schema='qryptpath-report-container-v1',
                           report=base64.b64encode(data).decode('ascii'),
                           manifest=manifest.decode('ascii')),
                      ensure_ascii=True,sort_keys=True,separators=(',',':')).encode('ascii')


def _decode(raw):
    obj=json.loads(raw.decode('ascii'),object_pairs_hook=unique_pairs)
    if (type(obj) is not dict or set(obj)!={'schema','report','manifest'}
            or obj['schema']!='qryptpath-report-container-v1'
            or type(obj['report']) is not str or type(obj['manifest']) is not str
            or len(obj['manifest'])>MAX_MANIFEST):
        raise ValueError('invalid report container')
    data=base64.b64decode(obj['report'],validate=True)
    manifest=obj['manifest'].encode('ascii')
    if _encode(data,manifest)!=raw:
        raise ValueError('noncanonical report container')
    return data,manifest


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('operation',choices=('create','verify'))
    p.add_argument('--source',required=True,type=Path)
    p.add_argument('--input-format',required=True,choices=('json','csv'))
    p.add_argument('--tenant',required=True)
    p.add_argument('--revision',required=True,type=int)
    p.add_argument('--horizon',required=True,nargs=2,type=int)
    p.add_argument('--format',required=True,choices=('json','html'))
    p.add_argument('--language',choices=('fr','en'),default='fr')
    p.add_argument('--key-file',required=True,type=Path)
    p.add_argument('--bundle',required=True,type=Path)
    p.add_argument('--extract',type=Path,help='verify only: publish authenticated report bytes')
    a=p.parse_args(argv)
    try:
        if a.operation=='create' and a.extract is not None:
            raise ValueError('extract requires verification')
        raw=_read(a.source,MAX_BYTES)
        key=load_key(a.key_file)
        args=(raw,a.input_format,a.tenant,a.revision,a.horizon,a.format,a.language,key)
        if a.operation=='create':
            data,manifest=create_bundle(*args)
            publish_report(a.bundle,_encode(data,manifest))
            print(json.dumps(dict(created=True,evidence_verified=False,
                                  migration_authorized=False),sort_keys=True))
        else:
            data,manifest=_decode(_read(a.bundle,MAX_CONTAINER))
            result=verify_bundle(data,manifest,*args)
            if a.extract is not None:
                publish_report(a.extract,data)
            print(json.dumps(result,sort_keys=True))
    except (ValueError,TypeError,OSError,RecursionError,binascii.Error) as exc:
        print('Report operation refused: '+type(exc).__name__,file=sys.stderr)
        return 2
    return 0


if __name__=='__main__':
    raise SystemExit(main())
