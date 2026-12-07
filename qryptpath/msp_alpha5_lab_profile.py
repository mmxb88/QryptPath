"""Bounded synthetic Alpha 5 profile reader, no provisioning or activation."""
import json
from pathlib import Path
from .msp_audit_archive import ordinary,parent_check
from .msp_encrypted_workspace import load_key

KEYS=('workspace','registry','audit','archive','catalog','next','active-archive','third')
DBS=('workspace','registry','audit','archive','successor','active-archive','third')

def read_small(path,limit):
    p=ordinary(path);parent_check(p)
    with p.open('rb') as f:raw=f.read(limit+1)
    if len(raw)>limit:raise ValueError('oversized profile')
    return raw

def profile(private):
    p=Path(private)
    if not p.is_absolute():raise ValueError('absolute private directory required')
    if read_small(p/'SYNTHETIC-ONLY',64)!=b'QryptPath disposable lab v2' or read_small(p/'ALPHA5-LAB',64)!=b'QryptPath alpha5 synthetic v1':
        raise ValueError('synthetic profile required')
    k={n:load_key(ordinary(p/(n+'.key'))) for n in KEYS}
    data=json.loads(read_small(p.parent/'anchors'/'rotation.json',16384))
    if type(data) is not dict or set(data)!= {'entries','stream','anchors'}:
        raise ValueError('invalid profile structure')
    return dict(workspace=p/'workspace.db',registry=p/'registry.db',workspace_key=k['workspace'],
                registry_key=k['registry'],legacy=p/'audit.db',source=p/'successor.db',
                successor=p/'third.db',new_key=k['third'],entries=data['entries'],
                archives=[(p/'archive.db',k['audit'],k['archive']),
                          (p/'active-archive.db',k['next'],k['active-archive'])],
                catalog_key=k['catalog'],stream=data['stream'],anchors=data['anchors'])
