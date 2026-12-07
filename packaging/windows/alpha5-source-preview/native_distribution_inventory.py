"""Read-only PE dependency inventory of an independently verified local build.

No code execution by this inspector, no service installation, no redistribution
clearance. Run with the exact wheel-locked build environment (pefile).
Static import names do not establish runtime DLL resolution or completeness.
"""
import argparse,hashlib,json,sys
from pathlib import Path
import pefile
from stage_local_build import verify,ordinary,sha
from ntfs_streams import refuse_named_streams

PE_SUFFIX={'.exe','.dll','.pyd'}
AMD64=0x8664
PE32_PLUS=0x20b
MAX_IMPORTS=4096

def import_names(entries):
    result=[]
    for e in entries:
        raw=e.dll
        if not isinstance(raw,bytes) or not 1<=len(raw)<=260:
            raise ValueError('invalid native dependency name')
        try:name=raw.decode('ascii')
        except UnicodeDecodeError:raise ValueError('invalid native dependency encoding') from None
        if not name or any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-' for c in name):
            raise ValueError('unsafe native dependency name')
        result.append(name.lower())
        if len(result)>MAX_IMPORTS:raise ValueError('native dependency capacity exceeded')
    return sorted(set(result))

def inspect_pe(path,record):
    p=ordinary(Path(path))
    refuse_named_streams(p)
    raw=p.read_bytes()
    if len(raw)!=record['bytes'] or hashlib.sha256(raw).hexdigest()!=record['sha256']:
        raise ValueError('native bytes changed before inspection')
    try:
        pe=pefile.PE(data=raw,fast_load=True)
    except pefile.PEFormatError:raise ValueError('invalid native PE') from None
    try:
        if pe.FILE_HEADER.Machine!=AMD64 or pe.OPTIONAL_HEADER.Magic!=PE32_PLUS:
            raise ValueError('non-x64 native binary refused')
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
            pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT']])
        imports=import_names(getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]))
        delayed=import_names(getattr(pe,'DIRECTORY_ENTRY_DELAY_IMPORT',[]))
        # If an import directory is declared but could not be parsed, refuse.
        for label,attr in [('IMAGE_DIRECTORY_ENTRY_IMPORT','DIRECTORY_ENTRY_IMPORT'),
                           ('IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT','DIRECTORY_ENTRY_DELAY_IMPORT')]:
            d=pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY[label]]
            if d.VirtualAddress and d.Size and not getattr(pe,attr,[]):
                raise ValueError('declared import directory not parsed')
        return dict(machine='AMD64',format='PE32+',imports=imports,delay_imports=delayed)
    finally:pe.close()

def report(package,receipt,digest):
    rows=verify(package,receipt,digest)
    root=Path(package).absolute()
    native={}
    for name,rec in sorted(rows.items()):
        if Path(name).suffix.lower() in PE_SUFFIX:
            native[name]=dict(**rec,**inspect_pe(root/name,rec))
    if 'QryptPath-MSP-Server.exe' not in native or not native['QryptPath-MSP-Server.exe']['imports']:
        raise ValueError('server native import inventory required')
    names={}
    for name in native:names.setdefault(Path(name).name.lower(),[]).append(name)
    edges=[]
    for name,rec in native.items():
        for kind in ('imports','delay_imports'):
            for dependency in rec[kind]:
                candidates=sorted(names.get(dependency,[]))
                edges.append(dict(source=name,kind=kind,dependency=dependency,
                    bundled_candidates=candidates,
                    status='bundled-name-candidate' if len(candidates)==1 else
                    'ambiguous-bundled-name' if candidates else 'external-or-unresolved'))
    if verify(package,receipt,digest)!=rows:raise ValueError('package changed during inspection')
    return dict(schema='qryptpath-alpha5-native-distribution-inventory-1',receipt_sha256=digest,
        files=rows,native=native,dependency_edges=edges,
        external_or_unresolved=sorted({e['dependency'] for e in edges if not e['bundled_candidates']}),
        ambiguous_bundled_names=sorted(k for k,v in names.items() if len(v)>1),
        static_import_resolution_verified=False,license_review_complete=False,
        redistribution_authorized=False,service_installed=False)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('package',type=Path);p.add_argument('receipt',type=Path)
    p.add_argument('--receipt-sha256',required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    root=a.package.absolute();out=a.output.absolute()
    if '..' in out.parts or root==out or root in out.parents:
        raise ValueError('report must be outside package')
    result=report(root,a.receipt,a.receipt_sha256)
    with out.open('x',encoding='utf-8') as f:json.dump(result,f,sort_keys=True,indent=2)
    print('ALPHA58_NATIVE_INVENTORY_OK files='+str(len(result['files']))+
          ' pe='+str(len(result['native']))+' edges='+str(len(result['dependency_edges']))+
          ' report_sha256='+sha(out)+' redistributed=false',flush=True)
if __name__=='__main__':main()
