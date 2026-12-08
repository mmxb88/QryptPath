"""Assemble an A10 notice-bearing system-runtime installer payload for review.

Technical candidate only; no redistribution approval. Reuse verified notices
only when the exact runtime inventory and reviewed dependency lock agree.
"""
import hashlib,json,shutil,sys,zipfile
from pathlib import Path,PurePosixPath
from derive_local_suite_runtime import inventory
from assemble_security_r1_notice_candidate import read_zip,require,sha,doc,GENERATED

BASE='df213f9475ad68d4f9fbdb3451f321ba3bd85387'
BUILD_SHA='1b77c3030f17d35d522046d496da14e9d5a645741da3c4115cf6c02904e41429'
NOTICE_SHA='0e3286f9232fec7b8f832c7e0fb1e1af9ff9e3c1de55664a17de4d68b3c264f5'

def assemble(package,runtime,lock,build_evidence,notice_evidence,destination,receipt):
    package=Path(package).resolve()
    dest=Path(destination).absolute()
    receipt=Path(receipt).absolute()
    require(package!=dest and package not in dest.parents and dest not in package.parents,'separate payload required')
    require(receipt!=dest and dest not in receipt.parents and package not in receipt.parents,'separate receipt required')
    current=json.loads(Path(runtime).read_bytes())
    with read_zip(build_evidence,BUILD_SHA) as b,read_zip(notice_evidence,NOTICE_SHA) as n:
        prior=doc(b,'system-runtime.json')
        review=doc(n,'review.json')
        require(prior['source']==review['source']==BASE,'review source mismatch')
        require(review['evidence_sha256']==BUILD_SHA and review['extended_diagnostics_verified'] is True,'review proof mismatch')
        require(review['redistribution_authorized'] is False and current['redistribution_authorized'] is False,'scope mismatch')
        require(Path(lock).read_bytes()==b.read('requirements-locked.txt'),'lock mismatch')
        require(current['diagnostic']==prior['diagnostic'],'diagnostic mismatch')
        old=prior['retained'];fresh=current['retained']
        require(inventory(package)==fresh and set(fresh)==set(old) and len(fresh)==48,'runtime inventory mismatch')
        changed=sorted(k for k in fresh if fresh[k]!=old[k])
        require(set(changed)<=GENERATED,'reviewed runtime bytes changed')
        raw=n.read('A10-notice-review.zip')
        require(len(raw)<=8*1024*1024,'notice archive capacity')
        import io
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            records=review['files']
            require(len(records)==115 and len({r['path'] for r in records})==115,'notice coverage')
            paths={'THIRD-PARTY-NOTICES/'+r['path'] for r in records}
            require(len(z.infolist())==117 and set(z.namelist())==paths|{'THIRD-PARTY-NOTICES/ATTRIBUTION.txt','REVIEW.json'},'notice archive members')
            require(json.loads(z.read('REVIEW.json'))==review,'embedded review mismatch')
            entries={}
            for r in records:
                name=r['path'];p=PurePosixPath(name)
                require(not p.is_absolute() and '..' not in p.parts and '\\' not in name and ':' not in name,'unsafe notice name')
                data=z.read('THIRD-PARTY-NOTICES/'+name)
                require(len(data)==r['size'] and sha(data)==r['sha256'],'notice byte mismatch')
                entries[name]=data
            index=z.read('THIRD-PARTY-NOTICES/ATTRIBUTION.txt')
            require(sha(index)==review['attribution_sha256'],'attribution mismatch')
    shutil.copytree(package,dest)
    require(inventory(dest)==fresh,'payload copy mismatch')
    for name,data in entries.items():
        p=dest/'THIRD-PARTY-NOTICES'/name;p.parent.mkdir(parents=True,exist_ok=True)
        with p.open('xb') as f:f.write(data)
    with (dest/'THIRD-PARTY-NOTICES'/'ATTRIBUTION.txt').open('xb') as f:f.write(index)
    with (dest/'LICENSE').open('xb') as f:f.write(entries['repository/repo-LICENSE'])
    (dest/'PREVIEW-README.txt').write_text('QryptPath A10 synthetic evaluation only. Unsigned. No production or redistribution approval. Compatible Microsoft Visual C++ v14 x64 system runtime required. No runtime installer is bundled. Keep the installed files together.\n',encoding='utf-8')
    result=inventory(dest)
    require(len(result)==48+115+3 and all(result[k]==v for k,v in fresh.items()),'payload coverage')
    require(inventory(package)==fresh,'source changed')
    with receipt.open('x',encoding='utf-8') as f:json.dump(dict(schema='qryptpath-a10-notice-installer-payload-1',source=current['source'],review_source=BASE,files=result,notices=115,omitted_microsoft_files=45,changed_generated=changed,license_review_complete=False,redistribution_authorized=False),f,sort_keys=True,indent=2)
    print('A10_NOTICE_INSTALLER_PAYLOAD_OK files='+str(len(result))+' notices=115 omitted_microsoft_files=45 redistribution_authorized=false')

if __name__=='__main__':assemble(*sys.argv[1:])
