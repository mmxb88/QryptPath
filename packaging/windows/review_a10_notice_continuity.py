"""Bind A10 nonbinary distribution evidence to the existing notice review.

This is a technical continuity check, not legal approval or permission to
redistribute. No binary is acquired, rebuilt or published.
"""
import json
import sys
import zipfile
from pathlib import Path
from assemble_security_r1_notice_candidate import collect, read_zip, doc, require, sha, GENERATED
from prepare_security_r2_notice_review import supplement

SOURCE='6d8a66f0a148c5519d0354361078aab0ba0c6e64'
EVIDENCE='a5e5166566c9823c49053be8567ac89abc5b8acc3004dc0f5273ef1843b60f57'
ZIP_SHA='44b686e61c78db3764489f2c5cb5b0da24f5630d2973df4b72aad45f4ce72642'

def review(current,security,rust,folder,output):
    notices,prior,lock=collect(security,rust)
    notices,index,refs=supplement(notices,folder)
    with read_zip(current,EVIDENCE) as z:
        runtime=doc(z,'system-runtime.json')
        report=doc(z,'distribution-review/redistribution-review.json')
        portable=doc(z,'portable-candidate.json')
        require(runtime['source']==report['source']==portable['source']==SOURCE,'A10 source mismatch')
        require(report['retained_files']==runtime['retained'],'A10 runtime mismatch')
        require(report['system_runtime_sha256']==sha(z.read('system-runtime.json')),'A10 runtime receipt mismatch')
        require(z.read('requirements-locked.txt')==lock and report['requirements_sha256']==sha(lock),'dependency lock changed')
        require(portable['system_runtime_report_sha256']==sha(z.read('system-runtime.json')),'portable receipt mismatch')
        require(portable['archive']['sha256']==ZIP_SHA and portable['archive']['bytes']==19784886,'portable archive mismatch')
        require(all(r['redistribution_authorized'] is False for r in (runtime,report,portable)),'review scope')
        require(report['license_review_complete'] is False,'review state')
        current_files=runtime['retained']
        old_files=prior['retained']
        require(set(current_files)==set(old_files) and len(current_files)==48,'runtime file set changed')
        changed=sorted(n for n in current_files if current_files[n]!=old_files[n])
        # Review candidates must not silently reuse notices for changed native libraries.
        require(set(changed)<=GENERATED,'non-generated runtime changed; new review required')
        prefix='distribution-review/notice-candidates/'
        observed={}
        for name,w in report['wheels'].items():
            for r in w['notices']:
                raw=z.read(prefix+r['file'])
                require(len(raw)==r['bytes'] and sha(raw)==r['sha256'],'wheel notice mismatch')
                observed['wheels/'+name+'/'+r['file']]=raw
        for r in report['repository_notice_candidates']:
            raw=z.read(prefix+r['file'])
            require(len(raw)==r['bytes'] and sha(raw)==r['sha256'],'repository notice mismatch')
            observed['repository/'+r['file']]=raw
        require(observed=={n:v for n,v in notices.items() if n.startswith(('wheels/','repository/'))},'notice bytes changed')
        result=dict(schema='qryptpath-a10-notice-continuity-1',source=SOURCE,
                    evidence_sha256=EVIDENCE,portable_sha256=ZIP_SHA,
                    runtime_files=len(current_files),unchanged_runtime_files=len(current_files)-len(changed),
                    changed_generated_files=changed,notice_count=len(notices),
                    current_notice_matches=len(observed),index_references=refs,
                    attribution_sha256=sha(index),native_files=len(report['native']),
                    native_unmatched=report['native_unmatched'],license_review_complete=False,
                    redistribution_authorized=False,binaries_uploaded=False,
                    files=[dict(path=n,size=len(v),sha256=sha(v)) for n,v in sorted(notices.items())])
    out=Path(output);out.mkdir(exist_ok=False)
    with zipfile.ZipFile(out/'A10-notice-review.zip','x',compression=zipfile.ZIP_DEFLATED) as z:
        for n,v in sorted(notices.items()):z.writestr('THIRD-PARTY-NOTICES/'+n,v)
        z.writestr('THIRD-PARTY-NOTICES/ATTRIBUTION.txt',index)
        z.writestr('REVIEW.json',json.dumps(result,sort_keys=True,indent=2)+'\n')
    (out/'review.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n',encoding='utf-8')
    print('A10_NOTICE_CONTINUITY_OK',len(notices),'unchanged_runtime',result['unchanged_runtime_files'],'redistribution_authorized=false',flush=True)

if __name__=='__main__':review(*sys.argv[1:])
