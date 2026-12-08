"""Bind A10 nonbinary distribution evidence to the existing notice review.

This is a technical continuity check, not legal approval or permission to
redistribute. No binary is acquired, rebuilt or published.
"""
import json
import hashlib
import re
import sys
import zipfile
from pathlib import Path
from assemble_security_r1_notice_candidate import collect, read_zip, doc, require, sha, GENERATED
from prepare_security_r2_notice_review import supplement

SOURCE='df213f9475ad68d4f9fbdb3451f321ba3bd85387'
EVIDENCE='1b77c3030f17d35d522046d496da14e9d5a645741da3c4115cf6c02904e41429'
ZIP_SHA='ebe756b540d676a322fb662c9167fc30ab3f13557f831d61fe30835eb8c314f1'

def locked_pins(raw):
    # Only CRLF/LF normalization, with a strict eleven-pin grammar.
    normalized=raw.replace(b'\r\n',b'\n')
    require(b'\r' not in normalized,'invalid lock line endings')
    pins={}
    for line in normalized.decode('ascii').split('\n'):
        if not line or line.startswith('#'):continue
        m=re.fullmatch(r'([a-z0-9-]+)==([0-9.]+) --hash=sha256:([0-9a-f]{64})',line)
        require(m is not None and m[1] not in pins,'invalid or duplicate lock entry')
        pins[m[1]]=(m[2],m[3])
    require(len(pins)==11,'lock coverage')
    return normalized,pins

def prove_collector(old,new):
    # Both reviewed source revisions contain the same Git blob (verified
    # independently). Only exact LF and CRLF renderings of that blob qualify.
    raw=(Path(__file__).resolve().parents[2]/'collectors/msp_windows_certificates_v2.ps1').read_bytes()
    require(hashlib.sha1(b'blob '+str(len(raw)).encode('ascii')+b'\0'+raw).hexdigest()=='10f613b64bbea8c775791dd8f657eab55f7c03ee','collector source blob mismatch')
    lf=raw.replace(b'\r\n',b'\n')
    require(b'\r' not in lf,'unexpected collector line endings')
    variants={'LF':lf,'CRLF':lf.replace(b'\n',b'\r\n')}
    def match(rec):
        matches=[name for name,data in variants.items() if rec==dict(size=len(data),sha256=sha(data))]
        require(len(matches)==1,'collector artifact does not match reviewed source')
        return matches[0]
    return dict(source_blob='10f613b64bbea8c775791dd8f657eab55f7c03ee',historical=match(old),current=match(new))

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
        current_lock=z.read('requirements-locked.txt')
        require(report['requirements_sha256']==sha(current_lock),'current lock receipt mismatch')
        old_text,old_pins=locked_pins(lock)
        new_text,new_pins=locked_pins(current_lock)
        require(old_pins==new_pins,'dependency versions or wheel hashes changed')
        require(old_text==new_text,'lock content changed beyond CRLF/LF')
        print('A10_LOCK_CONTINUITY_OK pins=11 raw_equal='+str(current_lock==lock),flush=True)
        require(set(report['wheels'])==set(new_pins),'wheel inventory mismatch')
        for name,w in report['wheels'].items():
            require((w['version'],w['sha256'])==new_pins[name],'wheel receipt mismatch')
        require(portable['system_runtime_report_sha256']==sha(z.read('system-runtime.json')),'portable receipt mismatch')
        require(portable['archive']['sha256']==ZIP_SHA and portable['archive']['bytes']==19793100,'portable archive mismatch')
        require(all(r['redistribution_authorized'] is False for r in (runtime,report,portable)),'review scope')
        require(report['license_review_complete'] is False,'review state')
        frozen=doc(z,'extended-frozen.json')
        extracted=doc(z,'extended-portable.json')
        expected=dict(schema='qryptpath-a10-extended-diagnostic-1',complete=True,tenants=2,restored_receipts=4,cross_tenant_denied=True,nonadmin_directory_denied=True,stale_preview_denied=True,report_no_overwrite=True,report_authenticated=True,tampered_report_denied=True,revoked_account_denied=True,temporary_directory_removed=True,synthetic_only=True,service_started=False,production_authorized=False)
        current_files=runtime['retained']
        for record in (frozen,extracted):
            require(record['source']==SOURCE and record['redistribution_authorized'] is False,'extended diagnostic source mismatch')
            require(json.dumps(record['diagnostic'],sort_keys=True)==json.dumps(expected,sort_keys=True),'extended diagnostic refused')
            require(record['executable_sha256']==current_files['QryptPath-MSP-Local.exe']['sha256'],'extended executable digest mismatch')
        print('A10_EXTENDED_RECEIPTS_OK',flush=True)
        old_files=prior['retained']
        require(set(current_files)==set(old_files) and len(current_files)==48,'runtime file set changed')
        changed=sorted(n for n in current_files if current_files[n]!=old_files[n])
        # Review candidates must not silently reuse notices for changed native libraries.
        print('A10_RUNTIME_DIFFERENCES',changed,flush=True)
        collector='_internal/collectors/msp_windows_certificates_v2.ps1'
        require(set(changed)<=GENERATED|{collector},'non-generated runtime changed; new review required')
        collector_proof=prove_collector(old_files[collector],current_files[collector])
        print('A10_COLLECTOR_SOURCE_OK',collector_proof,flush=True)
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
        prior_notices={n:v for n,v in notices.items() if n.startswith(('wheels/','repository/'))}
        require(set(observed)==set(prior_notices),'notice file set changed')
        line_ending_changes=[]
        for name,raw in observed.items():
            old=prior_notices[name]
            if raw==old:continue
            require(name.startswith('repository/') and raw.replace(b'\r\n',b'\n')==old.replace(b'\r\n',b'\n'),'notice content changed: '+name)
            line_ending_changes.append(name)
            notices[name]=raw
        print('A10_NOTICE_LINE_ENDINGS',sorted(line_ending_changes),flush=True)
        result=dict(schema='qryptpath-a10-notice-continuity-1',source=SOURCE,
                    evidence_sha256=EVIDENCE,portable_sha256=ZIP_SHA,
                    extended_diagnostics_verified=True,executable_sha256=extracted['executable_sha256'],
                    runtime_files=len(current_files),unchanged_runtime_files=len(current_files)-len(changed),
                    changed_generated_files=sorted(set(changed)&GENERATED),collector_proof=collector_proof,notice_count=len(notices),
                    current_notice_matches=len(observed),index_references=refs,
                    lock_raw_equal=current_lock==lock,lock_sha256=sha(current_lock),
                    historical_lock_sha256=sha(lock),notice_line_ending_changes=sorted(line_ending_changes),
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
