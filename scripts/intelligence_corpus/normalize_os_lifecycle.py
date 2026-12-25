#!/usr/bin/env python3
"""Offline, deterministic normalizer for the pinned OS/RTOS lifecycle corpus.

This emits research-only records. It does not infer installed products, vulnerability
applicability, exploitation, or runtime readiness from lifecycle or NVD metrics.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator, FormatChecker

ROOT=Path(__file__).resolve().parents[2]
RAW=ROOT/'intelligence-corpus/raw/andromeda-evolution'
LEDGER=ROOT/'intelligence-corpus/migrations/ledger.json'
CAT=RAW/'research/cti/master_dataset_catalogue.yaml'
EVID=RAW/'research/cti/evidence_ledger.jsonl'
MATRIX=RAW/'research/cti/corroboration_matrix.yaml'
OUT=ROOT/'intelligence-corpus/normalized/os-lifecycle'
REVIEW_DATE='2026-11-18'
BATCHES=[
 ('WINDRIVER-VXWORKS-LIFECYCLE','knowledge/os_lifecycle/vxworks.v1.yaml','knowledge/os_lifecycle/vxworks_coverage.v1.yaml'),
 ('BLACKBERRY-QNX-LIFECYCLE','knowledge/os_lifecycle/qnx.v1.yaml','knowledge/os_lifecycle/qnx_coverage.v1.yaml'),
 ('ZEPHYR-LIFECYCLE','knowledge/os_lifecycle/zephyr.v1.yaml','knowledge/os_lifecycle/zephyr_coverage.v1.yaml'),
 ('FREERTOS-LTS-LIFECYCLE','knowledge/os_lifecycle/freertos.v1.yaml','knowledge/os_lifecycle/freertos_coverage.v1.yaml')]
FAMILY={'kw:VxWorks':'VxWorks','kw:QNX':'QNX','kw:FreeRTOS':'FreeRTOS','kw:Zephyr':'Zephyr'}
CPE=[
 ('cpe:cpe:2.3:o:windriver:vxworks:5.5:*:*:*:*:*:*:*','WINDRIVER-VXWORKS-5-5','VxWorks','5.5','CL-NVD-ICS-RTOS-EOL-CVE-INTERSECTION','record_linked','Linked to the exact VxWorks 5.5 lifecycle record.'),
 ('cpe:cpe:2.3:o:zephyrproject:zephyr:2.7:*:*:*:*:*:*:*','ZEPHYR-2-7-6-LTS','Zephyr','2.7.6','CL-NVD-ICS-RTOS-EOL-CVE-INTERSECTION','record_linked','Linked to the exact Zephyr 2.7.6 lifecycle record.'),
 ('cpe:cpe:2.3:o:zephyrproject:zephyr:1.14:*:*:*:*:*:*:*','ZEPHYR-1-14-1-LTS','Zephyr','1.14.1','CL-NVD-ICS-RTOS-EOL-CVE-INTERSECTION','record_linked','Linked to the exact Zephyr 1.14.1 lifecycle record.'),
 ('cpe:cpe:2.3:o:blackberry:qnx_neutrino_rtos:6.5.0:*:*:*:*:*:*:*','BLACKBERRY-QNX-SDP-6-5-X','QNX','6.5.x','CL-QNX-CPE-EXACT-COUNTS','record_linked','Linked to the exact QNX SDP 6.5.x lifecycle record.'),
 ('cpe:cpe:2.3:o:blackberry:qnx_neutrino_rtos:6.4.1:*:*:*:*:*:*:*','BLACKBERRY-QNX-SDP-6-4-X','QNX','6.4.x','CL-QNX-CPE-EXACT-COUNTS','record_linked','Linked to the exact QNX SDP 6.4.x lifecycle record.'),
 ('cpe:cpe:2.3:o:blackberry:qnx_os_for_medical:1.1:*:*:*:*:*:*:*','BLACKBERRY-QNX-OS-FOR-MEDICAL-1-1','QNX','1.1','CL-QNX-CPE-EXACT-COUNTS','record_linked','Linked to the exact QNX OS for Medical 1.1 lifecycle record.'),
 ('cpe:cpe:2.3:o:blackberry:qnx_os_for_safety:1.0:*:*:*:*:*:*:*','BLACKBERRY-QNX-OS-FOR-SAFETY-1-0','QNX','1.0','CL-QNX-CPE-EXACT-COUNTS','record_linked','Linked to the exact QNX OS for Safety 1.0 lifecycle record.'),
 ('cpe:cpe:2.3:o:blackberry:qnx_os_for_safety:2.0.0:*:*:*:*:*:*:*','BLACKBERRY-QNX-OS-FOR-SAFETY-2-0','QNX','2.0','CL-QNX-CPE-EXACT-COUNTS','record_linked','Linked to the exact QNX OS for Safety 2.0 lifecycle record.'),
 ('cpe:cpe:2.3:o:blackberry:qnx_os_for_medical:2.0.0:*:*:*:*:*:*:*','BLACKBERRY-QNX-OS-FOR-MEDICAL-2-0','QNX','2.0','CL-QNX-CPE-EXACT-COUNTS','record_linked','Linked to the exact QNX OS for Medical 2.0 lifecycle record.'),
 ('cpe:cpe:2.3:o:windriver:vxworks:6.9:*:*:*:*:*:*:*',None,'VxWorks','6.9','CL-VXWORKS-6X-LIFECYCLE-NOT-TRACTABLE','no_primary_lifecycle_record','No primary-source lifecycle row exists in this corpus. Secondary sources say Legacy 2020; RCPL8 in 2025 indicates continued maintenance, so do not call it past-EOL.'),
 ('cpe:cpe:2.3:o:windriver:vxworks:6.9.1:*:*:*:*:*:*:*',None,'VxWorks','6.9.1','CL-VXWORKS-6X-LIFECYCLE-NOT-TRACTABLE','no_primary_lifecycle_record','No primary-source lifecycle row exists. Secondary sources say Legacy 2020; this is not a primary-source EOL determination.'),
 ('cpe:cpe:2.3:o:windriver:vxworks:6.8:*:*:*:*:*:*:*',None,'VxWorks','6.8','CL-VXWORKS-6X-LIFECYCLE-NOT-TRACTABLE','no_primary_lifecycle_record','Lifecycle status UNKNOWN: no qualifying primary-source date and no lifecycle row.'),
 ('cpe:cpe:2.3:o:windriver:vxworks:6.6:*:*:*:*:*:*:*',None,'VxWorks','6.6','CL-VXWORKS-6X-LIFECYCLE-NOT-TRACTABLE','no_primary_lifecycle_record','Lifecycle status UNKNOWN: no qualifying primary-source date and no lifecycle row.'),
 ('cpe:cpe:2.3:o:windriver:vxworks:6.4:*:*:*:*:*:*:*',None,'VxWorks','6.4','CL-VXWORKS-6X-LIFECYCLE-NOT-TRACTABLE','no_primary_lifecycle_record','Lifecycle status UNKNOWN: no qualifying primary-source date and no lifecycle row.')]

FAMILY_CACHE_KEYS=FAMILY
CPE_BINDINGS=[{'key':k,'record_id':rid,'family':fam,'version':ver,'claim':claim,'lifecycle_match_state':match,'lifecycle_context':context} for k,rid,fam,ver,claim,match,context in CPE]

def sid(prefix: str, value: Any, limit: int=120) -> str:
    raw=str(value)
    token=re.sub(r'[^A-Z0-9._-]+','-',raw.upper()).strip('-._') or 'UNKNOWN'
    if len(token)>limit-len(prefix)-1:
        token=token[:limit-len(prefix)-10]+'-'+hashlib.sha256(raw.encode()).hexdigest()[:8].upper()
    return f'{prefix}-{token}'
def git(repo: Path,*args: str) -> str:
    p=subprocess.run(['git','-C',str(repo),*args],capture_output=True,text=True,encoding='utf-8',errors='replace')  # noqa: S603, S607  # intentional subprocess call to a vetted external tool over local files in an offline analysis script
    if p.returncode:
        raise RuntimeError(f'git {" ".join(args)} failed: {p.stderr.strip()}')
    return p.stdout.strip()
def read_yaml(p: Path) -> dict:
    x=yaml.safe_load(p.read_text(encoding='utf-8'))
    if not isinstance(x,dict):
        raise ValueError(f'{p}: expected YAML mapping')
    return x
def read_jsonl(p: Path) -> list[dict]:
    out=[]
    for n,line in enumerate(p.read_text(encoding='utf-8').splitlines(),1):
        if line.strip():
            x=json.loads(line)
            if not isinstance(x,dict):
                raise ValueError(f'{p}:{n}: expected object')
            out.append(x)
    return out
def schema(repo: Path,name: str):
    x=json.loads((repo/'intelligence-corpus/schemas'/name).read_text(encoding='utf-8'))
    Draft202012Validator.check_schema(x)
    return Draft202012Validator(x,format_checker=FormatChecker())
def schema_validator(root: Path,name: str): return schema(root,name)
def validate(records: list[dict],validator,label: str):
    errs=[f'{label}[{i}]: {e.message}' for i,x in enumerate(records) for e in validator.iter_errors(x)]
    if errs:
        raise ValueError('Schema validation failed: '+'; '.join(errs[:40]))
def license_state(native: dict) -> str:
    lic=native.get('licensing') or {}
    state=str(lic.get('state','')).upper()
    red=str(lic.get('redistribution','')).lower()
    if state=='PROHIBITED' or 'prohibited' in red:
        return 'prohibited'
    if state=='METADATA_ONLY':
        return 'restricted'
    if state=='ATTRIBUTION_REQUIRED' or 'attribution' in red:
        return 'attribution_required'
    if state=='CONFIRMED' and red in {'permitted','permitted_with_attribution','yes','allowed'}:
        return 'attribution_required' if 'attribution' in red else 'approved'
    return 'review_required'
def source_obj(native: dict) -> dict:
    publisher=str(native.get('publisher') or 'Unknown publisher')
    prov=native.get('provenance') or {}
    url=native.get('canonical_url') or prov.get('canonical_origin')
    lic=license_state(native)
    quality=native.get('quality') or {}
    authority=str(quality.get('primary_or_secondary') or '').lower()
    auth='primary' if authority=='primary' else 'secondary' if 'secondary' in authority else 'community' if native.get('publisher_kind')=='community' else 'unknown'
    types=set(native.get('data_types') or [])
    domains=set(native.get('domains') or [])
    source_type='vulnerability_database' if 'cve_enrichment' in types or 'global_vulnerability' in domains else 'vendor_portal' if native.get('publisher_kind')=='vendor' else 'other'
    token=str(native.get('access_method','')).lower()
    access='api' if 'api' in token else 'git' if 'git' in token or 'repository' in token else 'manual' if any(k in token for k in ('manual','portal','browser')) else 'public_download' if any(k in token for k in ('download','feed','bulk')) else 'licensed_delivery' if 'licens' in token else 'unknown'
    return {'source_id':sid('SRC','OS-LIFECYCLE-'+native['id'],84),'name':str(native.get('name') or native['id']),'publisher':{'publisher_id':sid('PUB',publisher,80),'name':publisher,**({'url':url} if isinstance(url,str) and url.startswith('https://') else {})},'source_type':source_type,'domain_scopes':sorted({str(x).lower().replace('-','_') for x in domains}) or ['os_lifecycle'],'authority':auth,**({'homepage':url} if isinstance(url,str) and url.startswith('https://') else {}),'access_method':access,'license':{'spdx_id':None,'disposition':lic,'notes':str((native.get('licensing') or {}).get('license') or 'Native license not independently cleared.')},'review':{'status':'review_required' if lic in {'review_required','restricted','prohibited'} else 'source_verified','notes':f'Exact native catalogue identity: {native["id"]}; licensing remains conservatively mapped.'}}
def snapshot(repo,commit,source_path,raw_path,blob,dataset,source,snap,count,note):
    expected=git(repo,'rev-parse',f'{commit}:{source_path}')
    actual=git(repo,'hash-object',str(raw_path))
    if expected!=blob or actual!=blob:
        raise ValueError(f'Raw/source blob mismatch for {source_path}: ledger={blob}, source={expected}, raw={actual}')
    data=raw_path.read_bytes()
    return {'snapshot_id':snap,'dataset_id':dataset,'source_id':source,'acquired_at':git(repo,'show','-s','--format=%cI',commit),'publisher_revision':commit,'publisher_version':None,'sha256':hashlib.sha256(data).hexdigest(),'size_bytes':len(data),'artifact_ref':raw_path.relative_to(repo).as_posix(),'format':raw_path.suffix.lstrip('.') or 'other','retrieved_by':'centaurus-offline-os-lifecycle-normalizer','verification_state':'hash_verified','license_disposition':'review_required','completeness':'complete' if count is not None else 'partial','record_count':count,'measurement_method':'Raw byte length/SHA-256 plus exact source Git blob identity verification.','notes':note}
def stable_date(x):
    from datetime import date
    if not isinstance(x,str):
        return False
    try:
        return date.fromisoformat(x).isoformat()==x
    except ValueError:
        return False
def lifecycle_status_at(record,as_of):
    from datetime import date
    if not stable_date(as_of):
        return 'needs_review'
    now=date.fromisoformat(as_of)
    standard=record.get('standard_support') or {}
    extended=record.get('extended_support') or {}
    def dates(section):
        vals=[]
        if stable_date(section.get('end_date')):
            vals.append(date.fromisoformat(section['end_date']))
        vals += [date.fromisoformat(x['date']) for x in section.get('reported_end_dates',[]) if isinstance(x,dict) and stable_date(x.get('date'))]
        return sorted(set(vals))
    std=dates(standard)
    if not std:
        return 'needs_review'
    if now<=std[0]:
        return 'mainstream_support'
    if now<=std[-1]:
        return 'needs_review'
    if extended.get('status')=='not_offered':
        return 'end_of_support'
    if extended.get('status') not in {'scheduled','available'}:
        return 'needs_review'
    ext=dates(extended)
    start=extended.get('start_date')
    if not ext:
        return 'needs_review'
    if not stable_date(start):
        return 'needs_review' if now<=ext[-1] else 'end_of_support'
    if now<date.fromisoformat(str(start)):
        return 'needs_review'
    if now<=ext[0]:
        return 'extended_support'
    return 'needs_review' if now<=ext[-1] else 'end_of_support'
def find_lifecycle_record(records,binding):
    rid=binding.get('record_id')
    if rid is None:
        raise ValueError(f"No primary-source lifecycle record is asserted for {binding.get('key')}")
    found=[x for x in records if x.get('id')==rid]
    if len(found)!=1:
        raise ValueError(f"Expected exactly one lifecycle record for {binding.get('key')}; found {len(found)}")
    return found[0]
def build_metrics(cache,records,evidence,matrix,source_id,dataset_id,snapshot_id):
    bindings=[{'key':k,'record_id':rid,'family':fam,'version':ver,'claim':claim,'match':match,'context':context} for k,rid,fam,ver,claim,match,context in CPE]
    expected=set(FAMILY)|{x['key'] for x in bindings}
    if set(cache)!=expected:
        missing=sorted(key for key in expected-set(cache) if key is not None)
        extra=sorted(key for key in set(cache)-expected if key is not None)
        raise ValueError(f'NVD cache keys mismatch: missing={missing}, extra={extra}')
    out=[]
    def add(scope,family,key,count,claim,lr=None,cpe=None,match='family_level_only',context=''):
        if claim not in evidence or claim not in matrix:
            raise ValueError(f'missing measured claim/corroboration {claim}')
        ev=evidence[claim]
        measured=str(ev.get('retrieval_date') or '')
        if ev.get('state')!='MEASURED' or not stable_date(measured):
            raise ValueError(f'{claim} is not a dated MEASURED claim')
        out.append({'metric_id':sid('VM',key),'scope':scope,'family':family,'lifecycle_record_id':lr,'cpe_name':cpe,'query_method':'NVD CVE API 2.0 keywordSearch totalResults' if scope=='family_keyword_search' else 'NVD CVE API 2.0 cpeName totalResults; CPE discovered in NVD CPE Dictionary 2.0','query_key':key,'count':int(count),'measured_at':measured,'source_id':source_id,'dataset_id':dataset_id,'snapshot_id':snapshot_id,'evidence_claim_ids':[claim],'review_state':'MEASURED','asset_applicability':'UNKNOWN','lifecycle_match_state':match,'lifecycle_context':context,'limitation':'Dated NVD query count only. CPE resolution does not establish installed product/version; cross-version counts may overlap and must not be summed as unique CVEs; no asset applicability or live exposure is inferred.'})
    for key,family in FAMILY.items():
        add('family_keyword_search',family,key,cache[key],'CL-NVD-ICS-RTOS-EOL-CVE-INTERSECTION',context='Family keyword-search result; no individual product/version is established.')
    by_id={x['id']:x for x in records}
    for b in bindings:
        if b['key'] is None:
            raise ValueError('CPE binding has no key')
        rid=b['record_id']
        lr=None
        if rid is not None:
            if rid not in by_id:
                raise ValueError(f"CPE binding did not resolve exact lifecycle id {rid}")
            lr=sid('LR',rid)
        add('exact_version_cpe',b['family'],b['key'],cache[b['key']],b['claim'],lr,b['key'].removeprefix('cpe:'),b['match'],b['context'])
    return sorted(out,key=lambda x:x['metric_id'])
def build_nvd_metrics(cache,records,evidence,matrix,source_id,dataset_id,snapshot_id):
    return build_metrics(cache,records,evidence,matrix,source_id,dataset_id,snapshot_id)
def jsonl(path,records): path.write_text(''.join(json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':'))+'\n' for x in records),encoding='utf-8')
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo',type=Path,default=ROOT)
    ap.add_argument('--output',type=Path,default=OUT)
    ap.add_argument('--check-only',action='store_true')
    ap.add_argument('--force',action='store_true')
    args=ap.parse_args()
    repo=args.repo.resolve()
    output=args.output if args.output.is_absolute() else repo/args.output
    ledger=json.loads((repo/LEDGER.relative_to(ROOT)).read_text())
    commit=ledger['source_checkpoints']['andromeda-evolution']['commit']
    tree=ledger['source_checkpoints']['andromeda-evolution']['tree']
    imported=ledger['imported_files']
    if git(repo,'rev-parse',f'{commit}^{{tree}}')!=tree:
        raise ValueError('Ledger Evolution source tree SHA mismatch')
    cat=yaml.safe_load((repo/CAT.relative_to(ROOT)).read_text())
    rows=read_jsonl(repo/EVID.relative_to(ROOT))
    matrix=yaml.safe_load((repo/MATRIX.relative_to(ROOT)).read_text())
    ev={x['claim_id']:x for x in rows}
    mx={x['claim_id']:x for x in matrix['records']}
    native={x['id']:x for x in cat['sources']}
    if len(native)!=len(cat['sources']) or len(ev)!=len(rows) or len(mx)!=len(matrix['records']):
        raise ValueError('Duplicate source/dataset/claim identities')
    sources={}
    datasets={}
    snaps=[]
    lifecycle=[]
    coverages=[]
    manifests={}
    batch_report=[]
    all_ids=set()
    def register(srcpath,rawpath,blob,ds,src,snap,count,note):
        x=snapshot(repo,commit,srcpath,rawpath,blob,ds,src,snap,count,note)
        snaps.append(x)
        manifests[x['artifact_ref']]={'sha256':x['sha256'],'git_blob_sha':blob,'size_bytes':x['size_bytes'],'source_path':srcpath}
    for nid,rel,covrel in BATCHES:
        nd=native.get(nid)
        if not nd:
            raise ValueError(f'Missing catalogue entry {nid}')
        src=source_obj(nd)
        sources[src['source_id']]=src
        ds=sid('DS',nid,104)
        sr=sid('SS',nid+'-RECORDS')
        sc=sid('SS',nid+'-COVERAGE')
        rsrc=f'knowledge/os_lifecycle/{Path(rel).name}'
        csrc=f'knowledge/os_lifecycle/{Path(covrel).name}'
        rp=repo/'intelligence-corpus/raw/andromeda-evolution'/rel
        cp=repo/'intelligence-corpus/raw/andromeda-evolution'/covrel
        rr=[x for x in imported if x['source_branch']=='andromeda-evolution' and x['source_path']==rsrc]
        cr=[x for x in imported if x['source_branch']=='andromeda-evolution' and x['source_path']==csrc]
        if not rr or not cr:
            raise ValueError(f'Lifecycle inputs absent from ledger: {nid}')
        rb=git(repo,'rev-parse',f'{commit}:{rsrc}')
        cb=git(repo,'rev-parse',f'{commit}:{csrc}')
        if rr[-1]['source_blob_sha']!=rb or cr[-1]['source_blob_sha']!=cb:
            raise ValueError(f'Lifecycle ledger/source blob mismatch: {nid}')
        y=read_yaml(rp)
        cov=read_yaml(cp)
        records=y.get('records')
        covered=cov.get('covered_records')
        if y.get('schema_version')!='cds.os-lifecycle/1' or cov.get('schema_version')!='cds.os-lifecycle-coverage/1' or cov.get('exhaustive_claim') is not False:
            raise ValueError(f'Invalid lifecycle metadata: {nid}')
        if not isinstance(records,list) or not isinstance(covered,list) or y.get('reviewed_at')!=cov.get('reviewed_at') or cov.get('record_file')!=Path(rel).name:
            raise ValueError(f'Lifecycle coverage metadata mismatch: {nid}')
        register(rsrc,rp,rb,ds,src['source_id'],sr,len(records),str(cov.get('coverage_statement') or ''))
        register(csrc,cp,cb,ds,src['source_id'],sc,len(covered),'Coverage snapshot; exhaustive_claim remains false.')
        covered_by_id={x.get('record_id'):x for x in covered}
        if len(covered_by_id)!=len(covered) or set(covered_by_id)!={x.get('id') for x in records}:
            raise ValueError(f'Coverage must reference each {nid} record exactly once')
        refs=sorted(set(map(str,nd.get('evidence_refs') or [])))
        if set(refs)-set(ev) or set(refs)-set(mx):
            raise ValueError(f'Dataset evidence references unresolved for {nid}')
        disp=license_state(nd)
        prov=nd.get('provenance') or {}
        datasets[ds]={'dataset_id':ds,'source_id':src['source_id'],'native_dataset_id':nid,'name':str(nd.get('name') or nid),'description':str(nd.get('limitations') or 'Source-native lifecycle data and declared limitations.'),'native_format':'yaml','dataset_version':str(prov.get('artifact_version') or nd.get('catalogue_added_at') or '') or None,'publisher_revision':str(prov.get('source_revision') or '') or None,'domain_scopes':sorted({str(x).lower().replace('-','_') for x in nd.get('domains',[])}) or ['os_lifecycle'],'canonical_uri':str(nd.get('canonical_url') or prov.get('canonical_origin')),'license_disposition':disp,'expected_cadence':str(nd.get('cadence') or '') or None,'record_count':len(records),'count_method':str((nd.get('volume') or {}).get('method') or 'Parsed YAML row count.'),'status':'review_required' if disp in {'review_required','restricted','prohibited'} else 'measured','snapshot_ids':[sr,sc],'notes':json.dumps({'native_evidence_refs':refs,'native_licensing':nd.get('licensing'),'native_quality':nd.get('quality'),'safety_class':nd.get('safety_class')},ensure_ascii=False,sort_keys=True)}
        covid=sid('COV',nid,100)
        coverages.append({'coverage_id':covid,'native_dataset_id':nid,'source_id':src['source_id'],'dataset_id':ds,'snapshot_id':sc,'reviewed_at':cov['reviewed_at'],'exhaustive_claim':False,'coverage_statement':str(cov.get('coverage_statement') or ''),'covered_records':covered,'not_yet_represented':list(cov.get('not_yet_represented') or []),'review_state':'REVIEW_REQUIRED'})
        for r in records:
            derived=lifecycle_status_at(r,y['reviewed_at'])
            if derived!=r.get('lifecycle_status_at_review'):
                raise ValueError(f"Lifecycle status mismatch for {r.get('id')}: stored={r.get('lifecycle_status_at_review')}, derived={derived}")
            rid=str(r['id'])
            if rid in all_ids:
                raise ValueError(f'Duplicate lifecycle record ID: {rid}')
            all_ids.add(rid)
            ind=r.get('independent_assessments') or {}
            if any(ind.get(k)!='UNKNOWN' for k in ('installed_host_fact','vulnerability_applicability','exploitation_status','repository_tested_platform_support','package_set')):
                raise ValueError(f'Independent assessment must remain UNKNOWN: {rid}')
            lifecycle.append({'lifecycle_record_id':sid('LR',rid),'native_record_id':rid,'source_id':src['source_id'],'dataset_id':ds,'snapshot_id':sr,'coverage_snapshot_id':sc,'product':r['product'],'lifecycle_policy':r['lifecycle_policy'],'lifecycle_status_at_review':r['lifecycle_status_at_review'],'status_semantic_type':'UNKNOWN' if r['lifecycle_status_at_review'] in {'unknown','needs_review'} else 'DERIVED','reviewed_at':r['reviewed_at'],'standard_support':r['standard_support'],'extended_support':r['extended_support'],'source_evidence':r['source_evidence'],'independent_assessments':ind,'caveats':r['caveats'],'coverage_id':covid,'coverage_item_status':str(covered_by_id[rid].get('status') or 'documented'),'dataset_evidence_claim_ids':refs,'dataset_claim_scope':'dataset_level_only; not asserted independently by each release row','review_state':'REVIEW_REQUIRED','provenance':{'source_branch':'andromeda-evolution','source_commit':commit,'source_tree':tree,'source_path':rsrc,'source_blob_sha':rb,'coverage_source_path':csrc,'coverage_source_blob_sha':cb,'normalizer_version':'1.0.0'},'limitations':{'coverage_statement':str(cov.get('coverage_statement') or ''),'coverage_exhaustive_claim':False,'not_yet_represented':list(cov.get('not_yet_represented') or []),'installed_host_fact':'UNKNOWN','vulnerability_applicability':'UNKNOWN','exploitation_status':'UNKNOWN'}})
        batch_report.append({'dataset':nid,'records':len(records),'covered':len(covered),'exhaustive_claim':False,'states':dict(Counter(x['lifecycle_status_at_review'] for x in records))})
    for nid in ('NVD-CVE-API','NVD-CPE-DICTIONARY'):
        nd=native.get(nid)
        if not nd:
            raise ValueError(f'Missing NVD catalogue entry {nid}')
        s=source_obj(nd)
        sources[s['source_id']]=s
    nvd=sources[sid('SRC','OS-LIFECYCLE-NVD-CVE-API',84)]
    cpes=sources[sid('SRC','OS-LIFECYCLE-NVD-CPE-DICTIONARY',84)]
    cache_src='scripts/nvd_eol_cve_cache.json'
    cache_path=repo/'intelligence-corpus/raw/andromeda-evolution/scripts/nvd_eol_cve_cache.json'
    crows=[x for x in imported if x['source_branch']=='andromeda-evolution' and x['source_path']==cache_src]
    if not crows or crows[-1]['source_blob_sha']!=git(repo,'rev-parse',f'{commit}:{cache_src}'):
        raise ValueError('NVD cache missing or ledger/source mismatch')
    cache=json.loads(cache_path.read_text())
    ndsid=sid('DS','NVD-EOL-CVE-QUERY-CACHE',104)
    nsid=sid('SS','NVD-EOL-CVE-QUERY-CACHE-BLOCK20')
    nb=git(repo,'rev-parse',f'{commit}:{cache_src}')
    register(cache_src,cache_path,nb,ndsid,nvd['source_id'],nsid,len(cache),'Immutable NVD query cache; family and exact-CPE scopes remain distinct.')
    datasets[ndsid]={'dataset_id':ndsid,'source_id':nvd['source_id'],'native_dataset_id':'NVD-EOL-CVE-QUERY-CACHE-BLOCK20','name':'NVD EOL × CVE family and exact-CPE measurement cache','description':'Dated NVD CVE API 2.0 keywordSearch and cpeName totalResults.','native_format':'json','dataset_version':REVIEW_DATE,'publisher_revision':commit,'domain_scopes':['os_lifecycle','ot_ics','vulnerability_intelligence'],'canonical_uri':'https://services.nvd.nist.gov/rest/json/cves/2.0','license_disposition':'review_required','expected_cadence':'ad_hoc_measurement_cache','record_count':len(cache),'count_method':'Exact JSON key count in source cache.','status':'review_required','snapshot_ids':[nsid],'notes':'Counts are measured metadata only; no deployed asset is matched.'}
    lifecycle_raw=[x for b in BATCHES for x in read_yaml(repo/'intelligence-corpus/raw/andromeda-evolution'/b[1])['records']]
    metrics=build_metrics(cache,lifecycle_raw,ev,mx,nvd['source_id'],ndsid,nsid)
    for m in metrics:
        m['cpe_dictionary_source_id']=cpes['source_id'] if m['scope']=='exact_version_cpe' else None
    srcs=sorted(sources.values(),key=lambda x:x['source_id'])
    dss=sorted(datasets.values(),key=lambda x:x['dataset_id'])
    snaps.sort(key=lambda x:x['snapshot_id'])
    lifecycle.sort(key=lambda x:x['native_record_id'])
    coverages.sort(key=lambda x:x['coverage_id'])
    validators={k:schema(repo,v) for k,v in {'sources':'source.schema.json','datasets':'dataset.schema.json','snapshots':'snapshot.schema.json','lifecycle':'os-lifecycle-record.schema.json','coverage':'os-lifecycle-coverage.schema.json','metrics':'os-lifecycle-vulnerability-metric.schema.json'}.items()}
    for label,records,k in [('sources',srcs,'sources'),('datasets',dss,'datasets'),('snapshots',snaps,'snapshots'),('lifecycle',lifecycle,'lifecycle'),('coverage',coverages,'coverage'),('nvd_metrics',metrics,'metrics')]:
        validate(records,validators[k],label)
    source_ids={x['source_id'] for x in srcs}
    dataset_ids={x['dataset_id'] for x in dss}
    snapshot_ids={x['snapshot_id'] for x in snaps}
    coverage_ids={x['coverage_id'] for x in coverages}
    lifecycle_ids={x['lifecycle_record_id'] for x in lifecycle}
    for d in dss:
        if d['source_id'] not in source_ids or not set(d.get('snapshot_ids',[]))<=snapshot_ids:
            raise ValueError(f'Dangling dataset ref: {d["dataset_id"]}')
    for r in lifecycle:
        if r['source_id'] not in source_ids or r['dataset_id'] not in dataset_ids or r['snapshot_id'] not in snapshot_ids or r['coverage_snapshot_id'] not in snapshot_ids or r['coverage_id'] not in coverage_ids:
            raise ValueError(f'Dangling lifecycle ref: {r["native_record_id"]}')
    for m in metrics:
        if m['source_id'] not in source_ids or m['dataset_id'] not in dataset_ids or m['snapshot_id'] not in snapshot_ids or (m['lifecycle_record_id'] and m['lifecycle_record_id'] not in lifecycle_ids) or (m['cpe_dictionary_source_id'] and m['cpe_dictionary_source_id'] not in source_ids):
            raise ValueError(f'Dangling NVD metric ref: {m["metric_id"]}')
    report={'normalizer':'centaurus-os-lifecycle','version':'1.0.0','source_commit':commit,'source_tree':tree,'inputs':manifests,'batches':batch_report,'counts':{'sources':len(srcs),'datasets':len(dss),'snapshots':len(snaps),'lifecycle_records':len(lifecycle),'coverage_records':len(coverages),'nvd_metrics':len(metrics),'family_keyword_metrics':4,'exact_version_cpe_metrics':14,'unlinked_vxworks_6x_cpe_metrics':5},'status_counts':dict(Counter(x['lifecycle_status_at_review'] for x in lifecycle)),'policies':{'unknown':'UNKNOWN/NEEDS_REVIEW retained; installed-host, vulnerability applicability and exploitation remain UNKNOWN','coverage':'all lifecycle coverage exhaustive_claim values are false','nvd':'2026-11-18 cache; family keyword and exact CPE counts are separate; exact CPE counts may overlap; no host matching','vxworks_6x':'five CPE counts have no primary-source lifecycle record; 6.9/6.9.1 secondary Legacy is not primary EOL proof; 6.8/6.6/6.4 status UNKNOWN','licensing':'REVIEW_REQUIRED retained; no automatic promotion'},'validation':'JSON Schema, referential integrity, lifecycle status derivation, and source blob identities checked','runtime_activation':False}
    if args.check_only:
        print(json.dumps(report,indent=2,ensure_ascii=False))
        return 0
    if output.exists() and not args.force:
        raise FileExistsError(f'{output} exists; use --force only after review')
    output.parent.mkdir(parents=True,exist_ok=True)
    stage=Path(tempfile.mkdtemp(prefix='.centaurus-lifecycle-',dir=output.parent))
    try:
        for name,items in [('sources.jsonl',srcs),('datasets.jsonl',dss),('snapshots.jsonl',snaps),('lifecycle_records.jsonl',lifecycle),('lifecycle_coverages.jsonl',coverages),('nvd_metrics.jsonl',metrics)]:
            jsonl(stage/name,items)
        report['output_sha256']={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(stage.iterdir())}
        (stage/'normalization-report.json').write_text(json.dumps(report,indent=2,ensure_ascii=False,sort_keys=True)+'\n')
        if output.exists():
            shutil.rmtree(output)
        stage.replace(output)
    except Exception:
        shutil.rmtree(stage,ignore_errors=True)
        raise
    print(json.dumps(report,indent=2,ensure_ascii=False))
    print(f'Normalized OS lifecycle pack written to {output}')
    return 0
if __name__=='__main__':
    try:
        raise SystemExit(main())
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,yaml.YAMLError) as exc:
        print(f'Centaurus OS lifecycle normalization failed: {exc}',file=sys.stderr)
        raise SystemExit(2) from exc
