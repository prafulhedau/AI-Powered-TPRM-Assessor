"""Security primitives for read-only, synthetic-only controlled pipeline execution.

This does not replace production SSO, KMS, data classification, DLP or approval.
"""
from __future__ import annotations
import hashlib
import hmac
import json
import re
from pathlib import Path
from pydantic import BaseModel, ConfigDict, Field, model_validator

ACCEPTED = {'.md','.json','.csv','.jsonl'}

class Strict(BaseModel): model_config=ConfigDict(extra='forbid')

class HardeningPolicy(Strict):
    deployment_mode: str='synthetic_pilot'
    synthetic_only: bool=True
    disable_external_llm: bool=True
    max_document_bytes: int=Field(default=10*1024*1024,ge=1,le=100*1024*1024)
    max_total_bytes: int=Field(default=250*1024*1024,ge=1)
    expected_contracts: int=Field(default=60,ge=1,le=500)
    max_files: int=Field(default=1000,ge=1,le=20000)
    @model_validator(mode='after')
    def validate_mode(self):
        if self.deployment_mode!='synthetic_pilot' or not self.synthetic_only or not self.disable_external_llm:
            raise ValueError('Real-data production mode is blocked until policy, security and regulatory readiness gates are implemented.')
        return self

def sha256(path:Path)->str:
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()

def ensure_safe_input(root:Path,policy:HardeningPolicy)->dict:
    """Validate an existing synthetic vendor corpus; never follow symlinks."""
    if root.is_symlink() or not root.is_dir():raise ValueError('Input root must be a material directory, not a symlink')
    original=root.absolute()
    paths=sorted(original.rglob('*'))
    if len(paths)>policy.max_files+100:raise ValueError('Input inventory exceeds configured limit')
    files=[];bytes_total=0
    for p in paths:
        if p.is_symlink():raise ValueError('Symlink rejected: '+str(p))
        if p.is_dir():continue
        if not p.is_file() or p.suffix.lower() not in ACCEPTED:
            raise ValueError('Unsupported input file type: '+str(p))
        size=p.stat().st_size
        if size>policy.max_document_bytes:raise ValueError('Oversized input: '+str(p))
        bytes_total+=size
        files.append({'path':str(p.relative_to(original)),'bytes':size,'sha256':sha256(p)})
    if len(files)>policy.max_files or bytes_total>policy.max_total_bytes:raise ValueError('Resource budget exceeded')
    meta=json.loads((original/'manifest.json').read_text(encoding='utf-8'))
    if meta.get('synthetic') is not True or meta.get('contract_count')!=policy.expected_contracts:
        raise ValueError('Synthetic corpus manifest or contract count invalid')
    contracts=sorted((original/'contracts').glob('*.md'))
    if len(contracts)!=policy.expected_contracts:raise ValueError('Contract count disagrees with manifest')
    vendor_names=[]
    for p in contracts:
        text=p.read_text(encoding='utf-8')
        if 'FICTIONAL EXERCISE DATA. NOT SIGNED.' not in text:raise ValueError('Nonfictional/unsigned label missing: '+p.name)
        if not re.search(r'^Provider ID: VND-\d{3}',text,re.M):raise ValueError('Invalid vendor ID: '+p.name)
        match=re.search(r'^Provider: (.+?)\s*$',text,re.M)
        if not match:raise ValueError('Missing provider name')
        name=match.group(1).strip(); vendor_names.append(name)
        if '/' in name or '\\' in name:raise ValueError('Unexpected provider format')
    if len(set(vendor_names))!=len(vendor_names):raise ValueError('Vendor names must be unique')
    return {'source_root':str(original),'synthetic_only':True,'files':files,'file_count':len(files),
            'total_bytes':bytes_total,'contract_count':len(contracts),
            'inventory_sha256':hashlib.sha256(json.dumps(files,sort_keys=True).encode()).hexdigest()}

def sign_manifest(payload:dict,key:bytes|None)->dict:
    data=json.dumps(payload,sort_keys=True,separators=(',',':')).encode()
    result={'manifest':payload,'signature_algorithm':'HMAC-SHA256' if key else 'none (non-verifiable pilot output)',
            'signature':hmac.new(key,data,hashlib.sha256).hexdigest() if key else None}
    return result

def verify_manifest(signed:dict,key:bytes|None)->bool:
    if not key or signed.get('signature_algorithm')!='HMAC-SHA256':return False
    expected=sign_manifest(signed['manifest'],key)['signature']
    return hmac.compare_digest(expected,signed.get('signature',''))

READINESS_BLOCKERS=[
 ('B01','Regulatory locators have not been independently verified against current official provisions.'),
 ('B02','Legal entity, contract scope, materiality and jurisdiction applicability still unassessed.'),
 ('B03','Inherent, control and residual risk models use uncalibrated demonstration weights.'),
 ('B04','LLM extraction is not validated against blind, paraphrased real-world test cases.'),
 ('B05','SSO role approvals, segregation of duties and append-only sign-off workflow require institutional integration.'),
 ('B06','Infrastructure controls (private network, encryption keys, secrets vault, log retention and monitoring) require deployment validation.'),
 ('B07','Human sign-off, CAP closure, risk acceptance and regulatory reporting approval processes are not operational.'),
 ('B08','Security penetration test, disaster recovery test and data protection impact assessment must be completed.'),
 ('B09','Real vendor documents require privacy, OCR, DLP, retention, evidence integrity and applicable data-transfer controls.'),
]

def readiness_report():
    return {'synthetic_pilot_capable':True,'real_data_production_approved':False,
      'critical_blockers':[{'id':code,'description':reason,'status':'OPEN'} for code,reason in READINESS_BLOCKERS]}

def verify_release_snapshot(root:Path,key:bytes)->bool:
    """Validate signed manifest and every file referenced by its release inventory.
    Reject added/missing files in monitored output roots. Ground truth is not allowed.
    """
    if len(key)<32:raise ValueError('Release signature key missing or too short')
    root=root.resolve()
    manifest_path=root/'release_manifest.json'
    signed=json.loads(manifest_path.read_text(encoding='utf-8'))
    if not verify_manifest(signed,key):raise ValueError('Release manifest signature invalid or unsigned')
    declared={r['path']:r['sha256'] for r in signed['manifest']['generated_files']}
    if 'synthetic_tprm/ground_truth/expected_findings.json' in declared:raise ValueError('Ground truth must not be published in runtime snapshot')
    current={str(f.relative_to(root)):sha256(f) for f in root.rglob('*') if f.is_file() and f!=manifest_path}
    if set(current)!=set(declared):raise ValueError('Release file inventory differs from approved manifest')
    if current!=declared:raise ValueError('Release files changed after approval')
    return True
