#!/usr/bin/env python3
"""Phase 2 TPRM source-document extraction and evaluation.

Inputs are contract Markdown, SOC summary Markdown, questionnaire/SLA/incident JSON.
No vendor profile or ground truth is used in extraction. Evaluate separately.
Default engine is a transparent rule baseline, NOT an LLM. Optional live OpenAI
API mode requires OPENAI_API_KEY, internet, and model access; not run offline.
"""
import argparse
import csv
import json
import os
import re
import urllib.request
from pathlib import Path
from typing import Literal
from pydantic import BaseModel, Field, ConfigDict

ALL_TAGS = {
    'SUBOUTSOURCING_NOTICE':['DORA_ART30','EBA_OUTSOURCING','UK_PRA_SS2_21'],
    'AUDIT_RIGHTS':['DORA_ART30','EBA_OUTSOURCING','US_INTERAGENCY_TPRM_2023'],
    'EXIT_ASSISTANCE':['DORA_ART30','EBA_OUTSOURCING','UK_PRA_SS2_21'],
    'INCIDENT_NOTICE':['DORA_ART30','UK_FCA_SYSC','US_INTERAGENCY_TPRM_2023'],
    'LOCATION_CONTROL':['DORA_ART30','EBA_OUTSOURCING','UK_PRA_SS2_21'],
    'FLOWDOWN':['DORA_ART30','EBA_OUTSOURCING','US_INTERAGENCY_TPRM_2023'],
    'RECOVERY_OBJECTIVES':['DORA_ART30','UK_PRA_SS1_21','US_INTERAGENCY_TPRM_2023'],
    'CONTROL_ASSURANCE':['DORA_ART28','EBA_OUTSOURCING','US_INTERAGENCY_TPRM_2023'],
    'SERVICE_MONITORING':['DORA_ART30','EBA_OUTSOURCING','UK_FCA_SYSC'],
    'DATA_RETURN':['DORA_ART30','UK_FCA_SYSC','UK_PRA_SS2_21'],
    'CONCENTRATION_DISCLOSURE':['DORA_ART28','EBA_OUTSOURCING','US_INTERAGENCY_TPRM_2023'],
    'PEN_TEST_EVIDENCE':['DORA_ART30','US_INTERAGENCY_TPRM_2023','UK_FCA_SYSC'],
}
# Patterns match documentary claims, never scenario labels / ground-truth fields.
SIGNALS = [
 ('SUBOUTSOURCING_NOTICE',r'subcontractors without advance notice'),
 ('AUDIT_RIGHTS',r'on-site inspection and access .* are excluded'),
 ('EXIT_ASSISTANCE',r'transition assistance, portability tests.*outside the scope'),
 ('INCIDENT_NOTICE',r'five business days after internal confirmation'),
 ('LOCATION_CONTROL',r'any jurisdiction.*without disclosing the particular locations'),
 ('FLOWDOWN',r'does not warrant that security, audit or continuity duties are passed down'),
 ('RECOVERY_OBJECTIVES',r'72 hours.*24 hours.*not routinely exercised'),
 ('CONTROL_ASSURANCE',r'self-attestation in place of independent control assurance'),
 ('SERVICE_MONITORING',r'uptime is measured at the provider.s discretion'),
 ('DATA_RETURN',r'retain copies .* indefinitely'),
 ('CONCENTRATION_DISCLOSURE',r'not obliged to disclose shared infrastructure dependencies'),
 ('PEN_TEST_EVIDENCE',r'security testing results and material findings may be withheld'),
]

class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')

class EvidenceRef(StrictModel):
    document_path: str
    section: str
    excerpt: str = Field(min_length=10, max_length=3000)

class Finding(StrictModel):
    vendor_id: str
    issue_code: str
    control_domain: str
    explanation: str
    evidence: EvidenceRef
    candidate_frameworks: list[str]
    confidence: float = Field(ge=0, le=1)
    extraction_method: Literal['rules','llm']
    review_status: Literal['Requires human review'] = 'Requires human review'

class Contradiction(StrictModel):
    vendor_id: str
    attribute: str
    first_value: str
    second_value: str
    first_evidence: EvidenceRef
    second_evidence: EvidenceRef
    severity: Literal['Needs reconciliation'] = 'Needs reconciliation'

class ExtractedAttributes(StrictModel):
    vendor_id: str
    vendor_name: str
    contract_id: str
    service_category: str
    criticality_classification: str
    data_classification: str
    geographies: list[str]
    subcontractor_ids: list[str]
    sla_availability_target_pct: float = Field(ge=0,le=100)
    sla_availability_observed_pct: float = Field(ge=0,le=100)
    p1_response_target_minutes: int = Field(ge=0)
    p1_response_observed_minutes: int = Field(ge=0)
    rto_hours: float = Field(ge=0)
    rpo_hours: float = Field(ge=0)
    mfa_soc_pct: float = Field(ge=0,le=100)
    mfa_questionnaire_pct: float = Field(ge=0,le=100)
    patch_observed_days: int = Field(ge=0)
    encryption_self_reported: str
    incident_count: int = Field(ge=0)

class Result(StrictModel):
    vendor_id: str
    attributes: ExtractedAttributes
    findings: list[Finding]
    contradictions: list[Contradiction]
    additional_observations: list[str]
    inputs: dict[str,str]

def line(text, label):
    m = re.search(r'^'+re.escape(label)+r':\s*(.*?)\s*$', text, flags=re.M)
    if not m: raise ValueError('Missing contract field: '+label)
    return m.group(1).strip().removesuffix('  ')

def parse_clauses(text):
    matches=list(re.finditer(r'^### (C\d{2}|R\d{2})\s*$',text,re.M))
    return {m.group(1): text[m.end():matches[i+1].start() if i+1<len(matches) else text.find('## Schedules',m.end())].strip()
            for i,m in enumerate(matches)}

def docpath(contract_text, label):
    m=re.search(r'^- '+re.escape(label)+r': `([^`]+)`',contract_text,re.M)
    if not m: raise ValueError('Missing evidence path '+label)
    return m.group(1)

def load_evidence(root, citation_path):
    p=(root/citation_path).resolve()
    if not p.is_relative_to(root.resolve()): raise ValueError('Evidence file escapes input root')
    return p.read_text(encoding='utf-8')

def parsed_vendor(root, contract_file, engine, model):
    text=contract_file.read_text(encoding='utf-8')
    vendor_id=line(text,'Provider ID')
    contract_id=line(text,'Agreement ID')
    paths={'contract':str(contract_file.relative_to(root)),
           'soc2':docpath(text,'Illustrative SOC 2 evidence summary'),
           'questionnaire':docpath(text,'Security questionnaire'),
           'sla':docpath(text,'SLA'),
           'incidents':docpath(text,'Incident record')}
    soc=load_evidence(root,paths['soc2'])
    q=json.loads(load_evidence(root,paths['questionnaire']))
    sla=json.loads(load_evidence(root,paths['sla']))
    history=json.loads(load_evidence(root,paths['incidents']))
    if any(o['vendor_id']!=vendor_id for o in [q,sla,history]): raise ValueError('Cross-vendor evidence mismatch')
    answers={r['question_id']:r['answer'] for r in q['responses']}
    mfa_soc=re.search(r'MFA coverage was recorded as (\d+)%',soc)
    patch_soc=re.search(r'(?:remediation age|remediation time(?: was)?) (\d+) days',soc)
    if not mfa_soc or not patch_soc: raise ValueError('Missing SOC evidence metrics '+vendor_id)
    q_mfa=re.search(r'(\d+(?:\.\d+)?)%', answers['Q-MFA-01'])
    if not q_mfa: raise ValueError('Missing questionnaire MFA '+vendor_id)
    a=ExtractedAttributes(
      vendor_id=vendor_id,vendor_name=line(text,'Provider'),contract_id=contract_id,
      service_category=re.search(r'Service scope: ([^.]+)\.',text).group(1).strip(),
      criticality_classification=line(text,'Criticality assessment'),
      data_classification=re.search(r'Data classification: ([^.]+)\.',text).group(1),
      geographies=[x.strip() for x in re.search(r'Primary service locations: ([^.]+)\.',text).group(1).split(',')],
      subcontractor_ids=[x.strip() for x in line(text,'Material subcontractor identifiers').split(',')],
      sla_availability_target_pct=sla['availability_target_pct'],
      sla_availability_observed_pct=sla['observed_availability_pct'],
      p1_response_target_minutes=sla['p1_response_target_minutes'],
      p1_response_observed_minutes=sla['observed_p1_response_minutes'],
      rto_hours=sla['recovery_time_objective_hours'],rpo_hours=sla['recovery_point_objective_hours'],
      mfa_soc_pct=float(mfa_soc.group(1)),mfa_questionnaire_pct=float(q_mfa.group(1)),
      patch_observed_days=int(patch_soc.group(1)),encryption_self_reported=answers['Q-ENC-02'],
      incident_count=len(history['incidents']))
    clauses=parse_clauses(text)
    if engine=='rules':
        found=[]
        for clause_id,content in clauses.items():
            for issue,pattern in SIGNALS:
                if re.search(pattern,content,flags=re.I|re.S):
                    found.append(Finding(vendor_id=vendor_id,issue_code=issue,
                        control_domain=issue.replace('_',' ').title(),
                        explanation='Potential contractual gap: '+issue.replace('_',' ').lower()+'. Confirm applicability, compensating terms and service criticality.',
                        evidence=EvidenceRef(document_path=paths['contract'],section=clause_id,excerpt=content[:900]),
                        candidate_frameworks=ALL_TAGS[issue],confidence=0.90,extraction_method='rules'))
    else:
        found=llm_findings(vendor_id,paths['contract'],clauses,model)
    contradictions=[]
    if a.mfa_soc_pct!=a.mfa_questionnaire_pct:
        soc_section='SOC2-SEC-01'
        soc_excerpt=re.search(r'## SOC2-SEC-01 Logical access\n(.*)',soc).group(1)
        contradictions.append(Contradiction(vendor_id=vendor_id,attribute='privileged_MFA_coverage_pct',
          first_value=str(a.mfa_soc_pct),second_value=str(a.mfa_questionnaire_pct),
          first_evidence=EvidenceRef(document_path=paths['soc2'],section=soc_section,excerpt=soc_excerpt),
          second_evidence=EvidenceRef(document_path=paths['questionnaire'],section='Q-MFA-01',excerpt='What percentage of privileged identities use MFA? '+answers['Q-MFA-01'])))
    observations=[]
    if a.sla_availability_observed_pct<a.sla_availability_target_pct: observations.append('Observed availability below contractual target; investigate measurement and impact.')
    if a.p1_response_observed_minutes>a.p1_response_target_minutes: observations.append('Observed priority-one response above target; review measurement period and exceptions.')
    if a.mfa_soc_pct<100: observations.append('SOC sample reports incomplete privileged MFA coverage; assess scope and severity.')
    if a.patch_observed_days>30: observations.append('SOC sample observes high-severity remediation older than 30 days; benchmark against internal policy, not a universal legal deadline.')
    return Result(vendor_id=vendor_id,attributes=a,findings=found,contradictions=contradictions,
                  additional_observations=observations,inputs=paths)

def llm_findings(vendor_id,path,clauses,model):
    key=os.getenv('OPENAI_API_KEY')
    if not key: raise RuntimeError('OPENAI_API_KEY missing. Use --engine rules for reproducible offline baseline.')
    prompt={
      'instructions': 'Assess these fictional banking services contractual clauses independently. Find material contractual weaknesses, including missing/limited rights. Return only JSON object {"findings":[{"issue_code": one of available issue codes, "clause_id": exact supplied id, "explanation": concise rationale, "confidence": number 0..1}]}. Do not use outside answer keys. Do not report unsupported findings. Each finding must cite the exact clause. Candidate tags are assigned downstream; claims require human review.',
      'available_issue_codes':list(ALL_TAGS), 'vendor_id':vendor_id,
      'clauses':clauses}
    data={'model':model,'temperature':0,'response_format':{'type':'json_object'},'messages':[
      {'role':'system','content':'You are a cautious contract evidence extraction assistant. Only return valid JSON. Do not infer legal breach.'},
      {'role':'user','content':json.dumps(prompt)}]}
    req=urllib.request.Request('https://api.openai.com/v1/chat/completions',data=json.dumps(data).encode(),
        headers={'Authorization':'Bearer '+key,'Content-Type':'application/json'},method='POST')
    with urllib.request.urlopen(req,timeout=120) as response: raw=json.load(response)
    parsed=json.loads(raw['choices'][0]['message']['content'])
    findings=[];seen=set()
    for obj in parsed['findings']:
        issue=obj['issue_code'];cid=obj['clause_id'];pair=(issue,cid)
        if issue not in ALL_TAGS or cid not in clauses or pair in seen: continue
        seen.add(pair)
        findings.append(Finding(vendor_id=vendor_id,issue_code=issue,control_domain=issue.replace('_',' ').title(),
           explanation=obj['explanation'],evidence=EvidenceRef(document_path=path,section=cid,excerpt=clauses[cid][:900]),
           candidate_frameworks=ALL_TAGS[issue],confidence=obj['confidence'],extraction_method='llm'))
    return findings

def process(root,out,engine='rules',model='gpt-4.1-mini'):
    root=root.resolve();out.mkdir(parents=True,exist_ok=True)
    contracts=sorted((root/'contracts').glob('*.md'))
    if not contracts: raise ValueError('No contracts found under '+str(root/'contracts'))
    results=[parsed_vendor(root,f,engine,model) for f in contracts]
    with (out/'extracted_records.jsonl').open('w',encoding='utf-8') as f:
        for record in results: f.write(record.model_dump_json()+'\n')
    findings=[f.model_dump() for r in results for f in r.findings]
    contradictions=[c.model_dump() for r in results for c in r.contradictions]
    (out/'findings.json').write_text(json.dumps(findings,indent=2)+'\n')
    (out/'contradictions.json').write_text(json.dumps(contradictions,indent=2)+'\n')
    with (out/'findings.csv').open('w',newline='',encoding='utf-8') as f:
        cols=['vendor_id','issue_code','clause_id','document_path','excerpt','confidence','framework_candidates','review_status']
        w=csv.DictWriter(f,fieldnames=cols);w.writeheader()
        for r in findings:
            w.writerow(dict(vendor_id=r['vendor_id'],issue_code=r['issue_code'],clause_id=r['evidence']['section'],
                            document_path=r['evidence']['document_path'],excerpt=r['evidence']['excerpt'],
                            confidence=r['confidence'],framework_candidates=';'.join(r['candidate_frameworks']),
                            review_status=r['review_status']))
    summary={'engine':engine,'contracts_processed':len(results),'findings':len(findings),
             'contradictions':len(contradictions),'observations':sum(len(r.additional_observations) for r in results),
             'pydantic_validated':True,'ground_truth_used_during_extraction':False}
    (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    return summary

def evaluate(output, truth_file):
    # EVALUATION ONLY. Invoked after extraction outputs are persisted.
    truth=json.loads(truth_file.read_text())
    with (output/'findings.json').open() as f: predicted=json.load(f)
    gold={(entry['vendor_id'],x['scenario_id'],x['contract_clause_id']) for entry in truth for x in entry['expected_findings']}
    pred={(x['vendor_id'],x['issue_code'],x['evidence']['section']) for x in predicted}
    tp=gold & pred
    false_positives=pred-gold
    missed=gold-pred
    precision=len(tp)/len(pred) if pred else 0.0
    recall=len(tp)/len(gold) if gold else 0.0
    metrics={'match_definition':'vendor_id + scenario/issue_code + clause_id',
             'true_positives':len(tp),'false_positives':len(false_positives),'false_negatives':len(missed),
             'precision':round(precision,4),'recall':round(recall,4),
             'f1':round(2*precision*recall/(precision+recall),4) if precision+recall else 0.0,
             'false_positive_examples':sorted(map(list,false_positives))[:20],
             'missed_examples':sorted(map(list,missed))[:20],
             'caveat':'Scores are on templated synthetic documents. These results do not establish LLM accuracy or generalisation to real contracts.'}
    (output/'evaluation.json').write_text(json.dumps(metrics,indent=2)+'\n')
    return metrics

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input',required=True,type=Path)
    parser.add_argument('--output',required=True,type=Path)
    parser.add_argument('--engine',choices=['rules','llm'],default='rules')
    parser.add_argument('--model',default='gpt-4.1-mini')
    parser.add_argument('--evaluate',action='store_true')
    args=parser.parse_args()
    summary=process(args.input,args.output,args.engine,args.model)
    if args.evaluate:
        truth=args.input/'ground_truth'/'expected_findings.json'
        if not truth.is_file(): raise ValueError('Evaluation requested but truth labels unavailable')
        summary['evaluation']=evaluate(args.output,truth)
    print(json.dumps(summary,indent=2))
