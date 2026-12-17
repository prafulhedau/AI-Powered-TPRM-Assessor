#!/usr/bin/env python3
"""Evidence-led regulatory *candidate* mapping for synthetic TPRM findings.
No declaration of statutory breach. Regulatory locators must be verified by reviewer.
"""
import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

OFFICIAL_SOURCES = {
 'DORA': {'title':'Regulation (EU) 2022/2554 (DORA)', 'url':'https://eur-lex.europa.eu/eli/reg/2022/2554/oj', 'locators_verified':False},
 'EBA': {'title':'EBA Guidelines on outsourcing arrangements EBA/GL/2019/02','url':'https://www.eba.europa.eu/regulation-and-policy/internal-governance/guidelines-on-outsourcing-arrangements', 'locators_verified':False},
 'PRA_SS2_21': {'title':'PRA Supervisory Statement SS2/21: Outsourcing and third party risk management','url':'https://www.bankofengland.co.uk/prudential-regulation/publication/2021/march/outsourcing-and-third-party-risk-management-ss', 'locators_verified':False},
 'PRA_SS1_21': {'title':'PRA Supervisory Statement SS1/21: Operational resilience','url':'https://www.bankofengland.co.uk/prudential-regulation/publication/2021/march/operational-resilience-impact-tolerances-for-important-business-services-ss', 'locators_verified':False},
 'FCA_SYSC': {'title':'FCA Handbook SYSC: Senior Management Arrangements, Systems and Controls','url':'https://handbook.fca.org.uk/handbook/SYSC/', 'locators_verified':False},
 'US_INTERAGENCY': {'title':'2023 Interagency Guidance on Third-Party Relationships: Risk Management (FRB, FDIC and OCC)','url':'https://www.federalreserve.gov/newsevents/pressreleases/bcreg20230606a.htm', 'locators_verified':False},
}
# Document-level framework names and pinpoint locator granularity are deliberately different.
# DORA locators are article-level candidate anchors; other pinpoint references below are
# topic/section headings rather than fabricated paragraph IDs. Verify live text before use.
RULES = {
 'SUBOUTSOURCING_NOTICE': [('DORA','Art. 30(2), 30(3)','ICT contractual arrangements and subcontracting transparency'),('EBA','Section: Sub-outsourcing','Sub-outsourcing governance'),('PRA_SS2_21','Topic: Sub-outsourcing','Material subcontracting oversight')],
 'AUDIT_RIGHTS': [('DORA','Art. 30(3)','Access, inspection and audit for critical/important functions'),('EBA','Section: Access, information and audit rights','Access and audit arrangements'),('PRA_SS2_21','Topic: Access, audit and information rights','Supervisory and firm access rights'),('US_INTERAGENCY','Lifecycle: Contract negotiation','Audit, monitoring and access to information')],
 'EXIT_ASSISTANCE': [('DORA','Art. 28(8), 30(3)','Exit strategies and contractual support'),('EBA','Section: Exit strategies','Continuity and orderly exit'),('PRA_SS2_21','Topic: Business continuity and exit plans','Exit and substitutability'),('US_INTERAGENCY','Lifecycle: Termination','Transition planning')],
 'INCIDENT_NOTICE': [('DORA','Art. 30(2)','ICT incident assistance and notification arrangements'),('FCA_SYSC','Topic: Systems and controls / outsourcing','Incident oversight and escalation'),('US_INTERAGENCY','Lifecycle: Contract negotiation / ongoing monitoring','Incident escalation terms')],
 'LOCATION_CONTROL': [('DORA','Art. 30(2)','Location of services and data-processing/storage'),('EBA','Section: Contractual phase','Location and subcontracting transparency'),('PRA_SS2_21','Topic: Data security','Cross-border information and location governance')],
 'FLOWDOWN': [('DORA','Art. 30(2), 30(3)','Third-party contract chain and subcontracting oversight'),('EBA','Section: Sub-outsourcing','Control obligations through supply chain'),('PRA_SS2_21','Topic: Sub-outsourcing','Third-party chain governance')],
 'RECOVERY_OBJECTIVES': [('DORA','Art. 30(3)','Business continuity and ICT security measures'),('PRA_SS1_21','Topic: Impact tolerances / scenario testing','Important business services impact tolerances'),('PRA_SS2_21','Topic: Business continuity and exit plans','Resilience oversight'),('US_INTERAGENCY','Lifecycle: Ongoing monitoring','Continuity and incident management')],
 'CONTROL_ASSURANCE': [('DORA','Art. 28(4), 30(3)','Pre-contract risk evaluation and continuing assurance'),('EBA','Section: Monitoring and oversight','Risk oversight and evidence'),('PRA_SS2_21','Topic: Monitoring','Assurance and oversight'),('US_INTERAGENCY','Lifecycle: Ongoing monitoring','Independent review and monitoring')],
 'SERVICE_MONITORING': [('DORA','Art. 30(2), 30(3)','Service description and service level commitments'),('EBA','Section: Monitoring and oversight','Performance and service oversight'),('FCA_SYSC','Topic: Outsourcing','Ongoing service controls'),('US_INTERAGENCY','Lifecycle: Ongoing monitoring','Service performance monitoring')],
 'DATA_RETURN': [('DORA','Art. 30(2)','Data access, recovery and return arrangements'),('EBA','Section: Exit strategies','Data return and orderly exit'),('PRA_SS2_21','Topic: Data security / exit','Data retention and recovery')],
 'CONCENTRATION_DISCLOSURE': [('DORA','Art. 28(4)','ICT third-party concentration assessment'),('EBA','Section: Pre-outsourcing analysis','Concentration and substitutability'),('PRA_SS2_21','Topic: Concentration risk','Material dependency transparency'),('US_INTERAGENCY','Lifecycle: Risk assessment','Concentration risk')],
 'PEN_TEST_EVIDENCE': [('DORA','Art. 30(3)','Rights relating to ICT security and testing'),('PRA_SS2_21','Topic: Access, audit and information rights','Security assurance review'),('FCA_SYSC','Topic: Systems and controls','Security assurance oversight'),('US_INTERAGENCY','Lifecycle: Ongoing monitoring','Control testing assurance')],
}

RULES.update({
 'MFA_COVERAGE': [('DORA','Art. 9','ICT protection and prevention controls'),('FCA_SYSC','Topic: Systems and controls','Access control governance'),('US_INTERAGENCY','Lifecycle: Ongoing monitoring','Information security controls')],
 'PATCH_DELAY': [('DORA','Art. 9','ICT protection and prevention controls'),('PRA_SS2_21','Topic: Data security','Vulnerability and security oversight'),('US_INTERAGENCY','Lifecycle: Ongoing monitoring','Cybersecurity risk monitoring')],
 'SLA_AVAILABILITY': [('DORA','Art. 30(2), 30(3)','Service level commitments and monitoring'),('PRA_SS1_21','Topic: Impact tolerances / scenario testing','Service continuity and customer impact'),('US_INTERAGENCY','Lifecycle: Ongoing monitoring','Performance against agreed metrics')],
 'SLA_P1_RESPONSE': [('DORA','Art. 30(2), 30(3)','Incident support and service levels'),('PRA_SS2_21','Topic: Monitoring','Operational incident responsiveness'),('US_INTERAGENCY','Lifecycle: Ongoing monitoring','Response and escalation oversight')],
 'MFA_EVIDENCE_CONFLICT': [('DORA','Art. 28(4)','ICT third-party risk assessment and monitoring'),('EBA','Section: Monitoring and oversight','Reconcile contradictory assurance evidence'),('US_INTERAGENCY','Lifecycle: Ongoing monitoring','Reconcile inconsistent control information')],
})

def derived_cyber_findings(root,records_path):
    """Create review candidates from Phase 2 observations, without using labels.
    Only source-backed facts enter the regulatory mapping; a discrepancy is not
    itself a confirmed control failure.
    """
    from phase2_extract import Result
    results=[Result.model_validate_json(line) for line in records_path.read_text(encoding='utf-8').splitlines() if line.strip()]
    new=[]
    for r in results:
        a=r.attributes;sid=r.vendor_id
        soc_path=r.inputs['soc2'];soc=reads(root,soc_path)
        sla_path=r.inputs['sla'];sla=json.loads(reads(root,sla_path))
        def socfact(section,pattern):
            m=re.search(pattern,soc,re.M)
            if not m:raise ValueError(f'Cannot find SOC excerpt: {sid} {section}')
            return {'document_path':soc_path,'section':section,'excerpt':m.group(0)}
        def metric(code,key,value):
            # JSON key/value is an immutable evidence anchor for machine inputs.
            return {'document_path':sla_path,'section':key,'excerpt':f'{key}: {value}; document_id: {sla["document_id"]}'}
        def add(code,ev):new.append({'vendor_id':sid,'issue_code':code,'evidence':ev})
        if a.mfa_soc_pct<100:
            add('MFA_COVERAGE',socfact('SOC2-SEC-01',r'Logical access sample: MFA coverage was recorded as [^\n]+'))
        if a.patch_observed_days>30:
            add('PATCH_DELAY',socfact('SOC2-VULN-02',r'Vulnerability management sample: maximum observed high-severity remediation age [^\n]+'))
        if a.sla_availability_observed_pct<a.sla_availability_target_pct:
            add('SLA_AVAILABILITY',metric('SLA_AVAILABILITY','observed_availability_pct',sla['observed_availability_pct']))
        if a.p1_response_observed_minutes>a.p1_response_target_minutes:
            add('SLA_P1_RESPONSE',metric('SLA_P1_RESPONSE','observed_p1_response_minutes',sla['observed_p1_response_minutes']))
        for c in r.contradictions:
            add('MFA_EVIDENCE_CONFLICT',{'document_path':c.first_evidence.document_path,'section':c.first_evidence.section,'excerpt':c.first_evidence.excerpt})
    return new

class Strict(BaseModel):model_config=ConfigDict(extra='forbid')
class Context(Strict):
    """Explicit legal scope inputs. Unknowns stay unknown; they are not inferred from country."""
    bank_type: Literal['EU_financial_entity','UK_PRA_regulated','UK_FCA_regulated','US_bank','unspecified']='unspecified'
    applicable_frameworks: list[str]=Field(default_factory=list)
    service_designation: Literal['critical_or_important','important_business_service','other','unassessed']='unassessed'
    arrangement_is_outsourcing: bool|None=None
    applicability_approved_by: str|None=None
    policy_version: str='DEMO_REGMAP_V1'
    as_of: str='2026-01-01'
    @model_validator(mode='after')
    def validate_context(self):
        if any(k not in OFFICIAL_SOURCES for k in self.applicable_frameworks):raise ValueError('Unknown framework code')
        date.fromisoformat(self.as_of)
        if self.applicability_approved_by is not None and not self.applicability_approved_by.strip():raise ValueError('Blank reviewer')
        return self

class Citation(Strict):
    path: str
    section: str
    excerpt: str=Field(min_length=10)

class RegulatoryMapping(Strict):
    mapping_id: str
    vendor_id: str
    contract_id: str
    issue_code: str
    source_evidence: Citation
    framework_code: str
    framework_title: str
    provision_locator: str
    locator_granularity: Literal['article','thematic_section','lifecycle_section']
    relevance_rationale: str
    official_source_url: str
    regulation_text_verified: bool=False
    applicability_status: Literal['Scope not assessed','Candidate applicability - review required','Reviewer-approved scope']
    conclusion: Literal['Potential compliance gap - review required']='Potential compliance gap - review required'
    confirmed_breach: Literal[False]=False
    analyst_review_required: bool=True
    reviewer_notes: str=''

class FindingInput(Strict):
    vendor_id: str
    issue_code: str
    evidence: dict


def reads(root,relative):
    p=(root/relative).resolve()
    if not p.is_relative_to(root.resolve()):raise ValueError('Evidence reference outside data root')
    return p.read_text(encoding='utf-8')

def run(findings_file, root, out, context_file=None, records_file=None):
    context=Context.model_validate_json(context_file.read_text()) if context_file else Context()
    findings=json.loads(findings_file.read_text(encoding='utf-8'))
    if records_file is not None: findings += derived_cyber_findings(root,records_file)
    out.mkdir(parents=True,exist_ok=True)
    mapped=[];unmapped=[];unknown=[]
    for f in findings:
        k=f['issue_code'];vid=f['vendor_id'];e=f['evidence']
        if k not in RULES:
            unmapped.append({'vendor_id':vid,'issue_code':k,'reason':'No controlled mapping available'});continue
        excerpt=e['excerpt'];source=reads(root,e['document_path'])
        json_anchor=e['document_path'].endswith('.json') and e['section'] in json.loads(source) and str(json.loads(source)[e['section']]) in excerpt
        if excerpt not in source and not json_anchor:raise ValueError(f'Citation excerpt not present in source document: {vid} {k}')
        clause=e['section'];label=f'### {clause}\n'
        if e['document_path'].endswith('.md') and 'contracts/' in e['document_path'] and label not in source:raise ValueError(f'Clause section missing: {vid} {clause}')
        evidence=Citation(path=e['document_path'],section=clause,excerpt=excerpt)
        contract_id=re.search(r'CTR-\d{3}',e['document_path'])
        if contract_id is None:
            # evidence filenames for the synthetic generator use matching VND-xxx IDs
            idx=re.search(r'VND-(\d{3})',vid)
            if idx is None:raise ValueError('Cannot establish contract ID')
            contract_id_value='CTR-'+idx.group(1)
        else:contract_id_value=contract_id.group()
        if not context.applicable_frameworks:unknown.append(vid)
        for framework,locator,rationale in RULES[k]:
            if context.applicable_frameworks and framework not in context.applicable_frameworks:continue
            src=OFFICIAL_SOURCES[framework]
            if framework=='DORA':granularity='article'
            elif framework=='US_INTERAGENCY':granularity='lifecycle_section'
            else:granularity='thematic_section'
            if not context.applicable_frameworks: applicability='Scope not assessed'
            elif context.applicability_approved_by:applicability='Reviewer-approved scope'
            else:applicability='Candidate applicability - review required'
            obj=RegulatoryMapping(mapping_id=f'{vid}-{k}-{clause}-{framework}',vendor_id=vid,
              contract_id=contract_id_value,issue_code=k,source_evidence=evidence,
              framework_code=framework,framework_title=src['title'], provision_locator=locator,
              locator_granularity=granularity,relevance_rationale=rationale,
              official_source_url=src['url'],regulation_text_verified=src['locators_verified'],
              applicability_status=applicability)
            mapped.append(obj)
    records=[m.model_dump() for m in mapped]
    (out/'regulatory_mappings.json').write_text(json.dumps(records,indent=2)+'\n')
    (out/'unmapped_findings.json').write_text(json.dumps(unmapped,indent=2)+'\n')
    (out/'context_used.json').write_text(context.model_dump_json(indent=2)+'\n')
    with (out/'regulatory_mappings.csv').open('w',encoding='utf-8',newline='') as f:
        cols=['mapping_id','vendor_id','contract_id','issue_code','framework_code','provision_locator','locator_granularity',
              'applicability_status','conclusion','confirmed_breach','regulation_text_verified','source_document','source_clause','source_excerpt','official_source_url']
        w=csv.DictWriter(f,fieldnames=cols);w.writeheader()
        for m in records:w.writerow({**{k:m[k] for k in cols if k in m},'source_document':m['source_evidence']['path'],
              'source_clause':m['source_evidence']['section'],'source_excerpt':m['source_evidence']['excerpt']})
    counts=Counter(x.framework_code for x in mapped)
    stats={'input_findings':len(findings),'mapped_links':len(mapped),'unmapped_findings':len(unmapped),
           'vendors_mapped':len({x.vendor_id for x in mapped}),'by_framework':dict(sorted(counts.items())),
           'confirmed_breaches':0,'regulatory_text_verified':False,
           'scope_unassessed':not bool(context.applicable_frameworks),
           'limitation':'All links are potential review candidates. Official provision text, legal scope and regulation version are not automatically verified.'}
    (out/'regulatory_summary.json').write_text(json.dumps(stats,indent=2)+'\n')
    (out/'source_register.json').write_text(json.dumps(OFFICIAL_SOURCES,indent=2)+'\n')
    return stats

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--findings',type=Path,required=True)
    ap.add_argument('--documents',type=Path,required=True)
    ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--context',type=Path)
    ap.add_argument('--records',type=Path,help='Optional Phase 2 extracted_records.jsonl for observed cyber and SLA signals')
    a=ap.parse_args()
    print(json.dumps(run(a.findings,a.documents,a.output,a.context,a.records),indent=2))
