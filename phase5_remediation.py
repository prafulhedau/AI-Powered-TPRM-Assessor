#!/usr/bin/env python3
"""Phase 5: deterministic CAPs and vendor letter DRAFTS from phases 2–4.
Optional LLM narrative polishing changes letter prose only, never action controls.
All records fictional; independent review required before external communication.
"""
import argparse
import csv
import json
import os
import re
import urllib.request
from collections import defaultdict, Counter
from datetime import date, timedelta
from pathlib import Path
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

# Action language is explicitly advisory and not represented as verified regulation.
CATALOG = {
 'SUBOUTSOURCING_NOTICE':('Require advance notice and review rights for material subcontractor changes.','Subcontractor inventory, notice procedure and executed amendment.'),
 'AUDIT_RIGHTS':('Negotiate proportionate information, audit and inspection rights, including relevant supply-chain access.','Executed audit/access terms and annual assurance delivery plan.'),
 'EXIT_ASSISTANCE':('Document exit assistance, tested migration, continuity obligations and transition milestones.','Signed exit schedule, transfer test results and responsible contacts.'),
 'INCIDENT_NOTICE':('Revise incident notification triggers, escalation contacts and ongoing update requirements.','Executed notification addendum and tested escalation exercise.'),
 'LOCATION_CONTROL':('Document approved data processing locations and material change controls.','Location inventory, change procedure and approved contractual schedule.'),
 'FLOWDOWN':('Require material subcontractor security, continuity and audit obligations to be flowed down.','Subcontractor contract-control matrix and sample executed flow-down clauses.'),
 'RECOVERY_OBJECTIVES':('Align recovery targets with customer service impact tolerances and test jointly.','Signed RTO/RPO schedule, recovery exercise results and action closure.'),
 'CONTROL_ASSURANCE':('Require proportionate independent assurance, explicit exceptions and remediation tracking.','Assurance report scope, exception register and verified closure evidence.'),
 'SERVICE_MONITORING':('Implement consistent SLA measurement, reporting, breach escalation and corrective actions.','Agreed SLA calculation method and three monthly management reports.'),
 'DATA_RETURN':('Specify data return formats, lawful retention limits, deletion control and proof of completion.','Exit data inventory, export test and deletion certificate template.'),
 'CONCENTRATION_DISCLOSURE':('Disclose critical infrastructure and material fourth-party dependencies and review substitution options.','Dependency register, concentration review and contingency alternatives.'),
 'PEN_TEST_EVIDENCE':('Agree proportionate access to security testing outcomes and tracking of material findings.','Test assurance summary, remediation tracker and closure attestations.'),
 'MFA_COVERAGE':('Investigate privileged MFA exclusions and require a verified coverage remediation plan.','Identity inventory, MFA coverage export and independently checked exception closure.'),
 'MFA_EVIDENCE_CONFLICT':('Reconcile SOC sample and questionnaire MFA claims before relying on control effectiveness.','Signed reconciliation note, corrected questionnaire and supporting coverage export.'),
 'PATCH_DELAY':('Review high-severity vulnerability remediation ageing and agree risk-based closure dates.','Dated vulnerability report, exception approvals and retest evidence.'),
 'SLA_AVAILABILITY':('Investigate availability misses, causes, compensating measures and service recovery commitments.','Source monitoring report, root-cause analysis and improvement trend.'),
 'SLA_P1_RESPONSE':('Review high-priority response delays and test the contact and escalation process.','Timestamped incident tickets, escalation drill and updated on-call rota.'),
}
OWNERS={
 'MFA_COVERAGE':'Vendor Security Lead','MFA_EVIDENCE_CONFLICT':'Vendor Assurance Lead','PATCH_DELAY':'Vendor Security Lead',
 'SLA_AVAILABILITY':'Vendor Service Delivery Lead','SLA_P1_RESPONSE':'Vendor Service Delivery Lead',
 'INCIDENT_NOTICE':'Vendor Incident Response Lead','RECOVERY_OBJECTIVES':'Vendor Resilience Lead',
 'EXIT_ASSISTANCE':'Vendor Service Continuity Lead','DATA_RETURN':'Vendor Data Protection Lead',
 'CONCENTRATION_DISCLOSURE':'Vendor Third-Party Oversight Lead','SUBOUTSOURCING_NOTICE':'Vendor Third-Party Oversight Lead',
 'FLOWDOWN':'Vendor Third-Party Oversight Lead', 'AUDIT_RIGHTS':'Vendor Legal/Compliance Lead',
 'CONTROL_ASSURANCE':'Vendor Assurance Lead','SERVICE_MONITORING':'Vendor Service Delivery Lead',
 'PEN_TEST_EVIDENCE':'Vendor Security Lead','LOCATION_CONTROL':'Vendor Data Protection Lead',
}
# Risk bands influence negotiation priority, but a specific issue can independently
# require urgent attention. Durations ARE BANK INTERNAL DEMO TARGETS, not legal clocks.
URGENT={'INCIDENT_NOTICE','AUDIT_RIGHTS','MFA_COVERAGE','RECOVERY_OBJECTIVES','SLA_AVAILABILITY'}

class Strict(BaseModel):model_config=ConfigDict(extra='forbid')
class Action(Strict):
    action_id: str
    issue_code: str
    priority: Literal['P1','P2','P3']
    vendor_owner_role: str
    bank_review_role: str='Bank Third-Party Risk Manager'
    action: str
    requested_completion_evidence: str
    proposed_due_date: date
    source_document: str
    source_section: str
    evidence_excerpt: str=Field(min_length=10)
    regulatory_candidates: list[dict]
    regulatory_status: Literal['Unverified candidate only']='Unverified candidate only'
    action_status: Literal['Proposed - not agreed']='Proposed - not agreed'
    reviewer_approval: Literal['Not reviewed']='Not reviewed'

class CAP(Strict):
    vendor_id: str
    contract_id: str
    vendor_name: str
    synthetic: Literal[True]=True
    assessment_date: date
    residual_risk: float=Field(ge=0,le=100)
    risk_band: str
    concentration_exposure: float=Field(ge=0,le=100)
    assessment_basis: str='Synthetic demonstration; no legal conclusions'
    actions: list[Action]
    risk_acceptance_recommendation: Literal['Not recommended without formal owner decision']='Not recommended without formal owner decision'
    proposed_interim_controls: list[str]
    approvals: dict[str,str]
    release_state: Literal['DRAFT - not approved for sending']='DRAFT - not approved for sending'
    @model_validator(mode='after')
    def validate_actions(self):
        if len({a.action_id for a in self.actions})!=len(self.actions):raise ValueError('Duplicate action IDs')
        return self

def reads_json(path):return json.loads(path.read_text(encoding='utf-8'))
def read_citation(root,reference):
    source=(root/reference['path']).resolve()
    if not source.is_relative_to(root.resolve()):raise ValueError('Unsafe evidence path')
    content=source.read_text(encoding='utf-8')
    if source.suffix.lower()=='.json':
        obj=json.loads(content);key=reference['section']
        if key not in obj or str(obj[key]) not in reference['excerpt']:raise ValueError('Unverified metric citation')
    elif reference['excerpt'] not in content:raise ValueError('Unverifiable evidence quote: '+str(source))
    return True

def priority(issue,band):
    if issue in URGENT and band in {'High','Critical'}:return 'P1'
    if band=='Critical':return 'P1'
    if band=='High' or issue in URGENT:return 'P2'
    return 'P3'

def due_days(p):return {'P1':15,'P2':30,'P3':60}[p]

def make_letter(cap):
    num1=sum(a.priority=='P1' for a in cap.actions)
    num2=sum(a.priority=='P2' for a in cap.actions)
    lines=[f'# DRAFT VENDOR REMEDIATION REQUEST | {cap.contract_id}',
           '', '**FICTIONAL TRAINING DATA. UNSENT DRAFT. Requires bank Legal, Compliance and TPRM approval.**','',
           f'Date: {cap.assessment_date.isoformat()}  ',
           f'To: {cap.vendor_name} (fictional provider)  ',
           'From: Fictional Regulated Bank, Third-Party Risk Team  ',
           f'Reference: {cap.vendor_id} / {cap.contract_id}','','Subject: Proposed corrective actions arising from vendor assurance review','',
           f'Dear {cap.vendor_name} representative,','',
           'Our review identified areas where service assurance, contractual controls or supporting evidence need clarification and improvement. These are proposed corrective actions, not determinations of a statutory breach. Please review the items below and confirm feasibility, accountable contacts and proposed dates.','',
           f'Current internal model assessment: residual risk {cap.residual_risk:.2f}/100 ({cap.risk_band}); concentration indicator {cap.concentration_exposure:.2f}/100. These figures are fictional risk-model outputs and are not legal thresholds.','',
           f'We propose {len(cap.actions)} actions ({num1} immediate-priority proposals and {num2} elevated-priority proposals):','']
    for a in cap.actions:
        refs=', '.join(x['framework_code']+' '+x['provision_locator'] for x in a.regulatory_candidates[:3])
        lines.extend([f'### {a.action_id} | {a.issue_code} | {a.priority}',
                      f'- Requested measure: {a.action}',
                      f'- Proposed target: {a.proposed_due_date.isoformat()} (subject to mutual agreement).',
                      f'- Expected closure documentation: {a.requested_completion_evidence}',
                      f'- Reference: `{a.source_document}#{a.source_section}`.',
                      f'- Candidate regulatory review topics (unverified): {refs or "None"}.',''])
    lines.extend(['Please acknowledge receipt, nominate responsible personnel and propose a corrective action timetable. We will assess your response, any compensating controls and the sufficiency of closure evidence before changing the risk assessment.','',
                  'No risk acceptance, contractual amendment or legal conclusion is made by this draft. No communication has been transmitted.','',
                  'Regards,','Fictional Regulated Bank | Third-Party Risk Management','',
                  'Approval checklist: [ ] TPRM owner  [ ] Legal  [ ] Regulatory compliance  [ ] Business service owner'])
    return '\n'.join(lines)+'\n'

def optional_polish(text,model):
    """OPTIONAL LLM advisory rewrite; validates inclusion of every CAP action ID later.
    Never use this with real customer data without approved handling controls.
    """
    key=os.getenv('OPENAI_API_KEY')
    if not key:raise ValueError('OPENAI_API_KEY not set. Deterministic letters remain available.')
    payload={'model':model,'temperature':0,'messages':[
      {'role':'system','content':'Rewrite this fictional bank vendor letter for clarity only. Retain every action ID, cited evidence path, due date, unverified regulatory caveat, and draft/approval warnings exactly. Never invent promises, facts, legal breaches or new tasks. Return only Markdown letter prose.'},
      {'role':'user','content':text}]}
    req=urllib.request.Request('https://api.openai.com/v1/chat/completions',data=json.dumps(payload).encode(),
      headers={'Authorization':'Bearer '+key,'Content-Type':'application/json'},method='POST')
    with urllib.request.urlopen(req,timeout=120) as response:raw=json.load(response)
    candidate=raw['choices'][0]['message']['content']
    for value in re.findall(r'^### (CAP-[\w-]+) \|',text,re.M):
        if value not in candidate:raise ValueError('Model removed action ID; discard rewrite')
    for token in re.findall(r'\b\d{4}-\d{2}-\d{2}\b',text):
        if token not in candidate:raise ValueError('Model removed a due date; discard rewrite')
    if 'DRAFT' not in candidate or 'not' not in candidate.lower():raise ValueError('Model removed draft warning')
    return candidate

def run(cards_file,mappings_file,doc_root,out,as_of='2026-01-01',llm_polish=False,model='gpt-4.1-mini'):
    from phase3_risk_engine import Scorecard
    from phase4_regulatory_engine import RegulatoryMapping
    when=date.fromisoformat(as_of)
    cards=[Scorecard.model_validate(x) for x in reads_json(cards_file)]
    maps=[RegulatoryMapping.model_validate(x) for x in reads_json(mappings_file)]
    if len({x.vendor_id for x in cards})!=len(cards):raise ValueError('Duplicate scorecard vendor')
    by_vendor=defaultdict(list)
    for m in maps:
        if m.vendor_id not in {c.vendor_id for c in cards}:raise ValueError('Mapping without scorecard')
        read_citation(doc_root,m.source_evidence.model_dump())
        by_vendor[m.vendor_id].append(m)
    out.mkdir(parents=True,exist_ok=True)
    (out/'caps').mkdir(exist_ok=True);(out/'letters').mkdir(exist_ok=True)
    caps=[];table=[];llm_outputs=0
    for card in cards:
        # Deduplicated issue + specific source section; multiple frameworks attach to one action.
        grouped=defaultdict(list)
        for m in by_vendor[card.vendor_id]:grouped[(m.issue_code,m.source_evidence.path,m.source_evidence.section)].append(m)
        actions=[]
        for ind,((issue,source,section),links) in enumerate(sorted(grouped.items()),1):
            if issue not in CATALOG:raise ValueError('No remediation coverage for '+issue)
            if any(x.contract_id != card.contract_id for x in links):raise ValueError('Inconsistent contract IDs')
            p=priority(issue,card.risk_band)
            action,evidence=CATALOG[issue]
            action_id=f'CAP-{card.vendor_id}-{ind:03d}'
            refs=[{'framework_code':x.framework_code,'provision_locator':x.provision_locator,
                    'mapping_id':x.mapping_id,'verified':x.regulation_text_verified,
                    'applicability':x.applicability_status} for x in links]
            a=Action(action_id=action_id,issue_code=issue,priority=p,vendor_owner_role=OWNERS[issue],
                action=action,requested_completion_evidence=evidence,
                proposed_due_date=when+timedelta(days=due_days(p)),source_document=source,
                source_section=section,evidence_excerpt=links[0].source_evidence.excerpt,
                regulatory_candidates=refs)
            actions.append(a)
            table.append({'vendor_id':card.vendor_id,'contract_id':card.contract_id,'action_id':action_id,
                          'issue_code':issue,'priority':p,'due_date':a.proposed_due_date.isoformat(),
                          'vendor_owner_role':a.vendor_owner_role,'evidence_ref':source+'#'+section,
                          'regulatory_candidates':'; '.join(x['framework_code']+' '+x['provision_locator'] for x in refs),
                          'action_status':a.action_status})
        cap=CAP(vendor_id=card.vendor_id,contract_id=card.contract_id,vendor_name=card.vendor_name,
            assessment_date=when,residual_risk=card.residual_risk,risk_band=card.risk_band,
            concentration_exposure=card.concentration_exposure,actions=actions,
            proposed_interim_controls=['Confirm short-term monitoring and escalation contacts.',
               'Assess service continuity alternatives for material critical-function dependencies.',
               'Document service owner decision on interim risk treatment until evidence is accepted.'],
            approvals={'TPRM':'Pending','Business service owner':'Pending','Legal':'Pending','Compliance':'Pending'})
        caps.append(cap)
        (out/'caps'/f'{card.vendor_id}_cap.json').write_text(cap.model_dump_json(indent=2)+'\n')
        text=make_letter(cap)
        (out/'letters'/f'{card.vendor_id}_draft.md').write_text(text)
        if llm_polish:
            revised=optional_polish(text,model)
            (out/'letters'/f'{card.vendor_id}_AI_UNREVIEWED.md').write_text(revised)
            llm_outputs+=1
    with (out/'remediation_tracker.csv').open('w',encoding='utf-8',newline='') as f:
        columns=list(table[0]) if table else ['vendor_id','contract_id','action_id','issue_code','priority','due_date','vendor_owner_role','evidence_ref','regulatory_candidates','action_status']
        writer=csv.DictWriter(f,fieldnames=columns);writer.writeheader();writer.writerows(table)
    summary={'contracts':len(cards),'CAPs_created':len(caps),'actions_created':len(table),
        'draft_letters':len(caps),'optional_llm_rewrites':llm_outputs,
        'priority_counts':dict(sorted(Counter(x['priority'] for x in table).items())),
        'unapproved_actions':len(table),'letters_sent':0,'risk_acceptances_approved':0,'confirmed_regulatory_breaches':0,
        'reference_date':as_of,'status':'All outputs are DRAFT; dates are internal demo targets, not legal deadlines.'}
    (out/'remediation_summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    (out/'approval_template.json').write_text(json.dumps({'vendor_id':'VND-XXX','CAP_version':'To be assigned',
      'TPRM_reviewer':None,'Business_service_owner':None,'Legal_reviewer':None,'Compliance_reviewer':None,
      'approved_for_release':False,'decision_date':None,'risk_acceptance_decision':'Not assessed',
      'decision_rationale':None,'linked_closure_evidence':[]},indent=2)+'\n')
    return summary

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--scorecards',required=True,type=Path)
    ap.add_argument('--mappings',required=True,type=Path)
    ap.add_argument('--documents',required=True,type=Path)
    ap.add_argument('--output',required=True,type=Path)
    ap.add_argument('--as-of',default='2026-01-01')
    ap.add_argument('--llm-polish',action='store_true')
    ap.add_argument('--model',default='gpt-4.1-mini')
    a=ap.parse_args()
    print(json.dumps(run(a.scorecards,a.mappings,a.documents,a.output,a.as_of,a.llm_polish,a.model),indent=2))
