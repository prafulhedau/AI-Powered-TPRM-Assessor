#!/usr/bin/env python3
"""Phase 3 deterministic TPRM scoring over Phase 2 extracted_records.jsonl.
No ground truth access and no LLM scoring. All cut-offs are INTERNAL DEMO policy.
"""
import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path
from pydantic import BaseModel, ConfigDict, Field, model_validator
from phase2_extract import Result

class Policy(BaseModel):
    model_config=ConfigDict(extra='forbid')
    policy_version: str='DEMO_TPRM_V1'
    inherent_weights: dict[str,float]=Field(default_factory=lambda: {'criticality':0.35,'data':0.30,'service':0.20,'dependency':0.15})
    control_weights: dict[str,float]=Field(default_factory=lambda: {'mfa':0.25,'encryption':0.15,'patch':0.20,'availability':0.15,'response':0.10,'recovery':0.15})
    finding_penalty: float=Field(default=5,ge=0,le=100)
    finding_penalty_cap: float=Field(default=20,ge=0,le=100)
    contradiction_penalty: float=Field(default=4,ge=0,le=100)
    incident_penalty: float=Field(default=3,ge=0,le=100)
    incident_penalty_cap: float=Field(default=6,ge=0,le=100)
    maximum_control_credit: float=Field(default=80,ge=0,le=100)
    # Thresholds are invented demo internal risk bands, not regulatory requirements.
    risk_bands: list[float]=Field(default_factory=lambda:[25,50,75])
    critical_categories: list[str]=Field(default_factory=lambda:[
      'Payment Processing and Clearing','Card Issuing and Authorisation',
      'Fraud Detection and Transaction Monitoring','Financial Crime Screening',
      'Digital Identity and Access','Core Banking and Ledger Services',
      'Treasury and Liquidity Technology','Backup, Recovery and Operational Resilience'])
    @model_validator(mode='after')
    def check(self):
        if set(self.inherent_weights)!={'criticality','data','service','dependency'} or abs(sum(self.inherent_weights.values())-1)>1e-9 or any(v<0 for v in self.inherent_weights.values()):
            raise ValueError('Inherent weights must be nonnegative and total 1')
        if set(self.control_weights)!={'mfa','encryption','patch','availability','response','recovery'} or abs(sum(self.control_weights.values())-1)>1e-9 or any(v<0 for v in self.control_weights.values()):
            raise ValueError('Control weights must be nonnegative and total 1')
        if len(self.risk_bands)!=3 or not 0<self.risk_bands[0]<self.risk_bands[1]<self.risk_bands[2]<100:
            raise ValueError('Risk bands must be three ascending boundaries within (0,100)')
        return self

class Scorecard(BaseModel):
    model_config=ConfigDict(extra='forbid')
    vendor_id: str
    contract_id: str
    vendor_name: str
    policy_version: str
    inherent_risk: float=Field(ge=0,le=100)
    raw_control_effectiveness: float=Field(ge=0,le=100)
    adjusted_control_effectiveness: float=Field(ge=0,le=100)
    residual_risk: float=Field(ge=0,le=100)
    risk_band: str
    concentration_exposure: float=Field(ge=0,le=100)
    concentration_rank_driver: str
    assessment_status: str
    dimensions: dict[str,float]
    control_subscores: dict[str,float]
    adjustments: dict[str,float]
    evidential_findings: list[dict]
    notes: list[str]

def clamp(n): return max(0.0,min(100.0,float(n)))
def band(score, thresholds):
    if score<thresholds[0]:return 'Low'
    if score<thresholds[1]:return 'Moderate'
    if score<thresholds[2]:return 'High'
    return 'Critical'

def inherent(a,policy):
    classification={'Critical':100,'High':75,'Medium':50,'Low':25}
    data={'Restricted':100,'Confidential':75,'Internal':45,'Public':15}
    if a.criticality_classification not in classification or a.data_classification not in data:
        raise ValueError('Unrecognised criticality/data classification: missing approved mapping')
    # Dependency covers service locations and material upstream count, not true substitutability.
    deps=clamp(25+12.5*max(0,len(set(a.geographies))-1)+15*len(set(a.subcontractor_ids)))
    component={'criticality':classification[a.criticality_classification],
               'data':data[a.data_classification],
               'service':100 if a.service_category in policy.critical_categories else 65,
               'dependency':deps}
    return sum(component[k]*policy.inherent_weights[k] for k in component),component

def controls(a):
    # Subjective thresholds for demo only; actual policy should be approved by bank.
    mfa=clamp(a.mfa_soc_pct)
    encryption=(100 if 'AES-256' in a.encryption_self_reported and 'TLS' in a.encryption_self_reported else 25)
    patch=(100 if a.patch_observed_days<=15 else 85 if a.patch_observed_days<=30 else
           60 if a.patch_observed_days<=45 else 35 if a.patch_observed_days<=60 else 10)
    availability=100 if a.sla_availability_observed_pct>=a.sla_availability_target_pct else clamp(100-50*(a.sla_availability_target_pct-a.sla_availability_observed_pct))
    response=100 if a.p1_response_observed_minutes<=a.p1_response_target_minutes else clamp(100* a.p1_response_target_minutes/max(1,a.p1_response_observed_minutes))
    recovery=(100 if a.rto_hours<=4 else 75 if a.rto_hours<=8 else 40 if a.rto_hours<=24 else 10)
    return {'mfa':mfa,'encryption':encryption,'patch':patch,'availability':availability,'response':response,'recovery':recovery}

def coverage(rows):
    # Shared-identifier portfolio dependency proxy; no spend, volume or real market data.
    weights={r.vendor_id:(2.0 if r.attributes.criticality_classification=='Critical' else 1.0) for r in rows}
    total_weight=sum(weights.values())
    by_upstream=defaultdict(set)
    for r in rows:
        for sid in set(r.attributes.subcontractor_ids):by_upstream[sid].add(r.vendor_id)
    deps={sid:{'contract_count':len(vendors),'criticality_weighted_contracts':sum(weights[v] for v in vendors),
                'unique_contract_fraction':round(len(vendors)/len(rows),4),
                'criticality_weighted_fraction':round(sum(weights[v] for v in vendors)/total_weight,4)}
          for sid,vendors in sorted(by_upstream.items())}
    # Relative proxy: highest shared dependency per vendor (not probability of failure).
    exposure={}
    for r in rows:
        candidates=r.attributes.subcontractor_ids
        if candidates:
            sid=max(candidates,key=lambda x:(deps[x]['criticality_weighted_contracts'],x))
            value=100*(0.7*deps[sid]['criticality_weighted_contracts']/total_weight+0.3*deps[sid]['contract_count']/len(rows))
            exposure[r.vendor_id]=(round(clamp(value),2),sid)
        else:exposure[r.vendor_id]=(0.0,'None disclosed')
    # Relative HHI over overlapping supplier dependency *relationships*, not a market HHI.
    counts=[d['criticality_weighted_contracts'] for d in deps.values()]
    denominator=sum(counts)
    relationship_hhi=round(10000*sum((v/denominator)**2 for v in counts),2) if denominator else 0
    return exposure,{'supplier_dependencies':deps,'dependency_relationship_hhi':relationship_hhi,
       'hhi_interpretation':'Internal concentration distribution across disclosed synthetic subcontractor relationships; not a market HHI.',
       'calculation_note':'Each unique contract is weighted 2 for Critical, 1 otherwise; subcontractor links can overlap across contracts.'}

def score(rows,policy):
    exposure,concen=coverage(rows)
    card=[]
    for r in rows:
        a=r.attributes
        base,dims=inherent(a,policy)
        ctrl=controls(a)
        raw=sum(policy.control_weights[k]*ctrl[k] for k in ctrl)
        findings=min(policy.finding_penalty_cap,len({(f.issue_code,f.evidence.section) for f in r.findings})*policy.finding_penalty)
        conflicting=min(100,len(r.contradictions)*policy.contradiction_penalty)
        incidents=min(policy.incident_penalty_cap,a.incident_count*policy.incident_penalty)
        adj=min(policy.maximum_control_credit,max(0.,raw-findings-conflicting-incidents))
        residual=clamp(base*(1-adj/100))
        status='Manual review required' if r.findings or r.contradictions else 'Pending evidence review'
        notes=['Model is an internal demonstration, not a calibrated probability or regulatory score.',
               'Concentration is separate from residual risk: avoid adding unrelated index scales.',
               'Assurance scope, service impact tolerances and evidence quality still require human review.']
        card.append(Scorecard(vendor_id=r.vendor_id,contract_id=a.contract_id,vendor_name=a.vendor_name,
          policy_version=policy.policy_version,inherent_risk=round(base,2),
          raw_control_effectiveness=round(raw,2),adjusted_control_effectiveness=round(adj,2),
          residual_risk=round(residual,2),risk_band=band(residual,policy.risk_bands),
          concentration_exposure=exposure[r.vendor_id][0],concentration_rank_driver=exposure[r.vendor_id][1],
          assessment_status=status,dimensions={k:round(v,2) for k,v in dims.items()},
          control_subscores={k:round(v,2) for k,v in ctrl.items()},
          adjustments={'contract_issues':findings,'contradictions':conflicting,'historical_incidents':incidents,
                       'max_control_credit':policy.maximum_control_credit},
          evidential_findings=[{'code':f.issue_code,'citation':f.evidence.document_path+'#'+f.evidence.section} for f in r.findings],notes=notes))
    return card,concen

def run(input_path,out,policy_path=None):
    policy=Policy.model_validate_json(policy_path.read_text()) if policy_path else Policy()
    rows=[Result.model_validate_json(line) for line in input_path.read_text().splitlines() if line.strip()]
    if not rows: raise ValueError('No extracted vendor records')
    if len(set(r.vendor_id for r in rows))!=len(rows): raise ValueError('Duplicate vendor IDs')
    if any(r.vendor_id!=r.attributes.vendor_id for r in rows): raise ValueError('Mismatched vendor identities')
    cards,concentration=score(rows,policy)
    out.mkdir(parents=True,exist_ok=True)
    (out/'risk_scorecards.json').write_text(json.dumps([c.model_dump() for c in cards],indent=2)+'\n')
    (out/'concentration.json').write_text(json.dumps(concentration,indent=2)+'\n')
    (out/'policy_used.json').write_text(policy.model_dump_json(indent=2)+'\n')
    cols=['vendor_id','contract_id','vendor_name','inherent_risk','raw_control_effectiveness',
          'adjusted_control_effectiveness','residual_risk','risk_band','concentration_exposure',
          'concentration_rank_driver','assessment_status']
    with (out/'risk_scorecards.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=cols);w.writeheader()
        for c in cards:w.writerow({k:getattr(c,k) for k in cols})
    aggregate={'policy_version':policy.policy_version,'contracts_scored':len(cards),
       'risk_band_counts':dict(sorted(__import__('collections').Counter(c.risk_band for c in cards).items())),
       'mean_inherent_risk':round(sum(c.inherent_risk for c in cards)/len(cards),2),
       'mean_residual_risk':round(sum(c.residual_risk for c in cards)/len(cards),2),
       'dependency_relationship_hhi':concentration['dependency_relationship_hhi'],
       'concentration_separate_from_residual':True,'ground_truth_used':False}
    (out/'executive_summary.json').write_text(json.dumps(aggregate,indent=2)+'\n')
    return aggregate

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--input',type=Path,required=True,help='Phase 2 extracted_records.jsonl')
    ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--policy',type=Path)
    args=ap.parse_args()
    print(json.dumps(run(args.input,args.output,args.policy),indent=2))
