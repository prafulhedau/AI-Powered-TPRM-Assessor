#!/usr/bin/env python3
"""Reproducible synthetic TPRM corpus. Standard library only.

Usage: python generate_vendor_portfolio.py --output ./synthetic_tprm --seed 2026
All names, contracts, reports and incidents are fictional. No legal conclusions.
"""
import argparse
import csv
import json
import random
import re
from datetime import date, timedelta
from pathlib import Path

CATEGORIES = [
    ("Payment Processing and Clearing", "payment messages, settlement files and transaction instructions", "Restricted", "Critical"),
    ("Card Issuing and Authorisation", "card authorisation and tokenised payment data", "Restricted", "Critical"),
    ("Fraud Detection and Transaction Monitoring", "transaction histories and fraud review case data", "Restricted", "Critical"),
    ("Financial Crime Screening", "customer due diligence and sanctions screening data", "Restricted", "Critical"),
    ("Digital Identity and Access", "authentication events and identity attributes", "Restricted", "Critical"),
    ("Core Banking and Ledger Services", "account balances and core ledger entries", "Restricted", "Critical"),
    ("Cloud Infrastructure and Managed Hosting", "hosted workloads, logs and encrypted backups", "Confidential", "Critical"),
    ("Network Connectivity and Secure Messaging", "network traffic metadata and secure payment messages", "Confidential", "High"),
    ("Treasury and Liquidity Technology", "liquidity forecasts, positions and payment schedules", "Confidential", "Critical"),
    ("Market Data and Trading Technology", "trading positions, prices and execution metadata", "Confidential", "High"),
    ("Backup, Recovery and Operational Resilience", "backup archives, recovery images and configuration data", "Restricted", "Critical"),
    ("Digital Banking and Customer Communications", "customer contact details, digital sessions and notices", "Restricted", "High"),
]
REGIONS = [("United Kingdom", "EEA"), ("United States", "United Kingdom"), ("EEA", "United States"), ("United Kingdom", "India"), ("Singapore", "EEA")]
NAMES_A = ["Aster", "Brindle", "Cedar", "Dovetail", "Elmstone", "Fable", "Garnet", "Hearth", "Iolite", "Juniper", "Kestrel", "Linden"]
NAMES_B = ["Circuit", "Harbour", "Matrix", "Nexus", "Signal"]
SCENARIOS = {
 "SUBOUTSOURCING_NOTICE": {
  "contract": "The Provider may appoint or replace material subcontractors without advance notice to the Customer. An updated list may be supplied on request.",
  "better": "The Provider shall maintain and proactively disclose material subcontractors and notify the Customer of proposed material changes in advance, subject to agreed rights.",
  "domain": "Sub-outsourcing governance", "candidate_frameworks": ["DORA_ART30", "EBA_OUTSOURCING", "UK_PRA_SS2_21"]},
 "AUDIT_RIGHTS": {
  "contract": "The Customer may review the Provider's annual assurance summary. On-site inspection and access to relevant underlying audit evidence are excluded.",
  "better": "Document proportionate access, inspection and audit arrangements, including rights applicable to relevant authorities and subcontractors where required.",
  "domain": "Audit and access rights", "candidate_frameworks": ["DORA_ART30", "EBA_OUTSOURCING", "US_INTERAGENCY_TPRM_2023"]},
 "EXIT_ASSISTANCE": {
  "contract": "Either party may terminate on 30 days' notice. Transition assistance, portability tests, deletion confirmation and exit support are outside the scope of this agreement.",
  "better": "Agree a tested exit plan, continuing service and practical transition support, data return and verified deletion milestones.",
  "domain": "Exit strategy and continuity", "candidate_frameworks": ["DORA_ART30", "EBA_OUTSOURCING", "UK_PRA_SS2_21"]},
 "INCIDENT_NOTICE": {
  "contract": "The Provider will inform the Customer of significant security incidents within five business days after internal confirmation, at its sole discretion as to materiality.",
  "better": "Define prompt notification triggers and timelines suited to the regulated firm's reporting and response responsibilities, plus ongoing updates.",
  "domain": "Incident management", "candidate_frameworks": ["DORA_ART30", "UK_FCA_SYSC", "US_INTERAGENCY_TPRM_2023"]},
 "LOCATION_CONTROL": {
  "contract": "The Provider may store, process or replicate Customer information in any jurisdiction used by its group or subcontractors without disclosing the particular locations.",
  "better": "Specify service and data processing locations and establish formal notification and approval arrangements for material location changes.",
  "domain": "Data location and cross-border risk", "candidate_frameworks": ["DORA_ART30", "EBA_OUTSOURCING", "UK_PRA_SS2_21"]},
 "FLOWDOWN": {
  "contract": "Subcontractors are governed by their own standard terms; the Provider does not warrant that security, audit or continuity duties are passed down.",
  "better": "Require appropriate contractual flow-down and oversight of material subcontractors, including security, access and continuity commitments.",
  "domain": "Subcontractor control flow-down", "candidate_frameworks": ["DORA_ART30", "EBA_OUTSOURCING", "US_INTERAGENCY_TPRM_2023"]},
 "RECOVERY_OBJECTIVES": {
  "contract": "Recovery time for a severe service outage is targeted at 72 hours, with a recovery point objective of 24 hours; these targets are not routinely exercised with the Customer.",
  "better": "Align tested recovery targets with the business impact analysis and critical business service tolerances; agree exercise evidence and escalation.",
  "domain": "Operational resilience", "candidate_frameworks": ["DORA_ART30", "UK_PRA_SS1_21", "US_INTERAGENCY_TPRM_2023"]},
 "CONTROL_ASSURANCE": {
  "contract": "The Provider may provide a self-attestation in place of independent control assurance and is not required to communicate remediation milestones.",
  "better": "Agree appropriate periodic independent assurance, scope transparency, exceptions tracking and remediation reporting.",
  "domain": "Control assurance", "candidate_frameworks": ["DORA_ART28", "EBA_OUTSOURCING", "US_INTERAGENCY_TPRM_2023"]},
 "SERVICE_MONITORING": {
  "contract": "Uptime is measured at the Provider's discretion. Service credits are the sole remedy; no detailed service reports or escalation reviews are required.",
  "better": "Document measurable availability calculations, regular performance reports, issue escalation and remedial action monitoring.",
  "domain": "Performance monitoring", "candidate_frameworks": ["DORA_ART30", "EBA_OUTSOURCING", "UK_FCA_SYSC"]},
 "DATA_RETURN": {
  "contract": "Following termination, the Provider may retain copies of Customer information indefinitely for operational purposes; deletion certification and machine-readable export are not included.",
  "better": "Set defined data return format, retention limits, deletion control and evidence, subject to lawful retention obligations.",
  "domain": "Data return and deletion", "candidate_frameworks": ["DORA_ART30", "UK_FCA_SYSC", "UK_PRA_SS2_21"]},
 "CONCENTRATION_DISCLOSURE": {
  "contract": "The Provider is not obliged to disclose shared infrastructure dependencies or fourth-party reliance relevant to continuity of the service.",
  "better": "Require material dependency mapping and ongoing transparency to support concentration and substitutability risk assessment.",
  "domain": "Third-party concentration", "candidate_frameworks": ["DORA_ART28", "EBA_OUTSOURCING", "US_INTERAGENCY_TPRM_2023"]},
 "PEN_TEST_EVIDENCE": {
  "contract": "Security testing results and material findings may be withheld from the Customer; neither summaries nor closure evidence are contractually required.",
  "better": "Set a proportionate assurance process for relevant testing outcomes, material remediation and risk acceptance.",
  "domain": "Security testing oversight", "candidate_frameworks": ["DORA_ART30", "US_INTERAGENCY_TPRM_2023", "UK_FCA_SYSC"]},
}
SC_KEYS = list(SCENARIOS)

def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

def slug(value):
    return re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")

def make(seed, output):
    rng = random.Random(seed)
    output.mkdir(parents=True, exist_ok=True)
    vendors = []
    annotations = []
    rows = []
    for idx in range(60):
        cat_idx, variant = divmod(idx, 5)
        category, service_data, classification, base_criticality = CATEGORIES[cat_idx]
        vendor_id = f"VND-{idx + 1:03d}"
        contract_id = f"CTR-{idx + 1:03d}"
        name = f"{NAMES_A[cat_idx]} {NAMES_B[variant]} Services"
        geography = list(REGIONS[variant])
        criticality = base_criticality if variant != 4 else "High"
        scenario_index = idx % len(SC_KEYS)
        flaws = [SC_KEYS[scenario_index], SC_KEYS[(scenario_index + 3) % len(SC_KEYS)]]
        if idx % 4 == 0:
            flaws.append(SC_KEYS[(scenario_index + 7) % len(SC_KEYS)])
        # Shared fictional suppliers are deliberate, to expose concentration across contracts.
        upstream = [f"SUP-{1 + ((cat_idx + variant) % 7):02d}", f"SUP-{1 + ((2 * cat_idx + variant + 3) % 7):02d}"]
        upstream = list(dict.fromkeys(upstream))
        subdeps = [{"subcontractor_id": s, "role": ("hosting and storage" if k == 0 else "network and service operations"),
                    "material": True, "location": geography[k % len(geography)]} for k, s in enumerate(upstream)]
        mfa_pct = rng.choice([72, 84, 91, 95, 100])
        patch_days = rng.choice([14, 30, 45, 60, 90])
        crypto = rng.choice(["AES-256 at rest; TLS 1.2+ in transit", "AES-256 at rest; TLS 1.3 in transit", "Encryption scope not evidenced for all backups"])
        uptime = round(rng.uniform(98.75, 99.97), 2)
        p1_minutes = rng.choice([30, 60, 120, 240])
        rto = 72 if "RECOVERY_OBJECTIVES" in flaws else rng.choice([2, 4, 8, 24])
        rpo = 24 if "RECOVERY_OBJECTIVES" in flaws else rng.choice([0.25, 1, 4, 8])
        incident_count = idx % 3
        incidents = []
        for n in range(incident_count):
            when = (date(2025, 1, 12) + timedelta(days=((idx * 19 + n * 87) % 350))).isoformat()
            incident_type = ["service interruption", "credential misuse attempt", "misconfigured data access"][((idx + n) % 3)]
            incidents.append({"incident_id": f"{vendor_id}-INC-{n + 1}", "date": when, "type": incident_type,
                              "severity": ["Low", "Moderate", "High"][(idx + n) % 3],
                              "duration_minutes": rng.choice([18, 75, 220, 610]),
                              "customer_data_exposed": False,
                              "description": f"Fictional {incident_type} event; post-incident corrective actions recorded as partially complete.",
                              "closure_status": "Partially complete"})
        # Documents contain naturally stated evidence, not the answer keys.
        scope_date = (date(2024, 10, 1) + timedelta(days=(idx * 7) % 120)).isoformat()
        scope_end = (date(2025, 9, 30) + timedelta(days=(idx * 7) % 120)).isoformat()
        mfa_note = (f"Logical access sample: MFA coverage was recorded as {mfa_pct}% of in-scope privileged identities; residual exceptions remain open." if mfa_pct < 100 else "Logical access sample: MFA coverage was recorded as 100% for sampled privileged identities; scope is limited to this sample.")
        patch_note = (f"Vulnerability management sample: maximum observed high-severity remediation age {patch_days} days; management response not yet fully closed." if patch_days > 30 else f"Sampled high-severity remediation time was {patch_days} days; no exception recorded for this sample.")
        scope_note = ("Subservice organisation controls excluded by carve-out method; complementary controls were not independently tested in this summary." if idx % 6 == 0 else "Subcontractor environments are not fully described in this illustrative summary.")
        soc_ref = f"evidence/soc2/{vendor_id}_soc2_summary.md"
        soc_text = f"""# Illustrative SOC 2 Type II assertion summary | {vendor_id}

**Synthetic training material only. Not an attestation report and not issued by an auditor.**

- Entity: {name}
- Service: {category}
- Review period: {scope_date} to {scope_end}
- Trust Services criteria addressed in this fictional summary: Security; Availability
- Opinion field: Illustrative unqualified assertion, subject to the exceptions and exclusions below. No real auditor opinion is claimed.
- Method: fictional sampled controls, not independently verified.

## SOC2-SEC-01 Logical access
{mfa_note}

## SOC2-VULN-02 Vulnerability management
{patch_note}

## SOC2-SCOPE-03 Scope and exclusions
{scope_note}

## SOC2-MGMT-04 Management response
Open items will be tracked internally. Closure evidence is not attached to this summary.
"""
        (output / soc_ref).parent.mkdir(parents=True, exist_ok=True)
        (output / soc_ref).write_text(soc_text, encoding="utf-8")
        questionnaire_ref = f"evidence/questionnaires/{vendor_id}_questionnaire.json"
        q_mfa = mfa_pct if idx % 5 else (92 if mfa_pct == 100 else min(100, mfa_pct + 8))  # intentional inconsistency
        questionnaire = {
          "document_id": f"{vendor_id}-Q", "vendor_id": vendor_id, "synthetic": True,
          "responses": [
            {"question_id": "Q-MFA-01", "question": "What percentage of privileged identities use MFA?", "answer": f"{q_mfa}%", "evidence_status": "Self-reported"},
            {"question_id": "Q-ENC-02", "question": "What data encryption is used?", "answer": crypto, "evidence_status": "Self-reported"},
            {"question_id": "Q-PATCH-03", "question": "Maximum high-severity patch remediation time?", "answer": f"{patch_days} calendar days", "evidence_status": "Self-reported"},
            {"question_id": "Q-SUB-04", "question": "Are all material subcontractors disclosed before changes?", "answer": "On request only" if "SUBOUTSOURCING_NOTICE" in flaws else "Reported during periodic governance reviews", "evidence_status": "Policy statement"},
            {"question_id": "Q-BCP-05", "question": "Is disaster recovery tested jointly with customers?", "answer": "Not routinely" if "RECOVERY_OBJECTIVES" in flaws else "Annual internal exercise; joint exercise on request", "evidence_status": "Self-reported"},
            {"question_id": "Q-IR-06", "question": "How quickly are significant customer-impacting incidents notified?", "answer": "Within five business days following confirmation" if "INCIDENT_NOTICE" in flaws else "As soon as practicable after confirmation", "evidence_status": "Self-reported"},
          ]}
        write_json(output / questionnaire_ref, questionnaire)
        sla_ref = f"evidence/slas/{vendor_id}_sla.json"
        sla = {"document_id": f"{vendor_id}-SLA", "vendor_id": vendor_id, "synthetic": True,
               "availability_target_pct": 99.9, "observed_availability_pct": uptime,
               "p1_response_target_minutes": 60, "observed_p1_response_minutes": p1_minutes,
               "recovery_time_objective_hours": rto, "recovery_point_objective_hours": rpo,
               "measurement_note": "Provider-defined availability measurement" if "SERVICE_MONITORING" in flaws else "Monthly measured service availability",
               "measurement_period": "2025 calendar year"}
        write_json(output / sla_ref, sla)
        incidents_ref = f"evidence/incidents/{vendor_id}_incidents.json"
        write_json(output / incidents_ref, {"vendor_id": vendor_id, "synthetic": True, "incidents": incidents})
        contract_ref = f"contracts/{contract_id}_{slug(category)}.md"
        clauses = {
          "C01": "Provider shall deliver the described service to support a fictional bank's important or critical business services. Criticality is a customer assessment, not a regulatory designation of the Provider.",
          "C02": f"Service scope: {category}. Data types: {service_data}. Data classification: {classification}.",
          "C03": f"Primary service locations: {', '.join(geography)}. Additional locations are subject to clause C08.",
          "C04": "Provider shall use reasonable administrative and technical safeguards and share an annual summary upon request.",
          "C05": "Provider shall target 99.9% monthly availability and a 60-minute initial response to priority-one incidents, measured as described in the SLA schedule.",
          "C06": "The parties will discuss service continuity and recovery performance at scheduled supplier reviews.",
          "C07": "Provider shall maintain continuity and security arrangements proportionate to the documented service scope.",
          "C08": "Provider will maintain a register of material subcontractors and make a summary available to Customer on request.",
          "C09": "Customer may request reasonable service performance and security assurance information.",
          "C10": "On termination, the parties will agree a reasonable transition approach in good faith.",
          "C11": "The Provider shall cooperate in the investigation of customer-impacting operational events.",
          "C12": "Material changes will be considered at periodic governance meetings.",
        }
        # Preserve separately identifiable clauses when two issues map to the same baseline clause.
        flaw_refs = []
        for j, flaw in enumerate(flaws):
            cid = f"R{j + 1:02d}"
            clauses[cid] = SCENARIOS[flaw]["contract"]
            flaw_refs.append({"finding_id": f"{vendor_id}-F{j + 1:02d}", "scenario_id": flaw,
                              "evidence_ref": f"{contract_ref}#{cid}", "contract_clause_id": cid,
                              "domain": SCENARIOS[flaw]["domain"],
                              "candidate_frameworks": SCENARIOS[flaw]["candidate_frameworks"],
                              "suggested_remediation": SCENARIOS[flaw]["better"]})
        # Override superseded general clauses explicitly to avoid ambiguous precedence.
        clause_lines = "\n\n".join(f"### {cid}\n{text}" for cid, text in clauses.items())
        sublist = ", ".join(upstream)
        contract_text = f"""# SYNTHETIC SERVICES AGREEMENT | {contract_id}

**FICTIONAL EXERCISE DATA. NOT SIGNED. NOT LEGAL ADVICE.**

Customer: Fictional Regulated Bank (synthetic placeholder)  
Provider: {name}  
Provider ID: {vendor_id}  
Agreement ID: {contract_id}  
Commencement date: 01 January 2025  
Renewal review date: 31 December 2026  
Criticality assessment: {criticality}  
Material subcontractor identifiers: {sublist}

## Services and operative terms

{clause_lines}

## Schedules

- SLA: `{sla_ref}`
- Security questionnaire: `{questionnaire_ref}`
- Illustrative SOC 2 evidence summary: `{soc_ref}`
- Incident record: `{incidents_ref}`

## Order of precedence

In case of conflict, the **specific additional terms R01–R03 override the general terms C01–C12**. This special ordering is part of the fictional contracting scenario.

**End of synthetic unsigned specimen.**
"""
        (output / contract_ref).parent.mkdir(parents=True, exist_ok=True)
        (output / contract_ref).write_text(contract_text, encoding="utf-8")
        references = {"contract": contract_ref, "soc2_summary": soc_ref, "security_questionnaire": questionnaire_ref,
                      "sla": sla_ref, "incident_log": incidents_ref}
        vendor = {"vendor_id": vendor_id, "vendor_name": name, "contract_id": contract_id,
                  "service_category": category, "criticality_classification": criticality,
                  "data_classification": classification, "data_processed": service_data,
                  "geographic_footprint": geography, "subcontractor_dependencies": subdeps,
                  "synthetic_soc2_type_ii_evidence": {"document_ref": soc_ref, "period_start": scope_date,
                       "period_end": scope_end, "mfa_coverage_pct_observed": mfa_pct,
                       "max_high_patch_days_observed": patch_days, "illustrative_only": True},
                  "security_questionnaire_responses": questionnaire["responses"], "sla_metrics": sla,
                  "historical_cybersecurity_incidents": incidents,
                  "control_deficiencies": [{"finding_id": f["finding_id"], "control_domain": f["domain"],
                          "evidence_ref": f["evidence_ref"], "review_status": "Unverified synthetic scenario"} for f in flaw_refs],
                  "supporting_evidence_references": references, "synthetic": True}
        vendors.append(vendor)
        # Ground truth intentionally stored apart from input documents; not fed to extraction models.
        annotations.append({"vendor_id": vendor_id, "contract_id": contract_id, "expected_findings": flaw_refs,
                            "known_cross_document_mfa_conflict": idx % 5 == 0,
                            "additional_observations": {"mfa_coverage_pct": mfa_pct, "patch_days": patch_days,
                                                       "observed_availability_pct": uptime}})
        rows.append({"vendor_id": vendor_id, "vendor_name": name, "contract_id": contract_id,
                     "service_category": category, "criticality": criticality, "data_classification": classification,
                     "geographies": ";".join(geography), "subcontractors": ";".join(upstream),
                     "finding_count": len(flaws), "incident_count": len(incidents),
                     "sla_availability_target_pct": 99.9, "sla_availability_observed_pct": uptime,
                     "contract_path": contract_ref, "vendor_json_path": f"vendors/{vendor_id}.json"})
        write_json(output / "vendors" / f"{vendor_id}.json", vendor)
    with (output / "portfolio.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    write_json(output / "ground_truth" / "expected_findings.json", annotations)
    write_json(output / "portfolio.json", vendors)
    manifest = {"dataset_name": "Synthetic Critical Banking Services TPRM Portfolio", "synthetic": True,
                "seed": seed, "vendor_count": len(vendors), "contract_count": len(rows),
                "categories": {name: 5 for name, *_ in CATEGORIES},
                "finding_count": sum(len(x["expected_findings"]) for x in annotations),
                "contract_documents_are_markdown": True,
                "guidance": "Mappings are candidate review prompts, not regulatory compliance determinations; check applicability and current rule text.",
                "ground_truth_exclusion": "Keep ground_truth/ out of LLM context, retrieval index, and production risk scoring."}
    write_json(output / "manifest.json", manifest)
    readme = """# Fictional critical banking services vendor portfolio

Generated with `python generate_vendor_portfolio.py --output synthetic_tprm --seed 2026`.

All 60 vendors, organisations, events, metrics, contracts and assurance excerpts are **synthetic**. These are *unsigned specimen services agreements*, not genuine legal agreements or auditor-issued SOC 2 Type II reports. No actual banking customer or real vendor is named in the specimens.

## Files
- `contracts/`: 60 Markdown specimen agreements, each deliberately contains 2–3 problematic *additional terms* R01–R03.
- `vendors/`: per-vendor structured JSON including all 12 required attributes.
- `evidence/soc2/`: illustrative Type II-period summaries with scope limitations and sample findings.
- `evidence/questionnaires/`: standardised six-question JSON responses.
- `evidence/slas/`: target and observed metrics plus RTO/RPO.
- `evidence/incidents/`: fictional dated incident logs (zero to two per vendor).
- `portfolio.json`, `portfolio.csv`: combined catalogue and analytics-friendly index.
- `ground_truth/expected_findings.json`: **hold-out answer key** with clause-level evidence anchors and candidate framework tags.
- `manifest.json`: counts and generation settings.

## Intended test design
- Every contract has contract-level weaknesses; **do not expose the hold-out answer key to extraction models**.
- Every fifth vendor shows a self-reported MFA percentage inconsistent with the SOC 2 excerpt, permitting evidence reconciliation tests.
- Reused fictional `SUP-xx` identifiers permit portfolio concentration analytics, independent of contractual flaws.
- Some vendors missed target availability or P1 response levels, and some have incident histories.
- Criticality is a *fictional candidate classification*, not a DORA assessment or regulatory finding.
- Framework tags (DORA, EBA outsourcing, UK PRA/FCA, 2023 US interagency TPRM) are candidate mapping identifiers, **not regulatory thresholds, citations of operative clauses, or legal conclusions**. Recheck the jurisdiction, entity, arrangement and updates before asserting a breach.
- A high-level illustrative SOC 2 note is not a SOC 2 Type II report, and should never be presented as one.

## Sanity check
```bash
python generate_vendor_portfolio.py --output synthetic_tprm --seed 2026
python -m unittest test_vendor_portfolio.py
```
"""
    (output / "README.md").write_text(readme, encoding="utf-8")
    return manifest

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="synthetic_tprm")
    parser.add_argument("--seed", type=int, default=2026)
    args = parser.parse_args()
    print(json.dumps(make(args.seed, Path(args.output)), indent=2))
