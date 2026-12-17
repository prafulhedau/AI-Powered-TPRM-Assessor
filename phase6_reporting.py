"""Read-only Phase 6 TPRM reporting: validated joins, CSV slices and PDF scorecards.

Inputs from Phases 2-5 only. No live regulatory determination or vendor notification.
"""
from __future__ import annotations
import csv
import io
import json
from collections import Counter, defaultdict
from datetime import date
from html import escape
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid')

class Portfolio(Strict):
    root: str
    scorecards: list[dict]
    mappings: list[dict]
    findings: list[dict]
    actions: list[dict]
    concentration: dict
    caps: dict[str,dict]
    contradictions: list[dict]
    category_by_vendor: dict[str,str]


def read_json(path):
    with path.open(encoding='utf-8') as f: return json.load(f)


def load_portfolio(root: Path) -> Portfolio:
    root = root.resolve()
    paths = {
        'scorecards': root/'phase3_output/risk_scorecards.json',
        'mappings': root/'phase4_output/regulatory_mappings.json',
        'findings': root/'phase2_output/findings.json',
        'contradictions': root/'phase2_output/contradictions.json',
        'concentration': root/'phase3_output/concentration.json'
    }
    for name, p in paths.items():
        if not p.is_file(): raise FileNotFoundError(f'{name}: expected {p}')
    cols = ['vendor_id','contract_id','action_id','issue_code','priority','due_date','vendor_owner_role','evidence_ref','regulatory_candidates','action_status']
    with (root/'phase5_output/remediation_tracker.csv').open(newline='',encoding='utf-8') as f:
        reader = csv.DictReader(f); actions = list(reader)
        if not set(cols).issubset(reader.fieldnames or []):raise ValueError('Invalid remediation tracker schema')
    caps = {}
    for p in sorted((root/'phase5_output/caps').glob('*_cap.json')):
        obj = read_json(p)
        if obj['vendor_id'] in caps: raise ValueError('Duplicate CAP vendor')
        caps[obj['vendor_id']] = obj
    cards = read_json(paths['scorecards'])
    mappings = read_json(paths['mappings'])
    findings = read_json(paths['findings'])
    contradictions = read_json(paths['contradictions'])
    concentration = read_json(paths['concentration'])
    # Parse the independent Phase 2 extraction output for categories. Do not use ground truth.
    records = []
    with (root/'phase2_output/extracted_records.jsonl').open(encoding='utf-8') as f:
        for line in f:
            if line.strip():records.append(json.loads(line))
    categories = {r['vendor_id']:r['attributes']['service_category'] for r in records}
    ids = {c['vendor_id'] for c in cards}
    if len(ids)!=len(cards):raise ValueError('Non-unique vendor scorecards')
    if not ids or ids!=set(caps) or ids!=set(categories):raise ValueError('Missing CAP or category for a vendor')
    if any(a['vendor_id'] not in ids for a in actions):raise ValueError('Unrecognised action vendor')
    if any(m['vendor_id'] not in ids for m in mappings):raise ValueError('Unrecognised mapping vendor')
    if any(f['vendor_id'] not in ids for f in findings):raise ValueError('Unrecognised finding vendor')
    if any(c['vendor_id'] not in ids for c in contradictions):raise ValueError('Unrecognised contradiction vendor')
    if len({a['action_id'] for a in actions})!=len(actions):raise ValueError('Duplicate CAP action ID')
    for c in cards:
        if c['contract_id']!=caps[c['vendor_id']]['contract_id']:raise ValueError('Mismatched CAP contract ID')
    for m in mappings:
        if m['confirmed_breach'] or m['regulation_text_verified']:
            raise ValueError('Unexpected verified/breach flag in synthetic report; review source preprocessing')
    return Portfolio(root=str(root),scorecards=cards,mappings=mappings,findings=findings, actions=actions,
                     concentration=concentration,caps=caps,contradictions=contradictions,category_by_vendor=categories)


def frame_rows(p:Portfolio):
    action_counts = Counter(a['vendor_id'] for a in p.actions)
    mapping_counts = Counter(m['vendor_id'] for m in p.mappings)
    contradictions = Counter(c['vendor_id'] for c in p.contradictions)
    return [{**{k:c[k] for k in ['vendor_id','contract_id','vendor_name','inherent_risk','residual_risk','risk_band','concentration_exposure','assessment_status']},
             'service_category':p.category_by_vendor[c['vendor_id']],
             'CAP_actions':action_counts[c['vendor_id']],
             'mapping_links':mapping_counts[c['vendor_id']],
             'contradictions':contradictions[c['vendor_id']]}
            for c in p.scorecards]


def summarise(p:Portfolio, selected_ids=None):
    allowed = {c['vendor_id'] for c in p.scorecards} if selected_ids is None else set(selected_ids)
    rows = [r for r in frame_rows(p) if r['vendor_id'] in allowed]
    actions = [a for a in p.actions if a['vendor_id'] in allowed]
    mappings = [m for m in p.mappings if m['vendor_id'] in allowed]
    return {
        'vendors':len(rows),'average_inherent':round(sum(x['inherent_risk'] for x in rows)/len(rows),2) if rows else 0,
        'average_residual':round(sum(x['residual_risk'] for x in rows)/len(rows),2) if rows else 0,
        'bands':dict(Counter(x['risk_band'] for x in rows)), 'CAP_actions':len(actions),
        'Priority_1':sum(a['priority']=='P1' for a in actions), 'Priority_2':sum(a['priority']=='P2' for a in actions),
        'Priority_3':sum(a['priority']=='P3' for a in actions), 'candidate_regulatory_links':len(mappings),
        'contradictions':sum(1 for c in p.contradictions if c['vendor_id'] in allowed),
        'confirmed_breaches':0, 'approved_CAPs':0,
    }


def as_csv(rows: list[dict]) -> bytes:
    if not rows:return b''
    text = io.StringIO()
    writer = csv.DictWriter(text, fieldnames=list(rows[0].keys()))
    writer.writeheader();writer.writerows(rows)
    return text.getvalue().encode('utf-8-sig')


def safe_para(text):return escape(str('' if text is None else text)).replace('\n','<br/>')

NAVY = colors.HexColor('#16324F')
TEAL = colors.HexColor('#167D8D')
PALE = colors.HexColor('#ECF3F7')
GREY = colors.HexColor('#566272')

def styles():
    base = getSampleStyleSheet()
    base.add(ParagraphStyle(name='HeroTP',parent=base['Title'],fontName='Helvetica-Bold',fontSize=19,leading=24,textColor=NAVY,spaceAfter=10))
    base.add(ParagraphStyle(name='HeadTP',parent=base['Heading2'],fontName='Helvetica-Bold',fontSize=11,leading=14,textColor=NAVY,spaceBefore=14,spaceAfter=7))
    base.add(ParagraphStyle(name='BodyTP',parent=base['BodyText'],fontSize=8.5,leading=12,spaceAfter=7))
    base.add(ParagraphStyle(name='SmallTP',parent=base['BodyText'],fontSize=7.2,leading=10,spaceAfter=4))
    base.add(ParagraphStyle(name='CellTP',parent=base['BodyText'],fontSize=7.7,leading=10))
    base.add(ParagraphStyle(name='TableHeadTP',parent=base['BodyText'],fontName='Helvetica-Bold',fontSize=8,leading=10,textColor=colors.white))
    return base


def page_header(canvas,doc):
    canvas.saveState(); w,h=A4
    canvas.setStrokeColor(colors.HexColor('#D4E2E9'));canvas.line(18*mm,18*mm,w-18*mm,18*mm)
    canvas.setFont('Helvetica',7);canvas.setFillColor(GREY)
    canvas.drawString(18*mm,13*mm,'SYNTHETIC TPRM | INTERNAL TRAINING | DRAFT / NOT FOR REGULATORY RELIANCE')
    canvas.drawRightString(w-18*mm,13*mm,f'Page {doc.page}')
    canvas.restoreState()


def table(headers,data,widths,st):
    cells = [[Paragraph(safe_para(h),st['TableHeadTP']) for h in headers]]
    for row in data:
        cells.append([Paragraph(safe_para(x),st['CellTP']) for x in row])
    t=Table(cells,colWidths=widths,repeatRows=1,hAlign='LEFT')
    t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),NAVY),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,PALE]),
            ('VALIGN',(0,0),(-1,-1),'MIDDLE'),('TOPPADDING',(0,0),(-1,-1),7),('BOTTOMPADDING',(0,0),(-1,-1),7),
            ('LEFTPADDING',(0,0),(-1,-1),7),('RIGHTPADDING',(0,0),(-1,-1),7),
            ('LINEBELOW',(0,0),(-1,0),1,TEAL)]))
    return t


def pdf_from_story(story) -> bytes:
    stream=io.BytesIO()
    doc=SimpleDocTemplate(stream,pagesize=A4,leftMargin=19*mm,rightMargin=19*mm,
                          topMargin=20*mm,bottomMargin=23*mm,title='Synthetic TPRM Risk Report',author='Synthetic TPRM Project')
    doc.build(story,onFirstPage=page_header,onLaterPages=page_header)
    return stream.getvalue()


def portfolio_pdf(p:Portfolio,selected_ids=None) -> bytes:
    st=styles();summary=summarise(p,selected_ids)
    allowed = {c['vendor_id'] for c in p.scorecards} if selected_ids is None else set(selected_ids)
    rows=sorted((x for x in frame_rows(p) if x['vendor_id'] in allowed),key=lambda x:(-x['residual_risk'],x['vendor_id']))
    story=[Paragraph('Third-party risk portfolio | Executive report',st['HeroTP']),
           Paragraph('Synthetic critical banking services | data frozen from Phase 2-5 outputs',st['BodyTP']),
           Paragraph('Not an audit opinion. Regulatory mappings are unverified candidate topics; the analysis does not establish a breach. All remediation actions are drafts and require approval.',st['BodyTP']),
           Paragraph('Portfolio overview',st['HeadTP'])]
    summary_rows=[('Vendor contracts',summary['vendors']),('Average inherent risk',f"{summary['average_inherent']:.2f}/100"),
       ('Average residual risk',f"{summary['average_residual']:.2f}/100"),('Proposed CAP actions',summary['CAP_actions']),
       ('Priority 1 proposals',summary['Priority_1']),('Regulatory candidate links',summary['candidate_regulatory_links']),
       ('Evidence contradictions',summary['contradictions']),('Confirmed regulatory breaches',0)]
    story.append(table(['Indicator','Result'],summary_rows,[115*mm,56*mm],st))
    story.append(Paragraph('Risk distribution',st['HeadTP']))
    story.append(table(['Classification','Contracts'],[(s,summary['bands'].get(s,0)) for s in ['Critical','High','Moderate','Low']],[115*mm,56*mm],st))
    story.append(Paragraph('Highest residual risk contracts',st['HeadTP']))
    top=[(r['vendor_id'],r['vendor_name'],f"{r['residual_risk']:.2f}",r['risk_band']) for r in rows[:10]]
    story.append(table(['Vendor','Fictional provider','Residual','Band'],top,[24*mm,91*mm,27*mm,29*mm],st))
    story.append(Spacer(1,9*mm))
    story.append(Paragraph('Methodology and limitations',st['HeadTP']))
    for txt in [
       'Inherent and residual scores are internal demonstration indices, not calibrated default probabilities or regulatory ratings.',
       'Concentration reflects shared fictional supplier links; it is separate from the residual risk measure.',
       'CAP due dates are proposals and not agreed with any provider. No risk acceptance or remedy has been approved.',
       'Regulatory locators need validation against current official text and entity/arrangement-specific applicability.']:
        story.append(Paragraph('- '+safe_para(txt),st['SmallTP']))
    return pdf_from_story(story)


def vendor_pdf(p:Portfolio,vendor_id:str) -> bytes:
    matches=[x for x in p.scorecards if x['vendor_id']==vendor_id]
    if len(matches)!=1:raise ValueError('Unknown or duplicate vendor ID')
    card=matches[0];cap=p.caps[vendor_id];st=styles()
    maps=[m for m in p.mappings if m['vendor_id']==vendor_id]
    findings=[f for f in p.findings if f['vendor_id']==vendor_id]
    contradictions=[c for c in p.contradictions if c['vendor_id']==vendor_id]
    story=[Paragraph('Vendor risk and remediation scorecard',st['HeroTP']),
           Paragraph(f"{safe_para(card['vendor_name'])} | {vendor_id} | {safe_para(card['contract_id'])}",st['BodyTP']),
           Paragraph('FICTIONAL DATA. This is a draft internal review record and not a regulatory determination or approved remediation letter.',st['BodyTP'])]
    story.append(table(['Risk dimension','Current model output'],[
        ('Service category',p.category_by_vendor[vendor_id]),('Risk band',card['risk_band']),
        ('Inherent risk',f"{card['inherent_risk']:.2f}/100"),('Residual risk',f"{card['residual_risk']:.2f}/100"),
        ('Concentration exposure',f"{card['concentration_exposure']:.2f}/100"),
        ('Assessment status',card['assessment_status']),('Draft actions',len(cap['actions'])),('Evidence contradictions',len(contradictions))],
        [60*mm,111*mm],st))
    story.append(Paragraph('Contractual findings and citations',st['HeadTP']))
    if findings:
        for f in findings:
            ev=f['evidence']
            story.append(KeepTogether([Paragraph(f"<b>{safe_para(f['issue_code'])}</b> | {safe_para(ev['document_path'])} #{safe_para(ev['section'])}",st['SmallTP']),
                Paragraph(safe_para(ev['excerpt'][:320]),st['SmallTP'])]))
    else:story.append(Paragraph('No contractual findings in the current extracted record.',st['BodyTP']))
    story.append(Paragraph('Corrective action plan | Proposals only',st['HeadTP']))
    for a in cap['actions']:
        story.append(KeepTogether([
            Paragraph(f"<b>{safe_para(a['action_id'])} | {safe_para(a['issue_code'])} | {safe_para(a['priority'])}</b>",st['SmallTP']),
            Paragraph('Action: '+safe_para(a['action']),st['SmallTP']),
            Paragraph('Proposed due: '+safe_para(a['proposed_due_date'])+' | Evidence required: '+safe_para(a['requested_completion_evidence']),st['SmallTP']),
            Paragraph('Evidence: '+safe_para(a['source_document'])+' #'+safe_para(a['source_section']),st['SmallTP'])]))
    story.append(Paragraph('Regulatory mapping | Unverified candidate references',st['HeadTP']))
    # Do not paginate all duplicate links. Present unique framework/locator pairs; full audit rows in CSV.
    unique=sorted({(m['framework_code'],m['provision_locator']) for m in maps})
    chunks=[unique[i:i+15] for i in range(0,len(unique),15)]
    for chunk in chunks:
        story.append(table(['Framework','Candidate locator'],chunk,[43*mm,128*mm],st))
    story.append(Paragraph('Approval state',st['HeadTP']))
    story.append(Paragraph('TPRM: Pending | Legal: Pending | Compliance: Pending | Business service owner: Pending. No letters sent, no breaches confirmed.',st['BodyTP']))
    return pdf_from_story(story)


def generate_static_reports(root:Path,out:Path):
    p=load_portfolio(root);out.mkdir(parents=True,exist_ok=True)
    (out/'executive_portfolio_report.pdf').write_bytes(portfolio_pdf(p))
    (out/'all_vendors.csv').write_bytes(as_csv(frame_rows(p)))
    (out/'all_remediation_actions.csv').write_bytes(as_csv(p.actions))
    (out/'all_regulatory_links.csv').write_bytes(as_csv([{
           'vendor_id':m['vendor_id'],'issue_code':m['issue_code'],'framework_code':m['framework_code'],
           'locator':m['provision_locator'],'evidence_path':m['source_evidence']['path'],
           'evidence_section':m['source_evidence']['section'],'scope':m['applicability_status'],
           'verified':m['regulation_text_verified'],'confirmed_breach':m['confirmed_breach']}
        for m in p.mappings]))
    (out/'sample_vendor_VND-001.pdf').write_bytes(vendor_pdf(p,'VND-001'))
    data=summarise(p)
    (out/'report_manifest.json').write_text(json.dumps({'report_type':'synthetic, read-only','portfolio':data,
       'generated_reports':5,'regulatory_text_verified':False,'letters_sent':0},indent=2)+'\n')
    return data

if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser()
    parser.add_argument('--root',type=Path,default=Path(__file__).resolve().parent)
    parser.add_argument('--output',type=Path,default=Path('phase6_output'))
    a=parser.parse_args()
    print(json.dumps(generate_static_reports(a.root,a.output),indent=2))
