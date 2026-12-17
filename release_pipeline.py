"""Transactional synthetic-only end-to-end batch runner, with provenance and fail-closed gates."""
from __future__ import annotations
import argparse
import json
import os
import shutil
import tempfile
import uuid
from pathlib import Path
from datetime import date, datetime, timezone
from security import HardeningPolicy, ensure_safe_input, sha256, sign_manifest, readiness_report

REQUIRED = {
 'phase2_output/extracted_records.jsonl',
 'phase3_output/risk_scorecards.json',
 'phase4_output/regulatory_mappings.json',
 'phase5_output/remediation_summary.json',
 'phase6_output/executive_portfolio_report.pdf',
}

def run(source:Path,releases:Path,as_of:str='2026-01-01',policy:HardeningPolicy|None=None,signkey:bytes|None=None):
    """Create a new immutable-by-convention release; never overwrite an earlier one.

    The operating system/storage layer must enforce append-only retention separately.
    """
    policy=policy or HardeningPolicy()
    date.fromisoformat(as_of)
    inspection=ensure_safe_input(source,policy)
    if not releases.exists():releases.mkdir(parents=True,mode=0o700)
    if releases.is_symlink():raise ValueError('Releases directory cannot be symlink')
    releases=releases.resolve()
    if source.resolve().is_relative_to(releases):raise ValueError('Input must not reside inside release directory')
    lock=releases/'.pipeline.lock'
    try:
        fd=os.open(lock,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    except FileExistsError:
        raise RuntimeError('A pipeline release is already running or lock requires investigation')
    stage=None
    try:
        with os.fdopen(fd,'w') as f:f.write(f'pid={os.getpid()}\n')
        stage=Path(tempfile.mkdtemp(prefix='.stage-',dir=releases))
        shutil.copytree(source,stage/'synthetic_tprm',ignore=shutil.ignore_patterns('ground_truth'))
        copied=ensure_safe_input(stage/'synthetic_tprm',policy)
        original_files={f['path']:f['sha256'] for f in inspection['files'] if not f['path'].startswith('ground_truth/')}
        copied_files={f['path']:f['sha256'] for f in copied['files']}
        if original_files!=copied_files:raise ValueError('Staged source differs from approved input inventory')
        from phase2_extract import process
        from phase3_risk_engine import run as risk_run
        from phase4_regulatory_engine import run as reg_run
        from phase5_remediation import run as cap_run
        from phase6_reporting import generate_static_reports
        baseline=process(stage/'synthetic_tprm',stage/'phase2_output',engine='rules')
        if baseline['contracts_processed']!=policy.expected_contracts:raise ValueError('Extraction count does not match expected portfolio')
        scores=risk_run(stage/'phase2_output/extracted_records.jsonl',stage/'phase3_output')
        mapping=reg_run(stage/'phase2_output/findings.json',stage/'synthetic_tprm',stage/'phase4_output',
                        records_file=stage/'phase2_output/extracted_records.jsonl')
        caps=cap_run(stage/'phase3_output/risk_scorecards.json',stage/'phase4_output/regulatory_mappings.json',
                     stage/'synthetic_tprm',stage/'phase5_output',as_of)
        reports=generate_static_reports(stage,stage/'phase6_output')
        for relative in REQUIRED:
            if not (stage/relative).is_file():raise ValueError('Missing release output '+relative)
        if not (scores['contracts_scored']==reports['vendors']==caps['contracts']==policy.expected_contracts):
            raise ValueError('Cross-stage vendor count discrepancy')
        if caps['actions_created'] != reports['CAP_actions']:raise ValueError('Action counts disagree')
        if mapping['confirmed_breaches'] != 0:raise ValueError('Regulatory certainty gate failed')
        source_hashes=[{'path':str(f.relative_to(stage)),'sha256':sha256(f),'bytes':f.stat().st_size}
                       for f in sorted(stage.rglob('*')) if f.is_file() and 'ground_truth' not in f.parts]
        manifest={'release_schema':'1.0','release_kind':'synthetic_training_only',
                  'run_utc':datetime.now(timezone.utc).isoformat(), 'as_of':as_of,
                  'source_inventory_sha256':inspection['inventory_sha256'],
                  'input_count':inspection['contract_count'], 'stages':{'extraction':baseline,
                  'risk_scoring':scores,'regulatory_mapping':mapping,'remediation':caps,'reporting':reports},
                  'generated_files':source_hashes,'production_readiness':readiness_report()}
        signed=sign_manifest(manifest,signkey)
        (stage/'release_manifest.json').write_text(json.dumps(signed,indent=2)+'\n')
        # Finally make all output files owner-only. Directory permissions are deployment-specific.
        for f in stage.rglob('*'):
            if f.is_file():f.chmod(0o600)
            if f.is_dir():f.chmod(0o700)
        ident='snapshot_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'_'+uuid.uuid4().hex[:8]
        final=releases/ident
        stage.rename(final)  # same-filesystem atomic directory rename
        stage=None
        return {'release':str(final),'source_sha256':inspection['inventory_sha256'],
                'contracts':policy.expected_contracts,'remediation_actions':caps['actions_created'],
                'signed':bool(signkey),'production_approved':False}
    finally:
        if stage is not None and stage.exists():shutil.rmtree(stage)
        lock.unlink(missing_ok=True)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source',type=Path,required=True)
    p.add_argument('--releases',type=Path,required=True)
    p.add_argument('--as-of',default='2026-01-01')
    p.add_argument('--production',action='store_true',help='Always fails until independent safety/review provisions are completed')
    args=p.parse_args()
    if args.production:raise SystemExit('REFUSED: Current system is not approved to process real vendor data or regulatory determinations')
    key=os.getenv('TPRM_RELEASE_SIGNING_KEY')
    if key is not None and len(key)<32:raise SystemExit('REFUSED: signing secret must be at least 32 characters')
    print(json.dumps(run(args.source,args.releases,args.as_of,signkey=key.encode() if key else None),indent=2))
