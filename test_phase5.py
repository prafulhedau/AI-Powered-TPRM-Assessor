"""Regression tests for the corrective action plan generator."""
import copy
import csv
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import date
from pydantic import ValidationError
from phase5_remediation import run, CAP, Action, priority, due_days

ROOT=Path(__file__).resolve().parent

class CAPTests(unittest.TestCase):
    def test_full_corpus_and_evidence(self):
        with TemporaryDirectory() as d:
            out=Path(d)
            stats=run(ROOT/'phase3_output/risk_scorecards.json',ROOT/'phase4_output/regulatory_mappings.json',ROOT/'synthetic_tprm',out)
            self.assertEqual(stats['contracts'],60)
            self.assertEqual(stats['actions_created'],328)
            self.assertEqual(stats['letters_sent'],0)
            self.assertEqual(len(list((out/'caps').glob('*.json'))),60)
            self.assertEqual(len(list((out/'letters').glob('*.md'))),60)
            ids=set()
            for file in (out/'caps').glob('*.json'):
                cap=CAP.model_validate_json(file.read_text())
                self.assertEqual(cap.release_state,'DRAFT - not approved for sending')
                self.assertTrue(all(a.regulatory_status=='Unverified candidate only' for a in cap.actions))
                self.assertTrue(all(a.proposed_due_date>cap.assessment_date for a in cap.actions))
                for a in cap.actions:
                    self.assertNotIn(a.action_id,ids)
                    ids.add(a.action_id)
                    self.assertTrue((ROOT/'synthetic_tprm'/a.source_document).exists())
            self.assertEqual(len(ids),328)
            with (out/'remediation_tracker.csv').open() as f:self.assertEqual(len(list(csv.DictReader(f))),328)
    def test_priority_and_dates(self):
        self.assertEqual(priority('MFA_COVERAGE','High'),'P1')
        self.assertEqual(priority('MFA_COVERAGE','Moderate'),'P2')
        self.assertEqual(priority('PATCH_DELAY','Moderate'),'P3')
        self.assertEqual([due_days(x) for x in ('P1','P2','P3')],[15,30,60])
    def test_model_rejects_unapproved_release(self):
        d=json.loads((ROOT/'phase5_output/caps/VND-001_cap.json').read_text())
        d['release_state']='Approved and sent'
        with self.assertRaises(ValidationError):CAP.model_validate(d)
    def test_reject_mapping_out_of_scope(self):
        with TemporaryDirectory() as d:
            folder=Path(d)
            links=json.loads((ROOT/'phase4_output/regulatory_mappings.json').read_text())
            links[0]['contract_id']='CTR-999'
            tampered=folder/'bad.json';tampered.write_text(json.dumps(links))
            with self.assertRaises(ValueError):run(ROOT/'phase3_output/risk_scorecards.json',tampered,ROOT/'synthetic_tprm',folder/'out')

if __name__=='__main__':unittest.main()
