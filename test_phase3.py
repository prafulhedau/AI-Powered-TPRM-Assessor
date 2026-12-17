"""Contract risk engine integration, monotonicity and safety tests."""
import copy
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from pydantic import ValidationError
from phase2_extract import Result
from phase3_risk_engine import Policy, score, run, inherent, band

DATA=Path(__file__).resolve().parent/"phase2_output/extracted_records.jsonl"

def load():
    return [Result.model_validate_json(line) for line in DATA.read_text().splitlines() if line.strip()]

class ScoringTests(unittest.TestCase):
    def test_portfolio(self):
        with TemporaryDirectory() as tmp:
            summary=run(DATA,Path(tmp))
            self.assertEqual(summary["contracts_scored"],60)
            cards=json.loads((Path(tmp)/"risk_scorecards.json").read_text())
            self.assertEqual(len(cards),60)
            for c in cards:
                self.assertGreaterEqual(c["inherent_risk"],c["residual_risk"])
                self.assertGreaterEqual(c["residual_risk"],0)
                self.assertLessEqual(c["residual_risk"],100)
                self.assertTrue(c["evidential_findings"])
    def test_more_weaknesses_not_lower_risk(self):
        r=load()[0]
        a=copy.deepcopy(r)
        b=copy.deepcopy(r)
        b.findings=[]
        x,_=score([a],Policy());y,_=score([b],Policy())
        self.assertGreaterEqual(x[0].residual_risk,y[0].residual_risk)
    def test_bad_policy_rejected(self):
        with self.assertRaises(ValidationError): Policy(inherent_weights={"criticality":.3,"data":.3,"service":.2,"dependency":.1})
    def test_deterministic(self):
        rows=load()
        a,_=score(rows,Policy());b,_=score(rows,Policy())
        self.assertEqual([x.model_dump() for x in a],[x.model_dump() for x in b])
    def test_risk_bands(self):
        thresholds=Policy().risk_bands
        self.assertEqual([band(x,thresholds) for x in (0,25,50,75,100)],['Low','Moderate','High','Critical','Critical'])

if __name__=='__main__':unittest.main()
