"""Phase 2 integration and validation tests. Run: python -m unittest test_phase2.py"""
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from pydantic import ValidationError
from phase2_extract import process, evaluate, EvidenceRef, ExtractedAttributes, parse_clauses, SIGNALS

DATA=Path(__file__).resolve().parent/"synthetic_tprm"

class PipelineTests(unittest.TestCase):
    def test_whole_portfolio(self):
        with TemporaryDirectory() as tmp:
            out=Path(tmp)
            summary=process(DATA,out)
            self.assertEqual(summary["contracts_processed"],60)
            self.assertEqual(summary["findings"],135)
            self.assertEqual(summary["contradictions"],12)
            findings=json.loads((out/"findings.json").read_text())
            for f in findings:
                path=DATA/f["evidence"]["document_path"]
                self.assertIn(f["evidence"]["excerpt"],path.read_text())
            accuracy=evaluate(out,DATA/"ground_truth/expected_findings.json")
            self.assertEqual(accuracy["f1"],1.0)
    def test_extra_fields_rejected(self):
        with self.assertRaises(ValidationError):
            EvidenceRef(document_path="x",section="C01",excerpt="minimum length evidence",untrusted="extra")
    def test_negative_clause(self):
        from phase2_extract import re
        neutral="The parties will discuss service continuity and recovery performance at scheduled supplier reviews."
        self.assertFalse(any(re.search(pattern,neutral,re.I|re.S) for _,pattern in SIGNALS))

if __name__=="__main__":
    unittest.main()
