"""Unit tests for the synthetic banking TPRM dataset."""
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from generate_vendor_portfolio import make

class PortfolioTests(unittest.TestCase):
    def test_contract_count_and_findings(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            manifest = make(2026, root)
            self.assertEqual(manifest["contract_count"], 60)
            self.assertEqual(manifest["finding_count"], 135)
            portfolio = json.loads((root / "portfolio.json").read_text())
            truth = json.loads((root / "ground_truth/expected_findings.json").read_text())
            self.assertEqual(len({v["vendor_name"] for v in portfolio}), 60)
            self.assertEqual(len({v["service_category"] for v in portfolio}), 12)
            self.assertEqual(len({f["scenario_id"] for t in truth for f in t["expected_findings"]}), 12)
            for vendor, record in zip(portfolio, truth):
                self.assertGreaterEqual(len(record["expected_findings"]), 2)
                contract = root / vendor["supporting_evidence_references"]["contract"]
                text = contract.read_text()
                for finding in record["expected_findings"]:
                    self.assertIn("### " + finding["contract_clause_id"], text)
                self.assertEqual(
                    vendor["security_questionnaire_responses"][0]["answer"] !=
                    str(vendor["synthetic_soc2_type_ii_evidence"]["mfa_coverage_pct_observed"]) + "%",
                    record["known_cross_document_mfa_conflict"])

    def test_deterministic(self):
        with TemporaryDirectory() as x, TemporaryDirectory() as y:
            make(2026, Path(x))
            make(2026, Path(y))
            self.assertEqual((Path(x) / "portfolio.json").read_bytes(),
                             (Path(y) / "portfolio.json").read_bytes())

if __name__ == "__main__":
    unittest.main()
