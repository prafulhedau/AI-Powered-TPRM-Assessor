"""Regression tests for the regulatory candidate mapping engine."""
import json
import copy
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from pydantic import ValidationError
from phase4_regulatory_engine import run, Context, RegulatoryMapping

HERE=Path(__file__).resolve().parent

class RegulatoryMappingTests(unittest.TestCase):
    def test_full_pipeline(self):
        with TemporaryDirectory() as tmp:
            out=Path(tmp)
            result=run(HERE/"phase2_output/findings.json",HERE/"synthetic_tprm",out,records_file=HERE/"phase2_output/extracted_records.jsonl")
            self.assertEqual(result["input_findings"],328)
            self.assertEqual(result["mapped_links"],1064)
            self.assertEqual(result["confirmed_breaches"],0)
            data=json.loads((out/"regulatory_mappings.json").read_text())
            self.assertEqual(len(data),1064)
            self.assertTrue(all(not x["confirmed_breach"] and not x["regulation_text_verified"] for x in data))
            self.assertTrue(any(x["framework_code"]=="PRA_SS1_21" for x in data))
            self.assertTrue(any(x["framework_code"]=="FCA_SYSC" for x in data))
            self.assertTrue(any(x["framework_code"]=="US_INTERAGENCY" for x in data))
    def test_framework_filter(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            ctx=Context(bank_type="EU_financial_entity",applicable_frameworks=["DORA"],service_designation="critical_or_important")
            inp=root/"context.json";inp.write_text(ctx.model_dump_json())
            stats=run(HERE/"phase2_output/findings.json",HERE/"synthetic_tprm",root/"out",inp)
            self.assertEqual(stats["mapped_links"],135)
            self.assertTrue(all(x=="DORA" for x in stats["by_framework"]))
    def test_scope_cannot_be_confirmed_breach(self):
        with self.assertRaises(ValidationError):
            RegulatoryMapping.model_validate({"confirmed_breach":True})
    def test_tampered_excerpt_fails(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            findings=json.loads((HERE/"phase2_output/findings.json").read_text())
            findings[0]["evidence"]["excerpt"]="invented evidence excerpt not in contract"
            altered=root/"tampered.json";altered.write_text(json.dumps([findings[0]]))
            with self.assertRaises(ValueError):run(altered,HERE/"synthetic_tprm",root/"out")

if __name__=="__main__":unittest.main()
