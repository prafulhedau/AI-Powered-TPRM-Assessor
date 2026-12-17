"""Phase 6 integration checks against frozen synthetic records."""
import csv
import io
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from pypdf import PdfReader
from phase6_reporting import load_portfolio, frame_rows, summarise, as_csv, vendor_pdf, portfolio_pdf, generate_static_reports

ROOT=Path(__file__).resolve().parent

class DashboardReportingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.p=load_portfolio(ROOT)

    def test_cardinality_join(self):
        p=self.p
        self.assertEqual(len(p.scorecards),60)
        self.assertEqual(len(p.caps),60)
        self.assertEqual(len(p.findings),135)
        self.assertEqual(len(p.actions),328)
        self.assertEqual(len(p.contradictions),12)
        self.assertEqual(len(p.mappings),1064)
        self.assertEqual(len(frame_rows(p)),60)
        self.assertTrue(all(not m['confirmed_breach'] and not m['regulation_text_verified'] for m in p.mappings))

    def test_filtered_totals_are_not_portfolio_totals(self):
        s=summarise(self.p,{'VND-001'})
        self.assertEqual(s['vendors'],1)
        self.assertEqual(s['CAP_actions'],len(self.p.caps['VND-001']['actions']))
        self.assertEqual(s['confirmed_breaches'],0)
        self.assertEqual(summarise(self.p,set())['vendors'],0)

    def test_pdf_programmatically_parses(self):
        pdf=portfolio_pdf(self.p)
        reader=PdfReader(io.BytesIO(pdf))
        self.assertGreaterEqual(len(reader.pages),1)
        data=''.join(x.extract_text() or '' for x in reader.pages)
        self.assertIn('Confirmed regulatory breaches',data)
        self.assertIn('1064',data)
        individual=PdfReader(io.BytesIO(vendor_pdf(self.p,'VND-001')))
        content=''.join(x.extract_text() or '' for x in individual.pages)
        self.assertIn('VND-001',content)
        self.assertIn('CAP-',content)
        self.assertIn('Unverified candidate references',content)

    def test_pdf_all_vendors(self):
        for c in self.p.scorecards:
            b=vendor_pdf(self.p,c['vendor_id'])
            self.assertTrue(b.startswith(b'%PDF-'))

    def test_csv_record_count(self):
        content=as_csv(frame_rows(self.p)).decode('utf-8-sig')
        self.assertEqual(len(list(csv.DictReader(io.StringIO(content)))),60)

    def test_static_export(self):
        with TemporaryDirectory() as d:
            stats=generate_static_reports(ROOT,Path(d))
            self.assertEqual(stats['vendors'],60)
            with (Path(d)/'all_remediation_actions.csv').open(encoding='utf-8-sig') as f:
                self.assertEqual(len(list(csv.DictReader(f))),328)
            self.assertTrue((Path(d)/'executive_portfolio_report.pdf').exists())

if __name__=='__main__':unittest.main()
