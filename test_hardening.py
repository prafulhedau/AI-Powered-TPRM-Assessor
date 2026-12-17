"""Negative and integration checks for restricted synthetic pilot posture."""
import copy
import json
import sqlite3
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from pydantic import ValidationError

from security import HardeningPolicy, ensure_safe_input, sign_manifest,verify_manifest,verify_release_snapshot,readiness_report,sha256
from audit_ledger import append_event,verify

ROOT=Path(__file__).resolve().parent
SRC=ROOT/'synthetic_tprm'
KEY=b'local-test-signing-key-change-for-real-use-00001'

class SecurityChecks(unittest.TestCase):
    def test_valid_supply_and_manifest(self):
        x=ensure_safe_input(SRC,HardeningPolicy())
        self.assertEqual(x['contract_count'],60)
        self.assertGreater(x['file_count'],300)
        signed=sign_manifest({'root_hash':x['inventory_sha256']},KEY)
        self.assertTrue(verify_manifest(signed,KEY))
        signed['manifest']['root_hash']='tampered'
        self.assertFalse(verify_manifest(signed,KEY))

    def test_block_production_request(self):
        with self.assertRaises(ValidationError):HardeningPolicy(deployment_mode='production',synthetic_only=False)
        self.assertFalse(readiness_report()['real_data_production_approved'])

    def test_reject_symlinks_unsupported(self):
        with TemporaryDirectory() as tmp:
            r=Path(tmp);(r/'manifest.json').write_text(json.dumps({'synthetic':True,'contract_count':60}))
            (r/'evil.txt').write_text('x')
            with self.assertRaises(ValueError):ensure_safe_input(r,HardeningPolicy())
            (r/'evil.txt').unlink()
            (r/'evidence').symlink_to(SRC,target_is_directory=True)
            with self.assertRaises(ValueError):ensure_safe_input(r,HardeningPolicy())

    def test_tamper_evident_log(self):
        with TemporaryDirectory() as tmp:
            db=Path(tmp)/'ledger.db'
            append_event(db,KEY,{'kind':'BATCH_RELEASE','release_id':'synthetic-001'})
            append_event(db,KEY,{'kind':'DATA_QUALITY_EXCEPTION','record':'synthetic-002'})
            self.assertEqual(verify(db,KEY)['events_checked'],2)
            with sqlite3.connect(db) as conn:
                with self.assertRaises(sqlite3.DatabaseError):conn.execute('DELETE FROM events WHERE id=1')
            self.assertTrue(verify(db,KEY)['valid'])
            self.assertFalse(verify(db,b'wrong-key-that-is-long-enough-for-validation')['valid'])

    def test_signed_snapshot_detects_file_tampering(self):
        with TemporaryDirectory() as tmp:
            r=Path(tmp)
            (r/'summary.json').write_text('"valid synthetic snapshot"')
            payload={'generated_files':[{'path':'summary.json','sha256':sha256(r/'summary.json'),'bytes':(r/'summary.json').stat().st_size}]}
            signed=sign_manifest(payload,KEY)
            (r/'release_manifest.json').write_text(json.dumps(signed))
            self.assertTrue(verify_release_snapshot(r,KEY))
            (r/'summary.json').write_text('"tampered"')
            with self.assertRaises(ValueError):verify_release_snapshot(r,KEY)

    def test_realistic_locked_session(self):
        import ast
        code=(ROOT/'phase6_dashboard.py').read_text()
        self.assertIn("if os.environ.get('TPRM_DEMO_MODE') != '1'",code)
        self.assertIn('st.user.is_logged_in',code)
        self.assertIn('st.stop()',code)
        ast.parse(code)

if __name__=='__main__':unittest.main()
