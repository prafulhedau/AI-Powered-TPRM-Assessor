"""HMAC-chained service event log. Demonstration of tamper evidence, not reviewer identity proof.

The storage account remains privileged and can replace the entire DB. Production
needs external WORM storage, KMS-backed signing and authenticated event provenance.
"""
from __future__ import annotations
import argparse
import hashlib
import hmac
import json
import os
import sqlite3
from datetime import datetime,timezone
from pathlib import Path

DDL='''
CREATE TABLE IF NOT EXISTS events (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 previous_digest TEXT NOT NULL,
 event_json TEXT NOT NULL,
 digest TEXT NOT NULL,
 inserted_utc TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS prevent_event_mutation BEFORE UPDATE ON events
 BEGIN SELECT RAISE(ABORT, 'immutable event'); END;
CREATE TRIGGER IF NOT EXISTS prevent_event_deletion BEFORE DELETE ON events
 BEGIN SELECT RAISE(ABORT, 'immutable event'); END;
'''

def connect(path:Path):
    conn=sqlite3.connect(path,timeout=20,isolation_level=None)
    conn.execute('PRAGMA journal_mode=WAL')
    conn.execute('PRAGMA busy_timeout=20000')
    conn.executescript(DDL)
    return conn

def digest(key:bytes,prev:str,payload:str):
    return hmac.new(key,(prev+'\n'+payload).encode('utf-8'),hashlib.sha256).hexdigest()

def append_event(db:Path,key:bytes,event:dict):
    if len(key)<32:raise ValueError('HMAC key length must be at least 32 bytes')
    if event.get('kind') not in {'BATCH_RELEASE','PIPELINE_FAILURE','ACCESS_DENIED','DATA_QUALITY_EXCEPTION'}:
        raise ValueError('Only restricted machine service events are supported; this is not a human approval system')
    data=json.dumps(event,separators=(',',':'),sort_keys=True)
    with connect(db) as c:
        c.execute('BEGIN IMMEDIATE')
        row=c.execute('SELECT digest FROM events ORDER BY id DESC LIMIT 1').fetchone()
        prev=row[0] if row else 'GENESIS'
        h=digest(key,prev,data)
        c.execute('INSERT INTO events(previous_digest,event_json,digest,inserted_utc) VALUES(?,?,?,?)',
                  (prev,data,h,datetime.now(timezone.utc).isoformat()))
        c.execute('COMMIT')
    return h

def verify(db:Path,key:bytes)->dict:
    if len(key)<32:raise ValueError('HMAC key too short')
    expected_prev='GENESIS';total=0
    with connect(db) as c:
        for stored_prev,payload,recorded in c.execute('SELECT previous_digest,event_json,digest FROM events ORDER BY id'):
            total+=1
            if stored_prev!=expected_prev or not hmac.compare_digest(recorded,digest(key,expected_prev,payload)):
                return {'valid':False,'first_invalid_row_number':total,'events_checked':total}
            expected_prev=recorded
    return {'valid':True,'events_checked':total,'latest_digest':expected_prev}

if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('--db',required=True,type=Path)
    ap.add_argument('--verify',action='store_true')
    ap.add_argument('--record-release',help='Path to release_manifest.json - for service telemetry only, not a reviewer approval')
    args=ap.parse_args()
    key=os.environ.get('TPRM_AUDIT_HMAC_KEY','').encode()
    if len(key)<32:raise SystemExit('TPRM_AUDIT_HMAC_KEY must contain at least 32 characters from secure secrets management')
    if args.verify:print(json.dumps(verify(args.db,key),indent=2))
    elif args.record_release:
        source=Path(args.record_release)
        data=json.loads(source.read_text(encoding='utf-8'))
        reference=data.get('signature') or hashlib.sha256(source.read_bytes()).hexdigest()
        print(append_event(args.db,key,{'kind':'BATCH_RELEASE','manifest_digest_reference':reference}))
    else:ap.error('Choose --verify or --record-release')
