"""Durable job queue for the experimental laptop lab, not a network endpoint.

No worker or MCP access is enabled by this module.  Callers must separately
implement authentication and isolated-worker admission before exposing it.
"""
from __future__ import annotations
import json
from contextlib import closing
import secrets
import sqlite3
import time
from pathlib import Path
from .lab_protocol import decode_job, ProtocolError

MAX_RESULT = 131072
MAX_JOBS = 1000
LEASE_SECONDS = 960  # Exceeds the 900 s signed-exec v2 timeout (and 120 s tests) plus result transfer/cleanup.
# Results (which may contain screenshots or command output) must not pile up
# on the relay: a done job is deleted as soon as its result is read through
# the MCP endpoint, and unread results are swept after one hour. Jobs that
# were never picked up are swept after a day so the queue cannot fill up.
DONE_RETENTION_SECONDS = 3600
STALE_JOB_SECONDS = 24 * 3600

class LabQueue:
    def __init__(self, path: Path):
        self.path = str(path)
        with closing(self._connect()) as db:
            db.execute('''CREATE TABLE IF NOT EXISTS jobs (
                id TEXT PRIMARY KEY, request BLOB NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('pending','leased','done')),
                created INTEGER NOT NULL, lease_until INTEGER,
                lease_id TEXT, result TEXT)''')
            db.execute('CREATE INDEX IF NOT EXISTS jobs_pending ON jobs(state, created, id)')
            columns = {row[1] for row in db.execute('PRAGMA table_info(jobs)')}
            if 'completed_at' not in columns:
                db.execute('ALTER TABLE jobs ADD COLUMN completed_at INTEGER')
            self._cleanup(db, int(time.time()))

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.execute('PRAGMA busy_timeout=5000')
        # Overwrite deleted rows (results may hold screenshots/output) and
        # return freed pages to the OS instead of growing the file forever.
        db.execute('PRAGMA secure_delete=ON')
        db.execute('PRAGMA auto_vacuum=INCREMENTAL')
        return db

    @staticmethod
    def _cleanup(db, now: int) -> None:
        db.execute("DELETE FROM jobs WHERE state='done' AND COALESCE(completed_at, created)<?",
                   (now - DONE_RETENTION_SECONDS,))
        db.execute("DELETE FROM jobs WHERE state='pending' AND created<?",
                   (now - STALE_JOB_SECONDS,))
        db.execute('PRAGMA incremental_vacuum')

    def submit(self, request: bytes, *, now: int | None = None) -> str:
        job = decode_job(request)
        created = int(time.time()) if now is None else now
        with closing(self._connect()) as db:
            try:
                db.execute('BEGIN IMMEDIATE')
                self._cleanup(db, created)
                if db.execute('SELECT COUNT(*) FROM jobs').fetchone()[0] >= MAX_JOBS:
                    raise ProtocolError('queue full')
                db.execute('INSERT INTO jobs(id,request,state,created) VALUES(?,?,?,?)',
                           (job['id'], request, 'pending', created))
                db.execute('COMMIT')
            except sqlite3.IntegrityError as e:
                db.execute('ROLLBACK')
                raise ProtocolError('duplicate job id') from e
            except Exception:
                db.execute('ROLLBACK')
                raise
        return job['id']

    def claim(self, *, now: int | None = None) -> dict | None:
        current = int(time.time()) if now is None else now
        with closing(self._connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                self._cleanup(db, current)
                db.execute("UPDATE jobs SET state='pending',lease_id=NULL,lease_until=NULL WHERE state='leased' AND lease_until<?", (current,))
                row = db.execute("SELECT id,request FROM jobs WHERE state='pending' ORDER BY created,id LIMIT 1").fetchone()
                if not row:
                    db.execute('COMMIT')
                    return None
                lease_id = secrets.token_hex(16)
                db.execute("UPDATE jobs SET state='leased',lease_id=?,lease_until=? WHERE id=?", (lease_id, current + LEASE_SECONDS, row[0]))
                db.execute('COMMIT')
                return {'job': decode_job(row[1]), 'lease_id': lease_id}
            except Exception:
                db.execute('ROLLBACK')
                raise

    def complete(self, job_id: str, lease_id: str, result: dict, *, now: int | None = None) -> None:
        current = int(time.time()) if now is None else now
        if not isinstance(result, dict):
            raise ProtocolError('invalid result')
        try:
            encoded = json.dumps(result, ensure_ascii=False, allow_nan=False, separators=(',', ':'))
        except (TypeError, ValueError, RecursionError) as e:
            raise ProtocolError('invalid result') from e
        if len(encoded.encode('utf-8')) > MAX_RESULT:
            raise ProtocolError('result too large')
        with closing(self._connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                self._cleanup(db, current)
                changed = db.execute("UPDATE jobs SET state='done',result=?,lease_id=NULL,lease_until=NULL,completed_at=? WHERE id=? AND state='leased' AND lease_id=? AND lease_until>=?", (encoded, current, job_id, lease_id, current)).rowcount
                if changed != 1:
                    raise ProtocolError('invalid or expired lease')
                db.execute('COMMIT')
            except Exception:
                db.execute('ROLLBACK')
                raise

    def get(self, job_id: str, *, consume: bool = False, now: int | None = None) -> dict | None:
        current = int(time.time()) if now is None else now
        with closing(self._connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                self._cleanup(db, current)
                row = db.execute('SELECT state,result FROM jobs WHERE id=?', (job_id,)).fetchone()
                if row is not None and consume and row[0] == 'done':
                    # Result delivered: delete it now so screenshots and
                    # command output do not stay on the relay server.
                    db.execute('DELETE FROM jobs WHERE id=?', (job_id,))
                    db.execute('PRAGMA incremental_vacuum')
                db.execute('COMMIT')
            except Exception:
                db.execute('ROLLBACK')
                raise
        return None if row is None else {'state': row[0], 'result': json.loads(row[1]) if row[1] is not None else None}
