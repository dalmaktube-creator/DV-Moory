"""Durable job queue for the experimental laptop lab, not a network endpoint.

No worker or MCP access is enabled by this module.  Callers must separately
implement authentication and isolated-worker admission before exposing it.

Two lanes share the table but never each other's work:

* ``normal`` -- every action except ``desktop_signed``; the historical lane,
  claimed by a poll with an empty body ``{}`` for backward compatibility.
* ``control`` -- only ``desktop_signed`` emergency jobs.  A control job can
  be claimed while a normal job is leased/running, gets a short 60 s lease,
  and at most 20 control jobs may wait pending, so emergency traffic can
  neither starve behind nor flood the normal lane.

Live channel: a job claimed for the live WebSocket (``live=1``) that is
still leased when its lease expires, or whose connection drops mid-run,
moves to state ``unknown`` instead of returning to ``pending`` -- it may
already have executed, so it is never handed out again automatically.
Its result reports ``unknown: true``; a late ``complete`` presenting the
original lease (the worker finishing after a reconnect, or delivering by
the HTTP fallback) still resolves it to ``done``.  Reading an unknown
result does not delete it, so that late resolution stays possible until
the one-hour sweep.  Completing an already-done job with its original
lease is a harmless no-op, so a result delivered twice (live + HTTP
fallback after a lost acknowledgement) cannot corrupt the queue.

Cancellation: when a control job completes successfully (result ``ok`` is
exactly ``True``) and its result carries ``data.cancel_target`` naming
another job, that target is cancelled atomically in the same transaction --
whether it was still ``pending`` (it will never be handed out) or already
``leased``/running.  The target moves to state ``cancelled`` with a
synthetic ``cancelled`` result, so whoever polls it learns immediately
instead of waiting for the killed worker.  A late ``complete`` from that
worker, presenting the lease it was issued, is then a harmless no-op: it
neither overwrites the cancelled result nor disturbs the queue.  A
``complete`` with any other lease on a cancelled job is rejected.
"""
from __future__ import annotations
import hmac
import json
from contextlib import closing
import re
import secrets
import sqlite3
import time
from pathlib import Path
from .lab_protocol import decode_job, ProtocolError

MAX_RESULT = 262144
MAX_JOBS = 1000
# Byte budget alongside the job-count cap: payloads may now reach 500 KB,
# so bound total queued request bytes instead of letting 1000 large jobs
# fill the relay disk.
MAX_QUEUE_BYTES = 64 * 1024 * 1024
LEASE_SECONDS = 960  # Exceeds the 900 s signed-exec v2 timeout (and 120 s tests) plus result transfer/cleanup.
CONTROL_LEASE_SECONDS = 60  # Emergency control must finish fast or be retried by a fresh claim.
MAX_CONTROL_PENDING = 20
CONTROL_ACTION = 'desktop_signed'
LANES = ('normal', 'control')
_JOB_ID = re.compile(r'[a-f0-9]{32}\Z')
# Results (which may contain screenshots or command output) must not pile up
# on the relay: a done job is deleted as soon as its result is read through
# the MCP endpoint, and unread results are swept after one hour. Jobs that
# were never picked up are swept after a day so the queue cannot fill up.
# Cancelled jobs follow the same retention as done jobs.
DONE_RETENTION_SECONDS = 3600
STALE_JOB_SECONDS = 24 * 3600

_SCHEMA = '''CREATE TABLE {name} (
    id TEXT PRIMARY KEY, request BLOB NOT NULL,
    lane TEXT NOT NULL DEFAULT 'normal' CHECK(lane IN ('normal','control')),
    state TEXT NOT NULL CHECK(state IN ('pending','leased','done','cancelled','unknown')),
    created INTEGER NOT NULL, lease_until INTEGER,
    lease_id TEXT, result TEXT, completed_at INTEGER,
    live INTEGER NOT NULL DEFAULT 0)'''


def lane_for_action(action: str) -> str:
    return 'control' if action == CONTROL_ACTION else 'normal'


class LabQueue:
    def __init__(self, path: Path):
        self.path = str(path)
        with closing(self._connect()) as db:
            # BEGIN IMMEDIATE also serializes the one-time schema migration
            # when the gateway and MCP processes open the same database.
            db.execute('BEGIN IMMEDIATE')
            try:
                self._ensure_schema(db)
                self._cleanup(db, int(time.time()))
                db.execute('COMMIT')
            except Exception:
                db.execute('ROLLBACK')
                raise

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.execute('PRAGMA busy_timeout=5000')
        # Overwrite deleted rows (results may hold screenshots/output) and
        # return freed pages to the OS instead of growing the file forever.
        db.execute('PRAGMA secure_delete=ON')
        db.execute('PRAGMA auto_vacuum=INCREMENTAL')
        return db

    @staticmethod
    def _create_indexes(db) -> None:
        db.execute('CREATE INDEX IF NOT EXISTS jobs_pending ON jobs(state, created, id)')
        db.execute('CREATE INDEX IF NOT EXISTS jobs_lane_pending ON jobs(lane, state, created, id)')

    @classmethod
    def _ensure_schema(cls, db) -> None:
        row = db.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='jobs'").fetchone()
        if row is None:
            db.execute(_SCHEMA.format(name='jobs'))
            cls._create_indexes(db)
            return
        columns = {r[1] for r in db.execute('PRAGMA table_info(jobs)')}
        if {'lane', 'completed_at', 'live'} <= columns and "'cancelled'" in (row[0] or '') \
                and "'unknown'" in (row[0] or ''):
            cls._create_indexes(db)
            return
        # Migrate a pre-lane / pre-cancelled database in place, preserving
        # every job.  SQLite cannot widen a CHECK constraint, so rebuild.
        cursor = db.execute('SELECT * FROM jobs')
        names = [d[0] for d in cursor.description]
        rows = [dict(zip(names, values)) for values in cursor.fetchall()]
        db.execute('DROP TABLE IF EXISTS jobs_migration_new')
        db.execute(_SCHEMA.format(name='jobs_migration_new'))
        for old in rows:
            lane = old.get('lane')
            if lane not in LANES:
                try:
                    lane = lane_for_action(decode_job(old['request'])['action'])
                except Exception:
                    lane = 'normal'
            db.execute(
                'INSERT INTO jobs_migration_new'
                '(id,request,lane,state,created,lease_until,lease_id,result,completed_at,live)'
                ' VALUES(?,?,?,?,?,?,?,?,?,?)',
                (old['id'], old['request'], lane, old['state'], old['created'],
                 old.get('lease_until'), old.get('lease_id'), old.get('result'),
                 old.get('completed_at'), old.get('live') or 0))
        db.execute('DROP TABLE jobs')
        db.execute('ALTER TABLE jobs_migration_new RENAME TO jobs')
        cls._create_indexes(db)

    @staticmethod
    def _cleanup(db, now: int) -> None:
        db.execute("DELETE FROM jobs WHERE state IN ('done','cancelled','unknown')"
                   " AND COALESCE(completed_at, created)<?",
                   (now - DONE_RETENTION_SECONDS,))
        db.execute("DELETE FROM jobs WHERE state='pending' AND created<?",
                   (now - STALE_JOB_SECONDS,))
        db.execute('PRAGMA incremental_vacuum')

    def submit(self, request: bytes, *, now: int | None = None) -> str:
        job = decode_job(request)
        lane = lane_for_action(job['action'])
        created = int(time.time()) if now is None else now
        with closing(self._connect()) as db:
            try:
                db.execute('BEGIN IMMEDIATE')
                self._cleanup(db, created)
                if db.execute('SELECT COUNT(*) FROM jobs').fetchone()[0] >= MAX_JOBS:
                    raise ProtocolError('queue full')
                queued = db.execute(
                    "SELECT COALESCE(SUM(LENGTH(request)),0) FROM jobs WHERE state IN ('pending','leased')").fetchone()[0]
                if queued + len(request) > MAX_QUEUE_BYTES:
                    raise ProtocolError('queue full')
                if lane == 'control' and db.execute(
                        "SELECT COUNT(*) FROM jobs WHERE lane='control' AND state='pending'"
                ).fetchone()[0] >= MAX_CONTROL_PENDING:
                    raise ProtocolError('control queue full')
                db.execute('INSERT INTO jobs(id,request,lane,state,created) VALUES(?,?,?,?,?)',
                           (job['id'], request, lane, 'pending', created))
                db.execute('COMMIT')
            except sqlite3.IntegrityError as e:
                db.execute('ROLLBACK')
                raise ProtocolError('duplicate job id') from e
            except Exception:
                db.execute('ROLLBACK')
                raise
        return job['id']

    def claim(self, lane: str = 'normal', *, now: int | None = None,
              live: bool = False) -> dict | None:
        """Claim the oldest pending job of one lane; lanes never mix.

        The default lane is ``normal`` so existing callers (and a poll body
        of ``{}``) keep receiving exactly the work they received before the
        control lane existed -- never a ``desktop_signed`` job.
        """
        if lane not in LANES:
            raise ProtocolError('invalid lane')
        current = int(time.time()) if now is None else now
        lease_seconds = CONTROL_LEASE_SECONDS if lane == 'control' else LEASE_SECONDS
        with closing(self._connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                self._cleanup(db, current)
                self._expire_leases(db, current)
                row = db.execute("SELECT id,request FROM jobs WHERE state='pending' AND lane=? ORDER BY created,id LIMIT 1", (lane,)).fetchone()
                if not row:
                    db.execute('COMMIT')
                    return None
                lease_id = secrets.token_hex(16)
                db.execute("UPDATE jobs SET state='leased',lease_id=?,lease_until=?,live=? WHERE id=?", (lease_id, current + lease_seconds, 1 if live else 0, row[0]))
                db.execute('COMMIT')
                return {'job': decode_job(row[1]), 'lease_id': lease_id}
            except Exception:
                db.execute('ROLLBACK')
                raise

    @staticmethod
    def _unknown_result(job_id: str) -> str:
        return json.dumps(
            {'ok': False, 'error': 'unknown: connection lost during '
             'execution; not rerun automatically', 'unknown': True,
             'data': {'job_id': job_id}},
            ensure_ascii=False, separators=(',', ':'))

    @classmethod
    def _expire_leases(cls, db, current: int) -> None:
        """Expired poll leases return to pending; expired live leases do
        not -- the job may have run, so it becomes unknown, never rerun."""
        rows = db.execute(
            "SELECT id FROM jobs WHERE state='leased' AND live=1 "
            "AND lease_until<?", (current,)).fetchall()
        for (job_id,) in rows:
            db.execute(
                "UPDATE jobs SET state='unknown',result=?,lease_until=NULL,"
                "completed_at=? WHERE id=?",
                (cls._unknown_result(job_id), current, job_id))
        db.execute(
            "UPDATE jobs SET state='pending',lease_id=NULL,lease_until=NULL "
            "WHERE state='leased' AND lease_until<?", (current,))

    def has_pending(self, lane: str) -> bool:
        """Cheap pending check for the live dispatcher (no claim, no sweep)."""
        if lane not in LANES:
            raise ProtocolError('invalid lane')
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT 1 FROM jobs WHERE state='pending' AND lane=? LIMIT 1",
                (lane,)).fetchone()
        return row is not None

    def mark_unknown(self, job_id: str, lease_id: str, *,
                     now: int | None = None) -> bool:
        """Move a leased job to unknown (live connection lost mid-run).

        Only the lease holder's job moves; done/cancelled/unknown jobs and
        wrong leases are left untouched.  The lease id is kept so a late
        result from the worker can still resolve the job to done.
        """
        current = int(time.time()) if now is None else now
        with closing(self._connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                row = db.execute(
                    'SELECT state,lease_id FROM jobs WHERE id=?',
                    (job_id,)).fetchone()
                moved = False
                if row is not None and row[0] == 'leased' \
                        and isinstance(lease_id, str) and row[1] is not None \
                        and hmac.compare_digest(row[1], lease_id):
                    db.execute(
                        "UPDATE jobs SET state='unknown',result=?,"
                        "lease_until=NULL,completed_at=? WHERE id=?",
                        (self._unknown_result(job_id), current, job_id))
                    moved = True
                db.execute('COMMIT')
                return moved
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
                row = db.execute('SELECT lane,state,lease_id,lease_until FROM jobs WHERE id=?',
                                 (job_id,)).fetchone()
                if row is None:
                    raise ProtocolError('invalid or expired lease')
                lane, state, stored_lease, lease_until = row
                if state == 'cancelled':
                    # The job was cancelled while this worker held it (or
                    # before it ever ran).  Its late result is discarded:
                    # with the lease it was issued this is a no-op success
                    # so the worker can move on; any other lease is an
                    # error.  Either way the cancelled row is untouched.
                    if (stored_lease is not None and isinstance(lease_id, str)
                            and hmac.compare_digest(stored_lease, lease_id)):
                        db.execute('COMMIT')
                        return
                    raise ProtocolError('job cancelled')
                if state == 'done':
                    # Duplicate delivery (live result + HTTP fallback after
                    # a lost ack) with the original lease: harmless no-op.
                    if (stored_lease is not None and isinstance(lease_id, str)
                            and hmac.compare_digest(stored_lease, lease_id)):
                        db.execute('COMMIT')
                        return
                    raise ProtocolError('invalid or expired lease')
                if state == 'unknown':
                    # Late result resolving an unknown job; lease must match
                    # (expiry no longer applies -- it already ran or not).
                    if not (stored_lease is not None
                            and isinstance(lease_id, str)
                            and hmac.compare_digest(stored_lease, lease_id)):
                        raise ProtocolError('invalid or expired lease')
                elif (state != 'leased' or not isinstance(lease_id, str)
                        or stored_lease != lease_id
                        or lease_until is None or lease_until < current):
                    raise ProtocolError('invalid or expired lease')
                # lease_id is kept on the done row (never exposed by get)
                # so a duplicate complete can be recognised above.
                db.execute("UPDATE jobs SET state='done',result=?,lease_until=NULL,completed_at=? WHERE id=?",
                           (encoded, current, job_id))
                self._apply_cancel_target(db, lane, job_id, result, current)
                db.execute('COMMIT')
            except Exception:
                db.execute('ROLLBACK')
                raise

    @staticmethod
    def _apply_cancel_target(db, lane: str, job_id: str, result: dict, current: int) -> None:
        """Cancel ``data.cancel_target`` after a successful control job.

        Only a control-lane job whose result is successful (``ok`` is
        exactly ``True``) may cancel, and only a well-formed target id
        other than the control job itself.  A pending or leased target
        becomes ``cancelled`` with a synthetic cancelled result; a target
        that is already done/cancelled, or does not exist, is left alone.
        The target's ``lease_id`` is deliberately kept: it is how a late
        ``complete`` from the worker that held the target is recognised
        (and safely ignored) in :meth:`complete`.  It is never exposed by
        :meth:`get`.
        """
        if lane != 'control' or result.get('ok') is not True:
            return
        data = result.get('data')
        target = data.get('cancel_target') if isinstance(data, dict) else None
        if not isinstance(target, str) or target == job_id or not _JOB_ID.fullmatch(target):
            return
        cancelled = json.dumps(
            {'ok': False, 'error': 'cancelled', 'cancelled': True,
             'data': {'cancelled_by': job_id}},
            ensure_ascii=False, separators=(',', ':'))
        db.execute("UPDATE jobs SET state='cancelled',result=?,lease_until=NULL,completed_at=?"
                   " WHERE id=? AND state IN ('pending','leased','unknown')",
                   (cancelled, current, target))

    def get(self, job_id: str, *, consume: bool = False, now: int | None = None) -> dict | None:
        current = int(time.time()) if now is None else now
        with closing(self._connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                self._cleanup(db, current)
                row = db.execute('SELECT state,result FROM jobs WHERE id=?', (job_id,)).fetchone()
                if row is not None and consume and row[0] in ('done', 'cancelled'):
                    # Result delivered: delete it now so screenshots and
                    # command output do not stay on the relay server.
                    db.execute('DELETE FROM jobs WHERE id=?', (job_id,))
                    db.execute('PRAGMA incremental_vacuum')
                db.execute('COMMIT')
            except Exception:
                db.execute('ROLLBACK')
                raise
        return None if row is None else {'state': row[0], 'result': json.loads(row[1]) if row[1] is not None else None}
