import concurrent.futures
import json
from pathlib import Path
import tempfile
import unittest
from moory.lab_protocol import ProtocolError
from moory.lab_queue import (LabQueue, LEASE_SECONDS, CONTROL_LEASE_SECONDS,
                             MAX_CONTROL_PENDING, DONE_RETENTION_SECONDS, STALE_JOB_SECONDS)

class QueueTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.q = LabQueue(Path(self.tmp.name) / 'queue.sqlite')
        self.jobid = 'a' * 32
        self.body = json.dumps({'id': self.jobid, 'action': 'device_info'}).encode()

    def test_lifecycle_and_replay(self):
        self.q.submit(self.body, now=100)
        with self.assertRaises(ProtocolError): self.q.submit(self.body, now=100)
        lease = self.q.claim(now=101)
        self.assertIsNone(self.q.claim(now=101))
        with self.assertRaises(ProtocolError): self.q.complete(self.jobid, 'wrong', {}, now=102)
        self.q.complete(self.jobid, lease['lease_id'], {'ready': True}, now=102)
        self.assertEqual(self.q.get(self.jobid, now=103), {'state': 'done', 'result': {'ready': True}})
        # Duplicate delivery with the original lease is a harmless
        # no-op (live result + HTTP fallback); a wrong lease is not.
        self.q.complete(self.jobid, lease['lease_id'], {}, now=102)
        self.assertEqual(self.q.get(self.jobid, now=103), {'state': 'done', 'result': {'ready': True}})
        with self.assertRaises(ProtocolError): self.q.complete(self.jobid, 'f' * 32, {}, now=102)

    def test_expired_lease_is_reassigned(self):
        self.q.submit(self.body, now=100)
        first = self.q.claim(now=101)
        expiry = 102 + LEASE_SECONDS
        second = self.q.claim(now=expiry)
        self.assertNotEqual(first['lease_id'], second['lease_id'])
        with self.assertRaises(ProtocolError): self.q.complete(self.jobid, first['lease_id'], {}, now=expiry)
        self.q.complete(self.jobid, second['lease_id'], {'ok': True}, now=expiry)

    def test_concurrent_claim_has_one_winner(self):
        self.q.submit(self.body, now=100)
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            items = list(pool.map(lambda _: self.q.claim(now=101), range(20)))
        self.assertEqual(len([x for x in items if x is not None]), 1)

    def test_done_result_is_deleted_after_read(self):
        self.q.submit(self.body, now=100)
        lease = self.q.claim(now=101)
        self.q.complete(self.jobid, lease['lease_id'], {'shot': 'x' * 1000}, now=102)
        self.assertEqual(self.q.get(self.jobid, consume=True, now=103)['state'], 'done')
        self.assertIsNone(self.q.get(self.jobid, now=104))

    def test_unread_done_result_expires(self):
        self.q.submit(self.body, now=100)
        lease = self.q.claim(now=101)
        self.q.complete(self.jobid, lease['lease_id'], {'ready': True}, now=102)
        later = 102 + DONE_RETENTION_SECONDS + 1
        self.assertIsNone(self.q.get(self.jobid, now=later))

    def test_stale_pending_job_expires(self):
        self.q.submit(self.body, now=100)
        self.assertIsNone(self.q.get(self.jobid, now=100 + STALE_JOB_SECONDS + 1))

    def control_body(self, jobid):
        return json.dumps({'id': jobid, 'action': 'desktop_signed', 'payload': '{}',
                           'signature': 'a' * 768,
                           'title': 'توقف اضطراری کار در حال اجرا'},
                          ensure_ascii=False).encode()

    def test_control_lane_is_separate_from_normal(self):
        control_id, normal_id = 'c' * 32, 'd' * 32
        # Control submitted first must not leak into a normal (default) claim.
        self.q.submit(self.control_body(control_id), now=100)
        self.q.submit(json.dumps({'id': normal_id, 'action': 'device_info'}).encode(), now=100)
        normal = self.q.claim(now=101)
        self.assertEqual(normal['job']['id'], normal_id)
        self.assertIsNone(self.q.claim(now=101))
        self.assertIsNone(self.q.claim('normal', now=101))
        control = self.q.claim('control', now=101)
        self.assertEqual(control['job']['id'], control_id)
        self.assertEqual(control['job']['action'], 'desktop_signed')
        self.assertIsNone(self.q.claim('control', now=101))
        with self.assertRaises(ProtocolError): self.q.claim('urgent', now=101)
        with self.assertRaises(ProtocolError): self.q.claim(None, now=101)

    def test_control_lease_is_sixty_seconds(self):
        control_id = 'c' * 32
        self.q.submit(self.control_body(control_id), now=100)
        first = self.q.claim('control', now=101)
        # Still leased (not re-claimable) up to and including the boundary,
        # and completable at the boundary like a normal lease.
        self.assertIsNone(self.q.claim('control', now=101 + CONTROL_LEASE_SECONDS))
        second = self.q.claim('control', now=102 + CONTROL_LEASE_SECONDS)
        self.assertIsNotNone(second)
        self.assertNotEqual(first['lease_id'], second['lease_id'])
        with self.assertRaises(ProtocolError):
            self.q.complete(control_id, first['lease_id'], {'ok': True},
                            now=102 + CONTROL_LEASE_SECONDS)
        self.q.complete(control_id, second['lease_id'], {'ok': True},
                        now=102 + CONTROL_LEASE_SECONDS)
        self.assertEqual(self.q.get(control_id, now=200)['state'], 'done')
        # A normal lease is untouched by the short control lease.
        self.q.submit(self.body, now=200)
        lease = self.q.claim(now=201)
        self.assertIsNone(self.q.claim(now=201 + CONTROL_LEASE_SECONDS + 1))
        self.q.complete(self.jobid, lease['lease_id'], {'ok': True},
                        now=201 + CONTROL_LEASE_SECONDS + 1)

    def test_control_pending_cap(self):
        for i in range(MAX_CONTROL_PENDING):
            self.q.submit(self.control_body(f'{i:032x}'), now=100)
        with self.assertRaises(ProtocolError):
            self.q.submit(self.control_body('f' * 32), now=100)
        # The cap is on pending control only: normal work still queues, and
        # claiming one control job frees a pending slot.
        self.q.submit(self.body, now=100)
        self.assertIsNotNone(self.q.claim('control', now=101))
        self.q.submit(self.control_body('f' * 32), now=101)
        with self.assertRaises(ProtocolError):
            self.q.submit(self.control_body('e' * 32), now=101)

    def run_control(self, control_id, result, now):
        self.q.submit(self.control_body(control_id), now=now)
        lease = self.q.claim('control', now=now)
        self.q.complete(control_id, lease['lease_id'], result, now=now)
        return lease

    def test_successful_control_cancels_pending_target(self):
        target_id, control_id = 'd' * 32, 'c' * 32
        self.q.submit(json.dumps({'id': target_id, 'action': 'run_tests'}).encode(), now=100)
        self.run_control(control_id,
                         {'ok': True, 'data': {'cancel_target': target_id}}, now=101)
        cancelled = self.q.get(target_id, now=102)
        self.assertEqual(cancelled['state'], 'cancelled')
        self.assertFalse(cancelled['result']['ok'])
        self.assertEqual(cancelled['result']['error'], 'cancelled')
        self.assertTrue(cancelled['result']['cancelled'])
        self.assertEqual(cancelled['result']['data']['cancelled_by'], control_id)
        # Never handed out, and nobody can complete a job that never ran.
        self.assertIsNone(self.q.claim(now=102))
        with self.assertRaises(ProtocolError):
            self.q.complete(target_id, 'a' * 32, {'ok': True}, now=102)
        # Reading the cancelled result deletes it, like a done result.
        self.assertEqual(self.q.get(target_id, consume=True, now=103)['state'], 'cancelled')
        self.assertIsNone(self.q.get(target_id, now=104))
        # The control job's own result is stored and consumed the same way.
        self.assertEqual(self.q.get(control_id, consume=True, now=104)['state'], 'done')
        self.assertIsNone(self.q.get(control_id, now=105))

    def test_successful_control_cancels_leased_target_and_late_complete_is_noop(self):
        target_id, control_id = 'd' * 32, 'c' * 32
        self.q.submit(json.dumps({'id': target_id, 'action': 'run_tests'}).encode(), now=100)
        target_lease = self.q.claim(now=101)
        self.run_control(control_id,
                         {'ok': True, 'data': {'cancel_target': target_id}}, now=102)
        cancelled = self.q.get(target_id, now=103)
        self.assertEqual(cancelled['state'], 'cancelled')
        self.assertEqual(cancelled['result']['error'], 'cancelled')
        # The killed worker eventually reports with its original lease:
        # accepted as a no-op, cancelled result not overwritten.
        self.q.complete(target_id, target_lease['lease_id'],
                        {'ok': False, 'error': 'killed'}, now=104)
        self.assertEqual(self.q.get(target_id, now=105), cancelled)
        # A wrong lease on the cancelled job is still rejected, untouched.
        with self.assertRaises(ProtocolError):
            self.q.complete(target_id, 'a' * 32, {'ok': True}, now=105)
        self.assertEqual(self.q.get(target_id, now=105), cancelled)
        # The queue is not corrupted: new work flows normally.
        self.q.submit(self.body, now=106)
        lease = self.q.claim(now=107)
        self.assertEqual(lease['job']['id'], self.jobid)
        self.q.complete(self.jobid, lease['lease_id'], {'ok': True}, now=108)
        self.assertEqual(self.q.get(self.jobid, consume=True, now=109)['state'], 'done')
        # Cancelled target is not revived by lease expiry either.
        self.assertIsNone(self.q.claim(now=101 + LEASE_SECONDS + 1))
        self.assertEqual(self.q.get(target_id, consume=True, now=110)['state'], 'cancelled')
        self.assertIsNone(self.q.get(target_id, now=111))

    def test_only_successful_control_result_cancels(self):
        target_id = 'd' * 32
        self.q.submit(json.dumps({'id': target_id, 'action': 'run_tests'}).encode(), now=100)
        # Failed control result: no cancellation.
        self.run_control('c' * 32,
                         {'ok': False, 'data': {'cancel_target': target_id}}, now=101)
        self.assertEqual(self.q.get(target_id, now=102)['state'], 'pending')
        # Truthy-but-not-True ok: no cancellation.
        self.run_control('b' * 32,
                         {'ok': 1, 'data': {'cancel_target': target_id}}, now=103)
        self.assertEqual(self.q.get(target_id, now=104)['state'], 'pending')
        # Malformed / missing / self targets: control still completes.
        for i, data in enumerate(({'cancel_target': 'nope'}, {'cancel_target': 42},
                                  {}, 'not-a-dict')):
            control_id = f'{0xa0 + i:032x}'
            self.run_control(control_id, {'ok': True, 'data': data}, now=105 + i)
            self.assertEqual(self.q.get(control_id, now=110)['state'], 'done')
        self_id = '9' * 32
        self.run_control(self_id, {'ok': True, 'data': {'cancel_target': self_id}}, now=120)
        self.assertEqual(self.q.get(self_id, now=121)['state'], 'done')
        self.assertEqual(self.q.get(target_id, now=121)['state'], 'pending')
        # A normal job's result can never cancel another job.
        other_id = '8' * 32
        self.q.submit(json.dumps({'id': other_id, 'action': 'device_info'}).encode(), now=122)
        lease = self.q.claim(now=123)  # oldest normal job is the target itself
        self.assertEqual(lease['job']['id'], target_id)
        self.q.complete(target_id, lease['lease_id'],
                        {'ok': True, 'data': {'cancel_target': other_id}}, now=124)
        self.assertEqual(self.q.get(other_id, now=125)['state'], 'pending')

    def test_cancel_of_done_or_missing_target_is_noop(self):
        done_id, control_id = 'd' * 32, 'c' * 32
        self.q.submit(json.dumps({'id': done_id, 'action': 'device_info'}).encode(), now=100)
        lease = self.q.claim(now=101)
        self.q.complete(done_id, lease['lease_id'], {'ok': True, 'data': {'x': 1}}, now=102)
        self.run_control(control_id,
                         {'ok': True, 'data': {'cancel_target': done_id}}, now=103)
        self.assertEqual(self.q.get(done_id, now=104),
                         {'state': 'done', 'result': {'ok': True, 'data': {'x': 1}}})
        self.run_control('b' * 32,
                         {'ok': True, 'data': {'cancel_target': '7' * 32}}, now=105)
        self.assertEqual(self.q.get('b' * 32, now=106)['state'], 'done')

    def test_unread_cancelled_result_expires_like_done(self):
        target_id = 'd' * 32
        self.q.submit(json.dumps({'id': target_id, 'action': 'run_tests'}).encode(), now=100)
        self.run_control('c' * 32,
                         {'ok': True, 'data': {'cancel_target': target_id}}, now=101)
        later = 101 + DONE_RETENTION_SECONDS + 1
        self.assertIsNone(self.q.get(target_id, now=later))

    def test_legacy_database_is_migrated_in_place(self):
        import sqlite3, time
        legacy = Path(self.tmp.name) / 'legacy.sqlite'
        with sqlite3.connect(legacy) as db:
            # Pre-lane, pre-cancelled, pre-completed_at schema.
            db.execute('''CREATE TABLE jobs (
                id TEXT PRIMARY KEY, request BLOB NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('pending','leased','done')),
                created INTEGER NOT NULL, lease_until INTEGER,
                lease_id TEXT, result TEXT)''')
            db.execute("INSERT INTO jobs VALUES(?,?,?,?,NULL,NULL,NULL)",
                       # Fresh created stamp: opening the queue sweeps
                       # day-old pending jobs, migrated or not.
                       (self.jobid, self.body, 'pending', int(time.time())))
        queue = LabQueue(legacy)
        lease = queue.claim(now=101)
        self.assertEqual(lease['job']['id'], self.jobid)
        # Control lane and cancellation work on the migrated database, and
        # reopening it is a no-op migration.
        target_id, control_id = 'd' * 32, 'c' * 32
        queue.submit(json.dumps({'id': target_id, 'action': 'run_tests'}).encode(), now=102)
        queue.submit(self.control_body(control_id), now=102)
        control_lease = queue.claim('control', now=103)
        queue.complete(control_id, control_lease['lease_id'],
                       {'ok': True, 'data': {'cancel_target': target_id}}, now=104)
        self.assertEqual(queue.get(target_id, now=105)['state'], 'cancelled')
        reopened = LabQueue(legacy)
        reopened.submit(self.control_body('e' * 32))
        self.assertEqual(reopened.claim('control')['job']['id'], 'e' * 32)

    def test_result_limit(self):
        self.q.submit(self.body, now=100)
        lease = self.q.claim(now=101)
        with self.assertRaises(ProtocolError): self.q.complete(self.jobid, lease['lease_id'], {'data': 'x' * 263000}, now=102)
        self.assertEqual(self.q.get(self.jobid)['state'], 'leased')

if __name__ == '__main__': unittest.main()
