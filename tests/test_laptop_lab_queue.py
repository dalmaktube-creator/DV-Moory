import concurrent.futures
import json
from pathlib import Path
import tempfile
import unittest
from moory.lab_protocol import ProtocolError
from moory.lab_queue import LabQueue, LEASE_SECONDS, DONE_RETENTION_SECONDS, STALE_JOB_SECONDS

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
        with self.assertRaises(ProtocolError): self.q.complete(self.jobid, lease['lease_id'], {}, now=102)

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

    def test_result_limit(self):
        self.q.submit(self.body, now=100)
        lease = self.q.claim(now=101)
        with self.assertRaises(ProtocolError): self.q.complete(self.jobid, lease['lease_id'], {'data': 'x' * 132000}, now=102)
        self.assertEqual(self.q.get(self.jobid)['state'], 'leased')

if __name__ == '__main__': unittest.main()
