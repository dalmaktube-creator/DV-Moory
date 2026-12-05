import concurrent.futures
import json
from pathlib import Path
import tempfile
import unittest
from moory.lab_protocol import ProtocolError
from moory.lab_queue import LabQueue, LEASE_SECONDS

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
        self.assertEqual(self.q.get(self.jobid), {'state': 'done', 'result': {'ready': True}})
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

    def test_result_limit(self):
        self.q.submit(self.body, now=100)
        lease = self.q.claim(now=101)
        with self.assertRaises(ProtocolError): self.q.complete(self.jobid, lease['lease_id'], {'data': 'x' * 132000}, now=102)
        self.assertEqual(self.q.get(self.jobid)['state'], 'leased')

if __name__ == '__main__': unittest.main()
