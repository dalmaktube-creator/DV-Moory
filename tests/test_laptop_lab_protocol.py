import concurrent.futures
import json
import unittest
from moory.lab_protocol import ProtocolError, ReplayGuard, decode_job, sign_request

KEY = b'k' * 32
NONCE = 'a' * 32
BODY = b'{"id":"' + b'b' * 32 + b'","action":"device_info"}'

class LaptopLabProtocolTests(unittest.TestCase):
    def test_decode_only_allowed_action(self):
        self.assertEqual(decode_job(BODY)['action'], 'device_info')
        for raw in (b'{}', b'{"id":"x","action":"device_info"}',
                    b'{"id":"' + b'b'*32 + b'","action":"shell"}',
                    b'{"id":"' + b'b'*32 + b'","action":"device_info","cmd":"whoami"}',
                    b'{"id":"' + b'b'*32 + b'","action":"device_info","action":"shell"}',
                    b' '*131073, b'\xff'):
            with self.subTest(raw=raw[:80]), self.assertRaises(ProtocolError):
                decode_job(raw)

    def test_job_title_is_short_and_display_safe(self):
        job={'id':'b'*32,'action':'device_info','title':'  بررسی   وضعیت ماشین مجازی  '}
        self.assertEqual(decode_job(json.dumps(job,ensure_ascii=False).encode())['title'],'بررسی وضعیت ماشین مجازی')
        for title in ('کوتاه','x '*30,'بد\nعنوان'):
            bad=dict(job,title=title)
            with self.assertRaises(ProtocolError):decode_job(json.dumps(bad,ensure_ascii=False).encode())

    def test_signed_execution_transport_is_strictly_shaped(self):
        job={'id':'b'*32,'action':'exec_signed','payload':'{}','signature':'a'*768}
        self.assertEqual(decode_job(json.dumps(job).encode()),job)
        job['payload']='x'*100000
        self.assertEqual(decode_job(json.dumps(job).encode()),job)
        for key,value in [('signature','xyz'),('payload','x'*100001),('signature','0'*766)]:
            invalid=dict(job);invalid[key]=value
            with self.assertRaises(ProtocolError):decode_job(json.dumps(invalid).encode())
        invalid=dict(job);invalid['extra']=1
        with self.assertRaises(ProtocolError):decode_job(json.dumps(invalid).encode())

    def test_desktop_signed_transport_is_strictly_shaped(self):
        job={'id':'b'*32,'action':'desktop_signed','payload':'{}','signature':'a'*768,
             'title':'توقف اضطراری کار در حال اجرا'}
        self.assertEqual(decode_job(json.dumps(job,ensure_ascii=False).encode()),job)
        # Title stays optional at the protocol layer (the MCP tool always
        # supplies one), exactly as for exec_signed.
        untitled={k:v for k,v in job.items() if k!='title'}
        self.assertEqual(decode_job(json.dumps(untitled).encode()),untitled)
        for key,value in [('signature','xyz'),('signature','0'*766),
                          ('payload','x'*100001),('payload',123),
                          ('title','کوتاه'),('extra',1)]:
            invalid=dict(job);invalid[key]=value
            with self.subTest(key=key), self.assertRaises(ProtocolError):
                decode_job(json.dumps(invalid,ensure_ascii=False).encode())
        for missing in ('payload','signature'):
            invalid=dict(job);del invalid[missing]
            with self.subTest(missing=missing), self.assertRaises(ProtocolError):
                decode_job(json.dumps(invalid,ensure_ascii=False).encode())

    def test_signature_binds_request_and_prevents_replay(self):
        guard = ReplayGuard()
        sig = sign_request(KEY, 'POST', '/lab/v1/result', 1000, NONCE, BODY)
        with self.assertRaises(ProtocolError):
            guard.verify(KEY, 'POST', '/lab/v1/result', 1000, NONCE, BODY+b'x', sig, now=1000)
        with self.assertRaises(ProtocolError):
            guard.verify(KEY, 'POST', '/lab/v1/poll', 1000, NONCE, BODY, sig, now=1000)
        guard.verify(KEY, 'POST', '/lab/v1/result', 1000, NONCE, BODY, sig, now=1000)
        with self.assertRaises(ProtocolError):
            guard.verify(KEY, 'POST', '/lab/v1/result', 1000, NONCE, BODY, sig, now=1000)

    def test_expiry_capacity_and_future_timestamp(self):
        guard = ReplayGuard(capacity=1)
        sig = sign_request(KEY, 'GET', '/lab/v1/poll', 1060, NONCE, b'')
        guard.verify(KEY, 'GET', '/lab/v1/poll', 1060, NONCE, b'', sig, now=1000)
        other = 'c'*32
        sig2 = sign_request(KEY, 'GET', '/lab/v1/poll', 1001, other, b'')
        with self.assertRaises(ProtocolError):
            guard.verify(KEY, 'GET', '/lab/v1/poll', 1001, other, b'', sig2, now=1001)
        with self.assertRaises(ProtocolError):
            ReplayGuard().verify(KEY, 'GET', '/lab/v1/poll', 1060, NONCE, b'', sig, now=1121)
        fresh = sign_request(KEY, 'GET', '/lab/v1/poll', 1121, other, b'')
        guard.verify(KEY, 'GET', '/lab/v1/poll', 1121, other, b'', fresh, now=1121)

    def test_same_nonce_concurrent_only_once(self):
        guard = ReplayGuard()
        sig = sign_request(KEY, 'GET', '/lab/v1/poll', 1000, NONCE, b'')
        def attempt(_):
            try:
                guard.verify(KEY, 'GET', '/lab/v1/poll', 1000, NONCE, b'', sig, now=1000)
                return True
            except ProtocolError:
                return False
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            self.assertEqual(sum(pool.map(attempt, range(40))), 1)

    def test_reject_bad_parameters(self):
        for key, method, path, ts, nonce, body in [
            (b'short', 'GET', '/lab/v1/poll', 1000, NONCE, b''),
            (KEY, 'GET', '/admin', 1000, NONCE, b''),
            (KEY, 'DELETE', '/lab/v1/poll', 1000, NONCE, b''),
            (KEY, 'GET', '/lab/v1/poll', True, NONCE, b''),
            (KEY, 'GET', '/lab/v1/poll', 1000, 'bad', b''),
        ]:
            with self.assertRaises(ProtocolError):
                sign_request(key, method, path, ts, nonce, body)

if __name__ == '__main__': unittest.main()
