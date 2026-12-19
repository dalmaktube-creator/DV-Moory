import http.client
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from moory.lab_gateway import Gateway, DurableReplayGuard
from moory.lab_protocol import sign_request
from moory.lab_queue import LabQueue

class GatewayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        db = Path(tmp.name)/'queue.sqlite'; self.queue=LabQueue(db)
        self.key=b'k'*32
        self.server=Gateway(('127.0.0.1',0), self.queue, DurableReplayGuard(db), self.key)
        t=threading.Thread(target=self.server.serve_forever, daemon=True);t.start()
        self.addCleanup(self.server.server_close);self.addCleanup(self.server.shutdown)
    def request(self,path,body,nonce,signature=None):
        now=int(time.time())
        sig=signature or sign_request(self.key,'POST',path,now,nonce,body)
        conn=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=3)
        conn.request('POST',path,body,{'X-Lab-Timestamp':str(now),'X-Lab-Nonce':nonce,'X-Lab-Signature':sig})
        response=conn.getresponse(); value=json.loads(response.read()); conn.close()
        return response.status,value
    def test_authenticated_lifecycle(self):
        job={'id':'a'*32,'action':'device_info'}
        self.queue.submit(json.dumps(job).encode())
        status,payload=self.request('/lab/v1/poll',b'{}','b'*32)
        self.assertEqual(status,200); claim=payload['claim'];self.assertEqual(claim['job'],job)
        # Replayed signed request is rejected even after guard reconstruction.
        self.assertEqual(self.request('/lab/v1/poll',b'{}','b'*32)[0],401)
        result=json.dumps({'id':job['id'],'lease_id':claim['lease_id'],'result':{'cpu':8}}).encode()
        self.assertEqual(self.request('/lab/v1/result',result,'c'*32)[0],200)
        self.assertEqual(self.queue.get(job['id'])['result'],{'cpu':8})
    def submit_control(self,jobid):
        job={'id':jobid,'action':'desktop_signed','payload':'{}','signature':'a'*768,
             'title':'توقف اضطراری کار در حال اجرا'}
        self.queue.submit(json.dumps(job,ensure_ascii=False).encode())
        return job
    def test_poll_lanes_and_empty_body_compatibility(self):
        control=self.submit_control('c'*32)
        normal={'id':'a'*32,'action':'device_info'}
        self.queue.submit(json.dumps(normal).encode())
        # Historical {} poll: normal lane only, never the control job.
        status,payload=self.request('/lab/v1/poll',b'{}','1'*32)
        self.assertEqual(status,200);self.assertEqual(payload['claim']['job'],normal)
        # Explicit normal lane now has nothing; control lane has the control job.
        status,payload=self.request('/lab/v1/poll',b'{"lane":"normal"}','2'*32)
        self.assertEqual((status,payload['claim']),(200,None))
        status,payload=self.request('/lab/v1/poll',b'{"lane":"control"}','3'*32)
        self.assertEqual(status,200);self.assertEqual(payload['claim']['job'],control)
        status,payload=self.request('/lab/v1/poll',b'{"lane":"control"}','4'*32)
        self.assertEqual((status,payload['claim']),(200,None))
    def test_poll_rejects_invalid_lane_bodies_without_claiming(self):
        self.submit_control('c'*32)
        self.queue.submit(json.dumps({'id':'a'*32,'action':'device_info'}).encode())
        bodies=[b'{"lane":"urgent"}',b'{"lane":1}',b'{"lane":null}',
                b'{"lane":"control","extra":1}',b'{"other":"control"}',
                b'{"lane":"normal","lane":"control"}',b'[]',b'"control"']
        for i,body in enumerate(bodies):
            with self.subTest(body=body):
                self.assertEqual(self.request('/lab/v1/poll',body,f'{i+1:032x}')[0],400)
        self.assertEqual(self.queue.get('a'*32)['state'],'pending')
        self.assertEqual(self.queue.get('c'*32)['state'],'pending')
    def test_control_result_cancels_leased_target_over_http(self):
        target={'id':'a'*32,'action':'run_tests'}
        self.queue.submit(json.dumps(target).encode())
        status,payload=self.request('/lab/v1/poll',b'{}','1'*32)
        target_lease=payload['claim']['lease_id']
        self.submit_control('c'*32)
        status,payload=self.request('/lab/v1/poll',b'{"lane":"control"}','2'*32)
        control_lease=payload['claim']['lease_id']
        result=json.dumps({'id':'c'*32,'lease_id':control_lease,
                           'result':{'ok':True,'data':{'cancel_target':'a'*32}}}).encode()
        self.assertEqual(self.request('/lab/v1/result',result,'3'*32)[0],200)
        cancelled=self.queue.get('a'*32)
        self.assertEqual(cancelled['state'],'cancelled')
        self.assertEqual(cancelled['result']['error'],'cancelled')
        # Late result from the killed worker: acknowledged, no corruption.
        late=json.dumps({'id':'a'*32,'lease_id':target_lease,
                         'result':{'ok':False,'error':'killed'}}).encode()
        self.assertEqual(self.request('/lab/v1/result',late,'4'*32)[0],200)
        self.assertEqual(self.queue.get('a'*32),cancelled)
        # Wrong lease on the cancelled job is rejected, state untouched.
        wrong=json.dumps({'id':'a'*32,'lease_id':'f'*32,'result':{'ok':True}}).encode()
        self.assertEqual(self.request('/lab/v1/result',wrong,'5'*32)[0],400)
        self.assertEqual(self.queue.get('a'*32),cancelled)
        # Reading the cancelled result through the queue deletes it.
        self.assertEqual(self.queue.get('a'*32,consume=True)['state'],'cancelled')
        self.assertIsNone(self.queue.get('a'*32))
    def test_invalid_auth_has_no_effect(self):
        self.queue.submit(json.dumps({'id':'a'*32,'action':'device_info'}).encode())
        self.assertEqual(self.request('/lab/v1/poll',b'{}','c'*32,'0'*64)[0],401)
        self.assertEqual(self.queue.get('a'*32)['state'],'pending')
    def test_refuses_public_bind(self):
        with self.assertRaises(ValueError): Gateway(('0.0.0.0',0),self.queue,DurableReplayGuard(Path(self.queue.path)),self.key)

if __name__ == '__main__': unittest.main()
