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
    def test_invalid_auth_has_no_effect(self):
        self.queue.submit(json.dumps({'id':'a'*32,'action':'device_info'}).encode())
        self.assertEqual(self.request('/lab/v1/poll',b'{}','c'*32,'0'*64)[0],401)
        self.assertEqual(self.queue.get('a'*32)['state'],'pending')
    def test_refuses_public_bind(self):
        with self.assertRaises(ValueError): Gateway(('0.0.0.0',0),self.queue,DurableReplayGuard(Path(self.queue.path)),self.key)

if __name__ == '__main__': unittest.main()
