"""End-to-end localhost TLS smoke test. No laptop or live services involved."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from moory.lab_gateway import Gateway, DurableReplayGuard
from moory.lab_queue import LabQueue

root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'lab-worker'))
spec=importlib.util.spec_from_file_location('e2e_worker',root/'lab-worker/worker.py')
worker=importlib.util.module_from_spec(spec);spec.loader.exec_module(worker)

@unittest.skipUnless(shutil.which('openssl'), 'openssl needed for local TLS test')
class EndToEnd(unittest.TestCase):
    def test_tls_jobs(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp); cert=p/'cert.pem'; private=p/'key.pem'
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(private),'-out',str(cert),'-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,private)
            queue=LabQueue(p/'lab.db');key=b'x'*32
            server=Gateway(('127.0.0.1',0),queue,DurableReplayGuard(p/'lab.db'),key)
            server.socket=ctx.wrap_socket(server.socket,server_side=True)
            t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
            try:
                workspace=p/'workspace';workspace.mkdir()
                origin=f'https://localhost:{server.server_port}'
                with patch.dict(os.environ,{'SSL_CERT_FILE':str(cert),'NO_PROXY':'localhost,127.0.0.1'}):
                    jobs=[{'id':'a'*32,'action':'device_info'},
                          {'id':'b'*32,'action':'write_text','path':'x.txt','text':'سلام','expected_sha256':'new'},
                          {'id':'c'*32,'action':'read_text','path':'x.txt'}]
                    for job in jobs:
                        queue.submit(json.dumps(job,ensure_ascii=False).encode())
                        self.assertTrue(worker.work_once(origin,key,workspace))
                        self.assertTrue(queue.get(job['id'])['result']['ok'])
                    self.assertEqual(queue.get('c'*32)['result']['data']['text'],'سلام')
                    self.assertFalse(worker.work_once(origin,key,workspace))
            finally:
                server.shutdown();server.server_close();t.join(timeout=3)

if __name__ == '__main__': unittest.main()
