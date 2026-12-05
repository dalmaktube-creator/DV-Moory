import asyncio, importlib.util, json, os, shutil, socket, ssl, subprocess, sys, tempfile, threading, unittest
from pathlib import Path
from unittest.mock import patch
import httpx2, uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from moory.lab_gateway import Gateway, DurableReplayGuard
from moory.lab_mcp import create_app
from moory.lab_queue import LabQueue

root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'lab-worker'))
spec=importlib.util.spec_from_file_location('full_worker',root/'lab-worker/worker.py')
worker=importlib.util.module_from_spec(spec);spec.loader.exec_module(worker)

@unittest.skipUnless(shutil.which('openssl'), 'openssl needed')
class FullFlow(unittest.IsolatedAsyncioTestCase):
    async def test_mcp_via_worker_to_text_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp); cert=p/'cert.pem'; pem=p/'key.pem'; db=p/'lab.db'; workspace=p/'work';workspace.mkdir()
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(pem),'-out',str(cert),'-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            sslctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);sslctx.load_cert_chain(cert,pem)
            queue=LabQueue(db); worker_key=b'w'*32
            gateway=Gateway(('127.0.0.1',0),queue,DurableReplayGuard(db),worker_key)
            gateway.socket=sslctx.wrap_socket(gateway.socket,server_side=True)
            gt=threading.Thread(target=gateway.serve_forever,daemon=True);gt.start()
            sock=socket.socket();sock.bind(('127.0.0.1',0));sock.listen(10);port=sock.getsockname()[1]
            token='z'*43; api=uvicorn.Server(uvicorn.Config(create_app(db,token),log_level='critical',access_log=False))
            at=threading.Thread(target=api.run,kwargs={'sockets':[sock]},daemon=True);at.start()
            try:
                for _ in range(100):
                    if api.started: break
                    await asyncio.sleep(.05)
                self.assertTrue(api.started)
                async with httpx2.AsyncClient(headers={'Authorization':'Bearer '+token},trust_env=False) as client:
                    async with streamable_http_client(f'http://127.0.0.1:{port}/mcp',http_client=client) as (r,w):
                        async with ClientSession(r,w) as session:
                            await session.initialize()
                            for args in [dict(action='write_text',path='test.txt',text='سلام',expected_sha256='new'),dict(action='read_text',path='test.txt')]:
                                result=await session.call_tool('lab_submit',args)
                                obj=result.structured_content or json.loads(result.content[0].text)
                                with patch.dict(os.environ,{'SSL_CERT_FILE':str(cert),'NO_PROXY':'localhost,127.0.0.1'}):
                                    self.assertTrue(await asyncio.to_thread(worker.work_once,f'https://localhost:{gateway.server_port}',worker_key,workspace))
                                result=await session.call_tool('lab_result',{'job_id':obj['job_id']})
                                output=result.structured_content or json.loads(result.content[0].text)
                                self.assertTrue(output['result']['ok'])
                            self.assertEqual(output['result']['data']['text'],'سلام')
            finally:
                api.should_exit=True;at.join(timeout=5);sock.close()
                gateway.shutdown();gateway.server_close();gt.join(timeout=3)
