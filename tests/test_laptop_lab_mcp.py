import asyncio
from pathlib import Path
import tempfile
import unittest
from moory.lab_mcp import create_app

class MCPAuthTests(unittest.IsolatedAsyncioTestCase):
    async def test_reject_unauthenticated_without_database_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            app=create_app(Path(tmp)/'lab.sqlite','a'*43)
            messages=[]
            async def receive(): return {'type':'http.request','body':b''}
            async def send(message): messages.append(message)
            await app({'type':'http','headers':[],'path':'/mcp','method':'POST'},receive,send)
            self.assertEqual(messages[0]['status'],401)
    async def test_reject_duplicate_auth_headers(self):
        with tempfile.TemporaryDirectory() as tmp:
            app=create_app(Path(tmp)/'lab.sqlite','a'*43)
            messages=[]
            async def receive(): return {'type':'http.request','body':b''}
            async def send(message): messages.append(message)
            headers=[(b'authorization',b'Bearer '+b'a'*43)]*2
            await app({'type':'http','headers':headers,'path':'/mcp','method':'POST'},receive,send)
            self.assertEqual(messages[0]['status'],401)
    async def test_foreign_token_rejected_without_queue_mutation(self):
        # A main-Moory-style (or any foreign) token must not authenticate
        # to the Desktop endpoint or create/claim queue work.
        from moory.lab_queue import LabQueue
        with tempfile.TemporaryDirectory() as tmp:
            db=Path(tmp)/'lab.sqlite'
            app=create_app(db,'a'*43)
            messages=[]
            async def receive(): return {'type':'http.request','body':b''}
            async def send(message): messages.append(message)
            headers=[(b'authorization',b'Bearer moory_12345678_'+b'b'*43)]
            await app({'type':'http','headers':headers,'path':'/mcp','method':'POST'},receive,send)
            self.assertEqual(messages[0]['status'],401)
            self.assertIsNone(LabQueue(db).claim())
    def test_desktop_credentials_stay_separate_from_main_moory(self):
        root=Path(__file__).resolve().parents[1]
        lab=(root/'src/moory/lab_mcp.py').read_text(encoding='utf-8')
        for forbidden in ('from .identity','import identity','api.github.com','/etc/moory/','from .server'):
            self.assertNotIn(forbidden,lab.lower())
        unit=(root/'systemd/lab/moory-lab-mcp.service').read_text(encoding='utf-8')
        self.assertIn('User=moory-lab-api',unit)
        self.assertIn('LoadCredential=api-token:/etc/moory-lab/api.token',unit)
        self.assertIn('ReadWritePaths=/var/lib/moory-lab',unit)
        installer=(root/'scripts/install-lab.sh').read_text(encoding='utf-8')
        self.assertIn("('api.token', secrets.token_urlsafe(32))",installer)
        self.assertIn("('worker.key', secrets.token_hex(32))",installer)
    async def test_reject_weak_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError): create_app(Path(tmp)/'lab.sqlite','short')

if __name__ == '__main__': unittest.main()

class MCPFunctionalTests(unittest.IsolatedAsyncioTestCase):
    async def test_tool_registration_and_job_roundtrip(self):
        import socket, threading, time
        import httpx2, uvicorn
        from mcp import ClientSession
        from mcp.client.streamable_http import streamable_http_client
        from moory.lab_queue import LabQueue
        with tempfile.TemporaryDirectory() as tmp:
            db=Path(tmp)/'lab.sqlite'; token='x'*43
            app=create_app(db,token)
            sock=socket.socket(); sock.bind(('127.0.0.1',0));sock.listen(10)
            port=sock.getsockname()[1]
            server=uvicorn.Server(uvicorn.Config(app,log_level='critical',lifespan='on',access_log=False))
            thread=threading.Thread(target=server.run,kwargs={'sockets':[sock]},daemon=True);thread.start()
            try:
                for _ in range(100):
                    if server.started: break
                    await asyncio.sleep(0.05)
                self.assertTrue(server.started)
                async with httpx2.AsyncClient(headers={'Authorization':'Bearer '+token},trust_env=False) as client:
                    async with streamable_http_client(f'http://127.0.0.1:{port}/mcp',http_client=client) as (read,write):
                        async with ClientSession(read,write) as session:
                            await session.initialize()
                            tools=await session.list_tools()
                            self.assertEqual({t.name for t in tools.tools},{'lab_submit','lab_result','lab_execute_signed','lab_desktop_signed'})
                            bad=await session.call_tool('lab_execute_signed', {'payload':'{}','signature':'bad'})
                            bad_obj=bad.structured_content or __import__('json').loads(bad.content[0].text)
                            self.assertFalse(bad_obj['ok'])
                            result=await session.call_tool('lab_submit', {'action':'device_info'})
                            obj=result.structured_content or __import__('json').loads(result.content[0].text)
                            self.assertTrue(obj['ok']); self.assertEqual(LabQueue(db).get(obj['job_id'])['state'],'pending')
                            claim=LabQueue(db).claim()
                            LabQueue(db).complete(obj['job_id'],claim['lease_id'],{'ok':True,'data':{'logical_cpu_count':8}})
                            res=await session.call_tool('lab_result', {'job_id':obj['job_id']})
                            out=res.structured_content or __import__('json').loads(res.content[0].text)
                            self.assertEqual(out['result']['data']['logical_cpu_count'],8)
                            # The consumed result is deleted: a second read misses.
                            res=await session.call_tool('lab_result', {'job_id':obj['job_id']})
                            out=res.structured_content or __import__('json').loads(res.content[0].text)
                            self.assertFalse(out['ok'])
                            # Emergency desktop control: bad signature queues nothing.
                            bad=await session.call_tool('lab_desktop_signed', {'payload':'{}','signature':'bad'})
                            bad_obj=bad.structured_content or __import__('json').loads(bad.content[0].text)
                            self.assertFalse(bad_obj['ok'])
                            self.assertIsNone(LabQueue(db).claim('control'))
                            # A pending target, then a signed control job for it.
                            target=await session.call_tool('lab_submit', {'action':'run_tests'})
                            target_obj=target.structured_content or __import__('json').loads(target.content[0].text)
                            self.assertTrue(target_obj['ok'])
                            control=await session.call_tool('lab_desktop_signed',
                                {'payload':'{"op":"cancel"}','signature':'a'*768,
                                 'title':'توقف اضطراری کار در حال اجرا'})
                            control_obj=control.structured_content or __import__('json').loads(control.content[0].text)
                            self.assertTrue(control_obj['ok'])
                            self.assertEqual(LabQueue(db).get(control_obj['job_id'])['state'],'pending')
                            # Control work is only on the control lane.
                            control_claim=LabQueue(db).claim('control')
                            self.assertEqual(control_claim['job']['id'],control_obj['job_id'])
                            self.assertEqual(control_claim['job']['action'],'desktop_signed')
                            self.assertEqual(control_claim['job']['payload'],'{"op":"cancel"}')
                            self.assertEqual(control_claim['job']['title'],'توقف اضطراری کار در حال اجرا')
                            LabQueue(db).complete(control_obj['job_id'],control_claim['lease_id'],
                                {'ok':True,'data':{'cancel_target':target_obj['job_id']}})
                            res=await session.call_tool('lab_result', {'job_id':target_obj['job_id']})
                            out=res.structured_content or __import__('json').loads(res.content[0].text)
                            self.assertTrue(out['ok']);self.assertEqual(out['state'],'cancelled')
                            self.assertEqual(out['result']['error'],'cancelled')
                            # Cancelled result is deleted after being read.
                            res=await session.call_tool('lab_result', {'job_id':target_obj['job_id']})
                            out=res.structured_content or __import__('json').loads(res.content[0].text)
                            self.assertFalse(out['ok'])
            finally:
                server.should_exit=True;thread.join(timeout=5);sock.close()
