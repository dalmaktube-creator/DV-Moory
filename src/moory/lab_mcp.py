"""Experimental separate, opt-in MCP endpoint for the isolated lab.

It has its own bearer token and no GitHub configuration. Do not deploy until
isolation, provisioning, proxy configuration and end-to-end tests are complete.
"""
from __future__ import annotations
import hmac
import json
import re
import secrets
import time
from pathlib import Path
from typing import Literal
from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from .lab_protocol import ProtocolError, clean_job_title
from .lab_queue import LabQueue


def create_app(db_path: Path, token: str, public_domain: str = "localhost"):
    if len(token) < 43 or not re.fullmatch(r'[A-Za-z0-9_-]+', token):
        raise ValueError('a strong, separate lab token is required')
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", public_domain) or ".." in public_domain:
        raise ValueError("invalid public domain")
    queue=LabQueue(db_path)
    def audit(event: str, job_id: str, outcome: str):
        # Never log workspace paths, source text, outputs, keys or headers.
        print(json.dumps({'ts':int(time.time()),'event':event,'job_id':job_id,'outcome':outcome}, separators=(',',':')),flush=True)
    mcp=MCPServer(name='Moory Isolated Lab', version='0.1-experimental',
                  instructions='Only use a dedicated isolated VM and an explicitly imported project copy. No host filesystem access. Never send credentials to the workspace.')

    @mcp.tool()
    def lab_submit(action: Literal['device_info','list_files','read_text','write_text','run_tests'], title: str='', path: str='', text: str='', expected_sha256: str='') -> dict:
        """Submit a bounded operation. Always pass title: a short Persian sentence (5-10 words) saying exactly what this job does; the owner reads it in the worker log."""
        try:
            defaults={'device_info':'بررسی وضعیت و مشخصات ماشین مجازی','list_files':'خواندن فهرست فایل‌های پوشه کار','read_text':'خواندن متن یک فایل مشخص','write_text':'نوشتن متن در فایل مشخص‌شده','run_tests':'اجرای تست‌های پروژه داخل ماشین مجازی'}
            job={'id':secrets.token_hex(16),'action':action,'title':clean_job_title(title) if title else defaults[action]}
            if action in ('list_files','read_text','write_text'): job['path']=path
            if action == 'write_text': job.update(text=text,expected_sha256=expected_sha256)
            queue.submit(json.dumps(job,ensure_ascii=False,separators=(',',':')).encode())
            audit('submit_'+action,job['id'],'accepted')
            return {'ok':True,'job_id':job['id'],'state':'pending'}
        except (ProtocolError,ValueError):
            return {'ok':False,'error':'Invalid request or queue unavailable'}

    @mcp.tool()
    def lab_execute_signed(payload: str, signature: str, title: str='') -> dict:
        """Submit a controller-signed process request to an explicitly enabled dedicated VM.

        The worker verifies its controller key, recipient, expiry and replay state.
        Always pass title: a short Persian sentence (5-10 words) saying exactly what the command does; the owner reads it in the worker log. The relay cannot create valid signatures; submitted payloads and results
        are visible to the server. Never include credentials in commands or output.
        """
        try:
            job={'id':secrets.token_hex(16),'action':'exec_signed','payload':payload,'signature':signature,'title':clean_job_title(title) if title else 'اجرای فرمان امضاشده داخل ماشین مجازی'}
            queue.submit(json.dumps(job,ensure_ascii=False,separators=(',',':')).encode())
            audit('submit_exec_signed',job['id'],'accepted')
            return {'ok':True,'job_id':job['id'],'state':'pending'}
        except (ProtocolError,ValueError):
            return {'ok':False,'error':'Invalid request or queue unavailable'}

    @mcp.tool()
    def lab_desktop_signed(payload: str, signature: str, title: str='') -> dict:
        """Submit a controller-signed emergency desktop control request.

        This is the emergency lane: the job is queued separately from normal
        work, can be claimed while a normal job is running, has a 60 second
        lease, and at most 20 such jobs may wait pending. The worker verifies
        its controller key, recipient, expiry and replay state exactly as for
        lab_execute_signed; the relay cannot create valid signatures. When
        the worker returns a successful result carrying data.cancel_target,
        the relay cancels that target job (pending or leased) and its
        lab_result reports state 'cancelled'. Always pass title: a short
        Persian sentence (5-10 words) saying exactly what this control does;
        the owner reads it in the worker log. Never include credentials in
        the payload or expected output.
        """
        try:
            job={'id':secrets.token_hex(16),'action':'desktop_signed','payload':payload,'signature':signature,'title':clean_job_title(title) if title else 'اجرای فرمان کنترلی اضطراری روی دسکتاپ'}
            queue.submit(json.dumps(job,ensure_ascii=False,separators=(',',':')).encode())
            audit('submit_desktop_signed',job['id'],'accepted')
            return {'ok':True,'job_id':job['id'],'state':'pending'}
        except (ProtocolError,ValueError):
            return {'ok':False,'error':'Invalid request or queue unavailable'}

    @mcp.tool()
    def lab_result(job_id: str) -> dict:
        """Read the status and, when available, the result of a lab job."""
        if not re.fullmatch(r'[a-f0-9]{32}', job_id): return {'ok':False,'error':'Invalid job id'}
        result=queue.get(job_id, consume=True)
        audit('result',job_id,'found' if result else 'missing')
        return {'ok':True,**result} if result else {'ok':False,'error':'Job not found'}

    security=TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=['127.0.0.1:*','localhost:*',public_domain,public_domain+':443'], allowed_origins=['https://'+public_domain])
    app=mcp.streamable_http_app(streamable_http_path='/mcp',stateless_http=True,json_response=True,max_request_body_size=150000,transport_security=security)
    class BearerOnly:
        async def __call__(self,scope,receive,send):
            if scope['type']=='lifespan': return await app(scope,receive,send)
            if scope['type']!='http':
                if scope['type']=='websocket': await send({'type':'websocket.close','code':1008})
                return
            headers=[v for k,v in scope.get('headers',[]) if k.lower()==b'authorization']
            expected=('Bearer '+token).encode('ascii')
            if len(headers)!=1 or not hmac.compare_digest(headers[0],expected):
                body=b'{"error":"unauthorized"}'
                await send({'type':'http.response.start','status':401,'headers':[(b'content-type',b'application/json'),(b'content-length',str(len(body)).encode()),(b'cache-control',b'no-store')]})
                await send({'type':'http.response.body','body':body})
                return
            await app(scope,receive,send)
    return BearerOnly()


def main():
    import argparse
    import uvicorn
    parser=argparse.ArgumentParser(description='Experimental isolated lab MCP; bind loopback only')
    parser.add_argument('--db',type=Path,required=True)
    parser.add_argument('--token-file',type=Path,required=True)
    parser.add_argument('--port',type=int,default=8790)
    parser.add_argument('--public-domain',required=True)
    args=parser.parse_args()
    if not 1024 <= args.port <= 65535: parser.error('invalid port')
    token=args.token_file.read_text(encoding='ascii').strip()
    uvicorn.run(create_app(args.db,token,args.public_domain),host='127.0.0.1',port=args.port,log_level='warning',access_log=False,proxy_headers=False,limit_concurrency=32,timeout_keep_alive=5)

if __name__ == '__main__': main()
