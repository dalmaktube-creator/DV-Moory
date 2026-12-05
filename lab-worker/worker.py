"""Experimental guest worker. Run only inside a dedicated isolated VM.

The acknowledgement flag is NOT VM detection or an isolation guarantee.
"""
from __future__ import annotations
import argparse
import json
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler

sys.path.insert(0, str((Path(__file__).resolve().parent.parent / 'src')))
from moory.lab_protocol import sign_request, MAX_MESSAGE_BYTES
from worker_core import execute, WorkerError, looks_like_windows_vm

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def base_url(value: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ('', '/'):
        raise ValueError('A plain HTTPS origin without user information or path is required')
    return value.rstrip('/')

def send(origin: str, key: bytes, path: str, obj: dict) -> dict:
    body = json.dumps(obj, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    if len(body)>MAX_MESSAGE_BYTES: raise ValueError('request too large')
    timestamp = int(time.time()); nonce = secrets.token_hex(16)
    signature = sign_request(key, 'POST', path, timestamp, nonce, body)
    request = Request(origin + path, body, {'Content-Type':'application/json', 'X-Lab-Timestamp':str(timestamp), 'X-Lab-Nonce':nonce, 'X-Lab-Signature':signature}, method='POST')
    with build_opener(NoRedirect()).open(request, timeout=30) as response:
        raw=response.read(MAX_MESSAGE_BYTES + 1)
    if len(raw)>MAX_MESSAGE_BYTES: raise ValueError('response too large')
    parsed=json.loads(raw.decode('utf-8'))
    if not isinstance(parsed, dict): raise ValueError('invalid response')
    return parsed

def work_once(origin: str, key: bytes, root: Path, *, allow_tests: bool = False) -> bool:
    result=send(origin, key, '/lab/v1/poll', {})
    claim=result.get('claim')
    if claim is None: return False
    if not isinstance(claim, dict) or set(claim)!={'job','lease_id'}: raise ValueError('invalid claim')
    job, lease = claim['job'], claim['lease_id']
    if not isinstance(job, dict) or not isinstance(job.get('id'), str) or not isinstance(lease, str): raise ValueError('invalid job')
    try:
        output={'ok': True, 'data': execute(root, job, allow_tests=allow_tests)}
    except (WorkerError, OSError, ValueError, TypeError):
        # Do not return filesystem paths, exceptions, secrets or stack traces.
        output={'ok': False, 'error':'workspace operation failed'}
    send(origin, key, '/lab/v1/result', {'id': job['id'], 'lease_id': lease, 'result': output})
    return True

def main():
    parser=argparse.ArgumentParser(description='EXPERIMENTAL: use only inside a dedicated isolated VM')
    parser.add_argument('--url', required=True, help='HTTPS gateway origin')
    parser.add_argument('--key-file', required=True, type=Path, help='worker-only secret file, never the Moory or GitHub token')
    parser.add_argument('--workspace', required=True, type=Path)
    parser.add_argument('--confirm-isolated-vm', required=True, choices=['yes'])
    parser.add_argument('--allow-tests', action='store_true', help='Allow fixed unittest execution inside the isolated VM')
    args=parser.parse_args()
    if not looks_like_windows_vm():
        raise SystemExit("A supported Windows VM was not detected. Do not run on the personal host.")
    origin=base_url(args.url)
    key=bytes.fromhex(args.key_file.read_text(encoding='ascii').strip())
    if len(key)<32: raise ValueError('invalid worker key')
    root=args.workspace.resolve(strict=True)
    if not root.is_dir(): raise ValueError('invalid workspace')
    print('Experimental guest worker started. VM isolation is the operator’s responsibility.', flush=True)
    while True:
        try:
            if not work_once(origin,key,root,allow_tests=args.allow_tests): time.sleep(5)
        except KeyboardInterrupt:
            print('Stopped.',flush=True); break
        except Exception:
            print('Connection or job error; retrying in 10 seconds.',flush=True)
            time.sleep(10)

if __name__ == '__main__': main()
