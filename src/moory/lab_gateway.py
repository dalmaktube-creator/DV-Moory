"""Experimental loopback-only HTTP gateway. No automatic installation.

The reverse proxy must supply TLS. This is NOT ready for production: deployment,
VM isolation, key provisioning, lifecycle and MCP integration remain unfinished.
"""
from __future__ import annotations
import hmac
from contextlib import closing
import json
import re
import sqlite3
import time
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from .lab_protocol import MAX_MESSAGE_BYTES, MAX_CLOCK_SKEW_SECONDS, ProtocolError, sign_request
from .lab_queue import LabQueue

class DurableReplayGuard:
    def __init__(self, path):
        self.path = str(path)
        with closing(sqlite3.connect(self.path, isolation_level=None)) as db:
            db.execute('CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, expires INTEGER NOT NULL)')

    def verify(self, key, method, path, timestamp, nonce, body, signature, now=None):
        current = int(time.time()) if now is None else now
        expected = sign_request(key, method, path, timestamp, nonce, body)
        if not isinstance(signature, str) or not re.fullmatch(r'[a-f0-9]{64}', signature):
            raise ProtocolError('authentication failed')
        if abs(current-timestamp) > MAX_CLOCK_SKEW_SECONDS or not hmac.compare_digest(expected, signature):
            raise ProtocolError('authentication failed')
        with closing(sqlite3.connect(self.path, timeout=5, isolation_level=None)) as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                db.execute('DELETE FROM nonces WHERE expires<?', (current,))
                if db.execute('SELECT COUNT(*) FROM nonces').fetchone()[0] >= 10000:
                    raise ProtocolError('authentication failed')
                db.execute('INSERT INTO nonces VALUES (?,?)', (nonce, timestamp+MAX_CLOCK_SKEW_SECONDS))
                db.execute('COMMIT')
            except sqlite3.IntegrityError as exc:
                db.execute('ROLLBACK')
                raise ProtocolError('authentication failed') from exc
            except Exception:
                db.execute('ROLLBACK')
                raise

class Gateway(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32
    def __init__(self, address, queue, guard, key):
        if address[0] != '127.0.0.1':
            raise ValueError('gateway must bind to loopback')
        if not isinstance(key, bytes) or len(key)<32:
            raise ValueError('a strong worker key is required')
        self.queue, self.guard, self.key = queue, guard, key
        self._slots = threading.BoundedSemaphore(16)
        super().__init__(address, Handler)
    def get_request(self):
        request, client = super().get_request()
        request.settimeout(10)
        return request, client
    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try: super().process_request(request,client_address)
        except BaseException:
            self._slots.release()
            raise
    def process_request_thread(self, request, client_address):
        try: super().process_request_thread(request,client_address)
        finally: self._slots.release()

def _unique_pairs(pairs):
    obj={}
    for key,value in pairs:
        if key in obj: raise ValueError('duplicate JSON field')
        obj[key]=value
    return obj

class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *args): pass
    def _send(self, status, payload):
        data = json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Connection', 'close')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers(); self.wfile.write(data); self.close_connection = True
    def do_POST(self):
        if self.path not in ('/lab/v1/poll', '/lab/v1/result'):
            return self._send(404, {'error':'not found'})
        try:
            if self.headers.get('Transfer-Encoding') is not None:
                raise ProtocolError('invalid body')
            length = self.headers.get('Content-Length', '')
            if not length.isdigit() or int(length)>MAX_MESSAGE_BYTES:
                raise ProtocolError('invalid body')
            self.connection.settimeout(10)
            body = self.rfile.read(int(length))
            if len(body) != int(length): raise ProtocolError('invalid body')
            timestamp_raw = self.headers.get('X-Lab-Timestamp', '')
            if not re.fullmatch(r'[0-9]{1,10}', timestamp_raw): raise ProtocolError('authentication failed')
            self.server.guard.verify(self.server.key, 'POST', self.path, int(timestamp_raw),
                self.headers.get('X-Lab-Nonce',''), body, self.headers.get('X-Lab-Signature',''))
        except (ProtocolError, OSError, sqlite3.Error, ValueError):
            return self._send(401, {'error':'invalid request'})
        try:
            payload = json.loads(body.decode('utf-8'), object_pairs_hook=_unique_pairs)
            if not isinstance(payload, dict): raise ValueError()
            if self.path == '/lab/v1/poll':
                # {} is the historical poll and claims the normal lane only;
                # {"lane":"control"} claims emergency desktop_signed jobs,
                # {"lane":"normal"} is the explicit spelling of {}.
                if payload == {}:
                    lane = 'normal'
                elif set(payload) == {'lane'} and payload['lane'] in ('normal', 'control'):
                    lane = payload['lane']
                else:
                    raise ValueError()
                return self._send(200, {'claim': self.server.queue.claim(lane)})
            if set(payload) != {'id','lease_id','result'}: raise ValueError()
            if not isinstance(payload['id'], str) or not isinstance(payload['lease_id'], str): raise ValueError()
            self.server.queue.complete(payload['id'], payload['lease_id'], payload['result'])
            return self._send(200, {'ok': True})
        except (ValueError, ProtocolError, sqlite3.Error, UnicodeError):
            return self._send(400, {'error':'invalid request'})

def main():
    import argparse
    from pathlib import Path
    parser=argparse.ArgumentParser(description='Experimental loopback-only guest gateway; TLS required in proxy')
    parser.add_argument('--db',type=Path,required=True)
    parser.add_argument('--worker-key-file',type=Path,required=True)
    parser.add_argument('--port',type=int,default=8791)
    args=parser.parse_args()
    if not 1024 <= args.port <= 65535: parser.error('invalid port')
    key=bytes.fromhex(args.worker_key_file.read_text(encoding='ascii').strip())
    if len(key) != 32: parser.error('worker key must be 32 random bytes encoded as hex')
    queue=LabQueue(args.db)
    server=Gateway(('127.0.0.1',args.port),queue,DurableReplayGuard(args.db),key)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()

if __name__ == '__main__': main()
