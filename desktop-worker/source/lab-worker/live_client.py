"""Live WebSocket client for the Moory Desktop worker (stage 4).

Stdlib only (socket + ssl): the bundled Python 3.13 has no WebSocket
library and none is added.  The worker dials out to wss on the same lab
domain/port 443 as polling, HMAC-signs the upgrade request exactly like
poll/result (the worker key never appears in the URL), says hello with
its instance id, version and capabilities, and then receives queued
jobs the moment the gateway claims them.  Results return on the same
connection; JPEG screenshots travel as raw binary chunks, never
base64-in-JSON.

Priority on the send side: acknowledgements, started, heartbeat and
pongs jump ahead of result chunks, which jump ahead of screenshot
chunks -- a cancel arriving from the server is read on its own thread
and never waits behind a picture in either direction.

Reconnect uses exponential backoff with jitter (1s doubling to 60s).
While disconnected the caller keeps polling the queue, so the live
channel is an accelerator, never a single point of failure; a job that
was executing when the connection dropped is delivered afterwards by
the HTTP result fallback (or over the fresh connection), and the
server marks it ``unknown`` rather than ever rerunning it.
"""
from __future__ import annotations

import base64
import hashlib
import heapq
import itertools
import json
import random
import secrets
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit

from moory.lab_protocol import (
    LIVE_CAPABILITIES, LIVE_HEARTBEAT_SECONDS, LIVE_PATH,
    LIVE_TIMEOUT_SECONDS, LIVE_TRANSFER_TIMEOUT_SECONDS, LIVE_VERSION,
    ProtocolError, TransferAssembler, WSFrameDecoder, encode_live_text,
    encode_ws_frame, extract_screenshots, live_backoff_delay,
    parse_binary_chunk, parse_live_text, sign_request, split_transfer,
    transfer_announcement,
)

WORKER_VERSION = "live-2"


class PingTracker:
    """Round-trip ping with EWMA smoothing (pure, unit-testable).

    ``sample(rtt_ms)`` returns the snapshot dict the GUI displays:
    last, EWMA (alpha 0.2), min, max and sample count.  Network ping
    is kept separate from job execution / screenshot encode time,
    which the agent reports in its health event.
    """

    def __init__(self, alpha: float = 0.2):
        self.alpha = alpha
        self.last = None
        self.ewma = None
        self.minimum = None
        self.maximum = None
        self.count = 0

    def sample(self, rtt_ms: float) -> dict:
        rtt = max(0.0, float(rtt_ms))
        self.last = rtt
        self.ewma = rtt if self.ewma is None else (
            self.alpha * rtt + (1 - self.alpha) * self.ewma)
        self.minimum = rtt if self.minimum is None else min(self.minimum, rtt)
        self.maximum = rtt if self.maximum is None else max(self.maximum, rtt)
        self.count += 1
        return self.snapshot()

    def snapshot(self) -> dict:
        def rnd(value):
            return None if value is None else round(value, 1)
        return {"ping_ms": rnd(self.last), "ping_ewma_ms": rnd(self.ewma),
                "ping_min_ms": rnd(self.minimum),
                "ping_max_ms": rnd(self.maximum), "ping_samples": self.count}
_PRIO_CONTROL = 0
_PRIO_RESULT = 1
_PRIO_SCREENSHOT = 2


class _Connection:
    """One established connection: priority sender + result waiters."""

    def __init__(self, sock):
        self.sock = sock
        self.closed = threading.Event()
        self._heap: list = []
        self._seq = itertools.count()
        self._cond = threading.Condition()
        self._result_waiters: dict[str, tuple[threading.Event, dict]] = {}
        self._waiters_lock = threading.Lock()
        self.last_frame = time.monotonic()
        self.welcome = None

    def put(self, priority: int, opcode: int, payload: bytes) -> bool:
        with self._cond:
            if self.closed.is_set():
                return False
            heapq.heappush(self._heap,
                           (priority, next(self._seq), opcode, payload))
            self._cond.notify()
            return True

    def put_text(self, priority: int, obj: dict) -> bool:
        return self.put(priority, 1, encode_live_text(obj))

    def close(self) -> None:
        if self.closed.is_set():
            return
        self.closed.set()
        with self._cond:
            self._cond.notify_all()
        with self._waiters_lock:
            waiters = list(self._result_waiters.values())
            self._result_waiters.clear()
        for event, box in waiters:
            box.setdefault("ok", False)
            event.set()
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass

    def sender_loop(self) -> None:
        while True:
            with self._cond:
                while not self._heap and not self.closed.is_set():
                    self._cond.wait(timeout=0.5)
                if self.closed.is_set() and not self._heap:
                    return
                if not self._heap:
                    continue
                _, _, opcode, payload = heapq.heappop(self._heap)
            try:
                self.sock.sendall(encode_ws_frame(
                    opcode, payload, mask_key=secrets.token_bytes(4)))
            except OSError:
                self.close()
                return

    def expect_result_ack(self, job_id: str):
        event, box = threading.Event(), {}
        with self._waiters_lock:
            self._result_waiters[job_id] = (event, box)
        return event, box

    def resolve_result_ack(self, job_id: str, ok: bool) -> None:
        with self._waiters_lock:
            waiter = self._result_waiters.pop(job_id, None)
        if waiter is not None:
            waiter[1]["ok"] = ok
            waiter[0].set()


class LiveClient:
    """Reconnecting live channel; callbacks run on client threads.

    ``on_job(job, lease_id, lane)`` must return quickly (enqueue the job
    for the lane executor); the client has already sent the receipt ack
    before calling it.  ``busy_lanes()`` reports lanes currently running
    a poll-claimed job so the gateway does not double-dispatch.
    """

    def __init__(self, origin: str, key: bytes, instance_id: str, *,
                 on_job, busy_lanes, on_state=None, on_ping=None,
                 heartbeat_seconds: float = LIVE_HEARTBEAT_SECONDS,
                 timeout_seconds: float = LIVE_TIMEOUT_SECONDS,
                 allow_insecure_localhost: bool = False):
        self.origin = origin.rstrip("/")
        self.key = key
        self.instance_id = instance_id
        self.on_job = on_job
        self.busy_lanes = busy_lanes
        self.on_state = on_state or (lambda connected: None)
        self.on_ping = on_ping or (lambda snapshot: None)
        self.ping = PingTracker()
        self._ping_sent_at = None
        self.heartbeat_seconds = heartbeat_seconds
        self.timeout_seconds = timeout_seconds
        self.allow_insecure_localhost = allow_insecure_localhost
        self.connected = threading.Event()
        self._connection: _Connection | None = None
        self._lock = threading.Lock()
        self._assemblies: dict[str, tuple[TransferAssembler, dict, float]] = {}

    # -- public send API (safe from any thread) -------------------------
    def send_started(self, job_id: str) -> None:
        conn = self._current()
        if conn:
            conn.put_text(_PRIO_CONTROL,
                          {"type": "started", "job_id": job_id})

    def send_busy(self, lane: str, job_id: str) -> None:
        conn = self._current()
        if conn:
            conn.put_text(_PRIO_CONTROL,
                          {"type": "busy", "lane": lane, "job_id": job_id})

    def send_idle(self, lane: str) -> None:
        conn = self._current()
        if conn:
            conn.put_text(_PRIO_CONTROL, {"type": "idle", "lane": lane})

    def send_result(self, job_id: str, lease_id: str, result: dict,
                    timeout: float = 30.0) -> bool:
        """Send a result (screenshots as binary chunks); True if acked.

        False means the caller should deliver by the HTTP fallback: the
        server either never saw it or already resolved the job, and the
        queue's lease check makes the duplicate harmless either way.
        """
        conn = self._current()
        if conn is None:
            return False
        try:
            stripped, transfers = extract_screenshots(
                result, lambda: secrets.token_hex(16))
            raw = json.dumps(stripped, ensure_ascii=False,
                             separators=(",", ":")).encode("utf-8")
            announcements = [transfer_announcement(
                "S", t["transfer_id"], t["data"]) for t in transfers]
        except (ProtocolError, ValueError):
            return False
        event, box = conn.expect_result_ack(job_id)
        begin = {"type": "result_begin", "job_id": job_id,
                 "lease_id": lease_id,
                 "result": transfer_announcement("R", job_id, raw),
                 "screenshots": announcements}
        if not conn.put_text(_PRIO_RESULT, begin):
            conn.resolve_result_ack(job_id, False)
            return False
        for chunk in split_transfer("R", job_id, raw):
            conn.put(_PRIO_RESULT, 2, chunk)
        for transfer in transfers:
            for chunk in split_transfer("S", transfer["transfer_id"],
                                        transfer["data"]):
                conn.put(_PRIO_SCREENSHOT, 2, chunk)
        if not event.wait(timeout):
            conn.resolve_result_ack(job_id, False)
            return False
        return bool(box.get("ok"))

    def _current(self) -> _Connection | None:
        with self._lock:
            conn = self._connection
        if conn is not None and not conn.closed.is_set():
            return conn
        return None

    # -- connection loop --------------------------------------------------
    def run_forever(self, stop: threading.Event) -> None:
        attempt = 0
        while not stop.is_set():
            try:
                conn = self._connect()
            except Exception:
                conn = None
            if conn is None:
                delay = live_backoff_delay(attempt, random.random())
                attempt += 1
                stop.wait(delay)
                continue
            attempt = 0
            with self._lock:
                self._connection = conn
            self.connected.set()
            self.on_state(True)
            try:
                self._serve(conn, stop)
            finally:
                conn.close()
                with self._lock:
                    if self._connection is conn:
                        self._connection = None
                self.connected.clear()
                self.on_state(False)
            if not stop.is_set():
                delay = live_backoff_delay(attempt, random.random())
                attempt += 1
                stop.wait(delay)

    def _connect(self) -> _Connection:
        parsed = urlsplit(self.origin)
        host = parsed.hostname
        if not host or parsed.username or parsed.password \
                or parsed.query or parsed.fragment \
                or parsed.path not in ("", "/"):
            raise ValueError("invalid live origin")
        if parsed.scheme == "https":
            port = parsed.port or 443
            raw = socket.create_connection((host, port), timeout=15)
            context = ssl.create_default_context()
            sock = context.wrap_socket(raw, server_hostname=host)
        elif parsed.scheme == "http" and self.allow_insecure_localhost \
                and host in ("127.0.0.1", "localhost", "::1"):
            # Test-only plain loopback; production origins are https and
            # the gateway itself only ever listens on loopback behind TLS.
            port = parsed.port or 80
            sock = socket.create_connection((host, port), timeout=15)
        else:
            raise ValueError("live channel requires an https origin")
        try:
            sock.settimeout(15)
            ws_key = base64.b64encode(secrets.token_bytes(16)).decode()
            timestamp = int(time.time())
            nonce = secrets.token_hex(16)
            signature = sign_request(self.key, "GET", LIVE_PATH,
                                     timestamp, nonce, b"")
            host_header = host if (parsed.scheme, port) in (
                ("https", 443), ("http", 80)) else f"{host}:{port}"
            request = (
                f"GET {LIVE_PATH} HTTP/1.1\r\nHost: {host_header}\r\n"
                "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                f"X-Lab-Timestamp: {timestamp}\r\n"
                f"X-Lab-Nonce: {nonce}\r\n"
                f"X-Lab-Signature: {signature}\r\n\r\n"
            ).encode("ascii")
            sock.sendall(request)
            response = bytearray()
            while b"\r\n\r\n" not in response:
                chunk = sock.recv(4096)
                if not chunk or len(response) > 16384:
                    raise ConnectionError("live upgrade refused")
                response.extend(chunk)
            head, _, leftover = bytes(response).partition(b"\r\n\r\n")
            lines = head.decode("iso-8859-1").split("\r\n")
            if not lines or " 101" not in lines[0]:
                raise ConnectionError("live upgrade refused")
            headers = {}
            for line in lines[1:]:
                name, _, value = line.partition(":")
                headers[name.strip().lower()] = value.strip()
            expected = base64.b64encode(hashlib.sha1(
                (ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
                .encode("ascii")).digest()).decode("ascii")
            if headers.get("sec-websocket-accept") != expected:
                raise ConnectionError("live upgrade refused")
            conn = _Connection(sock)
            conn.leftover = leftover
            return conn
        except Exception:
            sock.close()
            raise

    def _serve(self, conn: _Connection, stop: threading.Event) -> None:
        sender = threading.Thread(target=conn.sender_loop, daemon=True)
        sender.start()
        hello = {"type": "hello", "version": LIVE_VERSION,
                 "worker_instance_id": self.instance_id,
                 "worker_version": WORKER_VERSION,
                 "capabilities": list(LIVE_CAPABILITIES),
                 "busy_lanes": sorted(self.busy_lanes())}
        conn.put_text(_PRIO_CONTROL, hello)
        decoder = WSFrameDecoder(expect_masked=False)
        last_heartbeat = time.monotonic()
        last_ping = 0.0
        conn.sock.settimeout(1.0)
        pending = getattr(conn, "leftover", b"")
        try:
            while not stop.is_set() and not conn.closed.is_set():
                if pending:
                    data, pending = pending, b""
                else:
                    try:
                        data = conn.sock.recv(65536)
                    except socket.timeout:
                        data = None
                    except OSError:
                        return
                    if data == b"":
                        return
                now = time.monotonic()
                if data:
                    conn.last_frame = now
                    try:
                        frames = decoder.feed(data)
                        for opcode, payload in frames:
                            if not self._handle_frame(conn, opcode, payload):
                                return
                    except ProtocolError:
                        return
                if now - conn.last_frame > self.timeout_seconds:
                    return
                if now - last_heartbeat >= self.heartbeat_seconds:
                    last_heartbeat = now
                    conn.put_text(_PRIO_CONTROL, {
                        "type": "heartbeat",
                        "busy_lanes": sorted(self.busy_lanes())})
                if now - last_ping >= 5:
                    # WebSocket ping every 5 s; the gateway answers pong
                    # ahead of queued chunks, so this is network RTT.
                    last_ping = now
                    self._ping_sent_at = time.monotonic()
                    conn.put(_PRIO_CONTROL, 9, b"moory-ping")
                self._expire_assemblies(now)
        finally:
            conn.close()
            sender.join(timeout=2)

    def _expire_assemblies(self, now: float) -> None:
        stale = [tid for tid, (_, _, deadline) in self._assemblies.items()
                 if deadline < now]
        for tid in stale:
            del self._assemblies[tid]

    def _handle_frame(self, conn: _Connection, opcode: int,
                      payload: bytes) -> bool:
        if opcode == 9:
            conn.put(_PRIO_CONTROL, 10, payload)
            return True
        if opcode == 10:  # pong: round-trip proof for the ping above
            if self._ping_sent_at is not None:
                rtt_ms = (time.monotonic() - self._ping_sent_at) * 1000
                self._ping_sent_at = None
                try:
                    self.on_ping(self.ping.sample(rtt_ms))
                except Exception:
                    pass  # display callback must never kill the channel
            return True
        if opcode == 8:
            return False
        if opcode == 2:
            chunk = parse_binary_chunk(payload)
            entry = self._assemblies.get(chunk["transfer_id"])
            if entry is None:
                raise ProtocolError("unannounced job chunk")
            joined = entry[0].add(chunk)
            if joined is None:
                return True
            _, meta, _ = self._assemblies.pop(chunk["transfer_id"])
            job = json.loads(joined.decode("utf-8"))
            if not isinstance(job, dict) or job.get("id") != meta["job_id"]:
                raise ProtocolError("job transfer mismatch")
            # Receipt first, execution second: ack means "received and
            # queued", started (sent by the executor) means "running".
            conn.put_text(_PRIO_CONTROL,
                          {"type": "ack", "job_id": meta["job_id"]})
            self.on_job(job, meta["lease_id"], meta["lane"])
            return True
        message = parse_live_text(payload)
        kind = message["type"]
        if kind == "welcome":
            if message.get("version") != LIVE_VERSION:
                raise ProtocolError("live version mismatch")
            conn.welcome = message
        elif kind == "job_begin":
            lane = message.get("lane")
            job_id, lease_id = message.get("job_id"), message.get("lease_id")
            transfer = message.get("transfer")
            if lane not in ("normal", "control") \
                    or not isinstance(transfer, dict) \
                    or transfer.get("transfer_id") != job_id:
                raise ProtocolError("invalid job_begin")
            assembler = TransferAssembler(
                "J", job_id, transfer.get("total_bytes"),
                transfer.get("chunks"), transfer.get("sha256"))
            if job_id in self._assemblies:
                raise ProtocolError("duplicate job transfer")
            self._assemblies[job_id] = (
                assembler,
                {"job_id": job_id, "lease_id": lease_id, "lane": lane},
                time.monotonic() + LIVE_TRANSFER_TIMEOUT_SECONDS)
        elif kind == "result_ack":
            conn.resolve_result_ack(message.get("job_id"),
                                    message.get("ok") is True)
        else:
            raise ProtocolError("unknown live message")
        return True
