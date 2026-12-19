"""Live WebSocket channel between the lab gateway and the VM worker.

Stage 4 of fast desktop mode.  The worker opens one outbound wss
connection (same lab domain, port 443, routed by the reverse proxy to
this gateway); the gateway claims jobs from the existing durable queue
and pushes them immediately, and results -- including binary JPEG
screenshot chunks -- return on the same connection.  The queue remains
the transport of record and the fallback: with the live channel off or
down, the worker polls exactly as before, and a job submitted while the
worker is offline waits in the queue until it reconnects.

Safety properties, mirroring the research contract:

* One active connection per worker instance; a fresh hello replaces
  (closes) the stale connection.
* Every job keeps its queue id, lease, signed payload, recipient and
  expiry; the worker's durable anti-replay receipt is unchanged.
* Receipt (ack), started and result are separate messages.  A job that
  was sent over a connection that then drops becomes ``unknown`` in the
  queue and is never handed out again automatically; a late result
  with the original lease still resolves it.
* Control-lane jobs (cancel, desktop) are claimed and sent ahead of
  normal-lane chunks, and screenshot chunks are the lowest priority on
  the worker side, so cancel never waits behind a picture.
* Message, chunk, transfer, rate and time caps bound every connection;
  the worker key is HMAC-signed in headers, never in the URL.
* Screenshots are reassembled in memory only and re-encoded into the
  queue result, where delete-after-read and the one-hour sweep apply.
"""
from __future__ import annotations

import heapq
import itertools
import json
import re
import socket
import threading
import time

from .lab_protocol import (
    LIVE_CAPABILITIES, LIVE_CHUNK_BYTES, LIVE_HEARTBEAT_SECONDS,
    LIVE_HELLO_TIMEOUT_SECONDS, LIVE_TIMEOUT_SECONDS,
    LIVE_TRANSFER_TIMEOUT_SECONDS, LIVE_VERSION, MAX_LIVE_SCREENSHOTS,
    MAX_LIVE_TRANSFER_BYTES, ProtocolError, TransferAssembler,
    WSFrameDecoder, encode_live_text, encode_ws_frame, parse_binary_chunk,
    parse_live_text, reinsert_screenshots, split_transfer,
    transfer_announcement, validate_hello,
)

_ID = re.compile(r"[a-f0-9]{32}\Z")
_LANES = ("control", "normal")  # claim order: control first
_ACK_TIMEOUT_SECONDS = 15
_CLAIM_INTERVAL_SECONDS = 0.05
_MAX_FRAMES_PER_MINUTE = 3000
# Sender priorities: lower goes first, between individual chunks.
_PRIO_CONTROL = 0
_PRIO_NORMAL = 1


class LiveRegistry:
    """At most one active live session per worker instance id."""

    def __init__(self):
        self._lock = threading.Lock()
        self._sessions: dict[str, "LiveSession"] = {}

    def register(self, session: "LiveSession"):
        """Register session, returning the stale session it replaced."""
        with self._lock:
            old = self._sessions.get(session.instance_id)
            self._sessions[session.instance_id] = session
            return old if old is not session else None

    def unregister(self, session: "LiveSession") -> None:
        with self._lock:
            if self._sessions.get(session.instance_id) is session:
                del self._sessions[session.instance_id]

    def get(self, instance_id: str):
        with self._lock:
            return self._sessions.get(instance_id)


class _PrioritySender:
    """Thread-safe priority queue of whole frames for one socket."""

    def __init__(self, sock):
        self._sock = sock
        self._heap: list = []
        self._seq = itertools.count()
        self._cond = threading.Condition()
        self.closed = False

    def put(self, priority: int, opcode: int, payload: bytes) -> bool:
        with self._cond:
            if self.closed:
                return False
            heapq.heappush(self._heap,
                           (priority, next(self._seq), opcode, payload))
            self._cond.notify()
            return True

    def close(self) -> None:
        with self._cond:
            self.closed = True
            self._cond.notify_all()

    def run(self, on_error) -> None:
        while True:
            with self._cond:
                while not self._heap and not self.closed:
                    self._cond.wait(timeout=0.5)
                if self.closed and not self._heap:
                    return
                if not self._heap:
                    continue
                _, _, opcode, payload = heapq.heappop(self._heap)
            try:
                self._sock.sendall(encode_ws_frame(opcode, payload))
            except OSError:
                on_error()
                return


class LiveSession:
    """One worker connection: reader loop plus dispatcher/sender thread."""

    def __init__(self, sock, queue, registry: LiveRegistry, *,
                 heartbeat_seconds: float = LIVE_HEARTBEAT_SECONDS,
                 timeout_seconds: float = LIVE_TIMEOUT_SECONDS,
                 hello_timeout: float = LIVE_HELLO_TIMEOUT_SECONDS,
                 claim_interval: float = _CLAIM_INTERVAL_SECONDS):
        self.sock = sock
        self.queue = queue
        self.registry = registry
        self.heartbeat_seconds = heartbeat_seconds
        self.timeout_seconds = timeout_seconds
        self.hello_timeout = hello_timeout
        self.claim_interval = claim_interval
        self.instance_id: str | None = None
        self.capabilities: list[str] = []
        self._decoder = WSFrameDecoder(expect_masked=True)
        self._sender = _PrioritySender(sock)
        self._closed = threading.Event()
        self._lock = threading.Lock()
        # job_id -> {lane, lease_id, acked, started, sent_at, deadline}
        self._inflight: dict[str, dict] = {}
        self._worker_busy: set[str] = set()
        # transfer_id -> (assembler, deadline); result assemblies keyed by
        # job id, screenshot assemblies by their transfer id.
        self._assemblies: dict[str, tuple[TransferAssembler, float]] = {}
        self._pending_results: dict[str, dict] = {}
        self._frame_times: list[float] = []
        self._last_frame = time.monotonic()
        self._hello_deadline = self._last_frame + hello_timeout
        self._dispatcher: threading.Thread | None = None

    # -- lifecycle ------------------------------------------------------
    def close(self, code: int = 1000, reason: str = "") -> None:
        if self._closed.is_set():
            return
        self._closed.set()
        self._sender.close()
        try:
            payload = code.to_bytes(2, "big") + reason.encode()[:100]
            self.sock.sendall(encode_ws_frame(8, payload))
        except OSError:
            pass
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass

    def _fail(self) -> None:
        self.close(code=1011)

    def run(self) -> None:
        sender = threading.Thread(target=self._sender.run,
                                  args=(self._fail,), daemon=True)
        sender.start()
        self._dispatcher = threading.Thread(target=self._dispatch_loop,
                                            daemon=True)
        self._dispatcher.start()
        try:
            self.sock.settimeout(1.0)
            while not self._closed.is_set():
                try:
                    data = self.sock.recv(65536)
                except socket.timeout:
                    data = None
                except OSError:
                    break
                now = time.monotonic()
                if data:
                    self._last_frame = now
                    try:
                        frames = self._decoder.feed(data)
                    except ProtocolError:
                        break
                    if not self._check_rate(now, len(frames)):
                        break
                    try:
                        for opcode, payload in frames:
                            if not self._handle_frame(opcode, payload, now):
                                raise ProtocolError("close requested")
                    except ProtocolError:
                        break
                elif data == b"":
                    break
                if self.instance_id is None and now > self._hello_deadline:
                    break
                if now - self._last_frame > self.timeout_seconds:
                    break
                self._expire_assemblies(now)
        finally:
            self.close()
            self._finish_inflight_unknown()
            if self.instance_id:
                self.registry.unregister(self)
            sender.join(timeout=2)

    def _finish_inflight_unknown(self) -> None:
        """Sent-but-unresolved jobs become unknown, never auto-rerun."""
        with self._lock:
            inflight = list(self._inflight.items())
            self._inflight.clear()
        for job_id, info in inflight:
            try:
                self.queue.mark_unknown(job_id, info["lease_id"])
            except Exception:
                pass  # lease expiry will move it to unknown instead

    def _check_rate(self, now: float, count: int) -> bool:
        self._frame_times.extend([now] * count)
        cutoff = now - 60
        self._frame_times = [t for t in self._frame_times if t > cutoff]
        return len(self._frame_times) <= _MAX_FRAMES_PER_MINUTE

    def _expire_assemblies(self, now: float) -> None:
        stale = [tid for tid, (_, deadline) in self._assemblies.items()
                 if deadline < now]
        for tid in stale:
            del self._assemblies[tid]
            self._pending_results.pop(tid, None)

    # -- inbound --------------------------------------------------------
    def _handle_frame(self, opcode: int, payload: bytes, now: float) -> bool:
        if opcode == 9:  # ping -> pong, ahead of queued chunks
            self._sender.put(_PRIO_CONTROL, 10, payload)
            return True
        if opcode == 10:  # pong: heartbeat proof, already timestamped
            return True
        if opcode == 8:
            return False
        if self.instance_id is None:
            if opcode != 1:
                raise ProtocolError("hello must be first")
            return self._handle_hello(parse_live_text(payload))
        if opcode == 2:
            self._handle_chunk(payload)
            return True
        message = parse_live_text(payload)
        kind = message["type"]
        if kind == "heartbeat":
            busy = message.get("busy_lanes")
            if not isinstance(busy, list) or any(
                    lane not in ("normal", "control") for lane in busy):
                raise ProtocolError("invalid heartbeat")
            with self._lock:
                self._worker_busy = set(busy)
        elif kind in ("ack", "started"):
            job_id = message.get("job_id")
            with self._lock:
                info = self._inflight.get(job_id)
                if info is not None:
                    info["acked" if kind == "ack" else "started"] = True
        elif kind == "busy":
            if message.get("lane") in ("normal", "control"):
                with self._lock:
                    self._worker_busy.add(message["lane"])
        elif kind == "idle":
            if message.get("lane") in ("normal", "control"):
                with self._lock:
                    self._worker_busy.discard(message["lane"])
        elif kind == "result_begin":
            self._handle_result_begin(message, now)
        else:
            raise ProtocolError("unknown live message")
        return True

    def _handle_hello(self, message: dict) -> bool:
        hello = validate_hello(message)
        self.instance_id = hello["worker_instance_id"]
        self.capabilities = list(hello["capabilities"])
        with self._lock:
            self._worker_busy = set(hello["busy_lanes"])
        old = self.registry.register(self)
        if old is not None:
            # Fresh connection wins; the stale one is closed and its
            # unresolved jobs become unknown (late results still land).
            old.close(code=4001, reason="replaced")
        welcome = {
            "type": "welcome", "version": LIVE_VERSION,
            "heartbeat_seconds": self.heartbeat_seconds,
            "chunk_bytes": LIVE_CHUNK_BYTES,
            "max_transfer_bytes": MAX_LIVE_TRANSFER_BYTES,
            "capabilities": list(LIVE_CAPABILITIES),
            "server_time": int(time.time()),
        }
        self._sender.put(_PRIO_CONTROL, 1, encode_live_text(welcome))
        return True

    def _handle_result_begin(self, message: dict, now: float) -> None:
        job_id, lease_id = message.get("job_id"), message.get("lease_id")
        if not isinstance(job_id, str) or not _ID.fullmatch(job_id) \
                or not isinstance(lease_id, str) \
                or not _ID.fullmatch(lease_id):
            raise ProtocolError("invalid result_begin")
        if job_id in self._pending_results:
            raise ProtocolError("duplicate result_begin")
        result_ann = message.get("result")
        shots = message.get("screenshots")
        if not isinstance(result_ann, dict) or not isinstance(shots, list) \
                or len(shots) > MAX_LIVE_SCREENSHOTS:
            raise ProtocolError("invalid result_begin")
        deadline = now + LIVE_TRANSFER_TIMEOUT_SECONDS
        assembler = TransferAssembler(
            "R", job_id, result_ann.get("total_bytes"),
            result_ann.get("chunks"), result_ann.get("sha256"))
        self._assemblies[job_id] = (assembler, deadline)
        shot_ids = []
        for ann in shots:
            if not isinstance(ann, dict):
                raise ProtocolError("invalid result_begin")
            transfer_id = ann.get("transfer_id")
            shot = TransferAssembler(
                "S", transfer_id, ann.get("total_bytes"),
                ann.get("chunks"), ann.get("sha256"))
            if transfer_id in self._assemblies:
                raise ProtocolError("duplicate screenshot transfer")
            self._assemblies[transfer_id] = (shot, deadline)
            shot_ids.append(transfer_id)
        self._pending_results[job_id] = {
            "lease_id": lease_id, "result": None,
            "screenshots": {}, "shot_ids": shot_ids,
        }
        self._maybe_complete_result(job_id)

    def _handle_chunk(self, payload: bytes) -> None:
        chunk = parse_binary_chunk(payload)
        entry = self._assemblies.get(chunk["transfer_id"])
        if entry is None:
            raise ProtocolError("unannounced live chunk")
        joined = entry[0].add(chunk)
        if joined is None:
            return
        del self._assemblies[chunk["transfer_id"]]
        if chunk["kind"] == "R":
            pending = self._pending_results.get(chunk["transfer_id"])
            if pending is None:
                raise ProtocolError("result chunk without result_begin")
            pending["result"] = joined
            self._maybe_complete_result(chunk["transfer_id"])
        elif chunk["kind"] == "S":
            for job_id, pending in self._pending_results.items():
                if chunk["transfer_id"] in pending["shot_ids"]:
                    pending["screenshots"][chunk["transfer_id"]] = joined
                    self._maybe_complete_result(job_id)
                    return
            raise ProtocolError("screenshot chunk without result_begin")
        else:
            raise ProtocolError("job chunks only flow server to worker")

    def _maybe_complete_result(self, job_id: str) -> None:
        pending = self._pending_results.get(job_id)
        if pending is None or pending["result"] is None \
                or len(pending["screenshots"]) < len(pending["shot_ids"]):
            return
        del self._pending_results[job_id]
        ok = False
        try:
            result = json.loads(pending["result"].decode("utf-8"))
            if not isinstance(result, dict):
                raise ProtocolError("invalid result")
            result = reinsert_screenshots(result, pending["screenshots"])
            self.queue.complete(job_id, pending["lease_id"], result)
            ok = True
        except Exception:
            ok = False
        with self._lock:
            self._inflight.pop(job_id, None)
        self._sender.put(_PRIO_CONTROL, 1, encode_live_text(
            {"type": "result_ack", "job_id": job_id, "ok": ok}))

    # -- outbound dispatch ----------------------------------------------
    def _dispatch_loop(self) -> None:
        last_claim_check = 0.0
        last_ping = time.monotonic()
        while not self._closed.is_set():
            now = time.monotonic()
            if self.instance_id is not None:
                if now - last_ping >= self.heartbeat_seconds:
                    last_ping = now
                    self._sender.put(_PRIO_CONTROL, 9, b"hb")
                if now - last_claim_check >= self.claim_interval:
                    last_claim_check = now
                    self._claim_and_send(now)
                self._check_inflight(now)
            self._closed.wait(0.01)

    def _check_inflight(self, now: float) -> None:
        with self._lock:
            items = list(self._inflight.items())
        for job_id, info in items:
            if not info["acked"] and now - info["sent_at"] \
                    > _ACK_TIMEOUT_SECONDS:
                # Worker never receipted a fully sent job: the channel
                # is wedged.  Close; the job becomes unknown, not rerun.
                self.close(code=1011, reason="ack timeout")
                return
            if now > info["deadline"]:
                with self._lock:
                    self._inflight.pop(job_id, None)
                try:
                    self.queue.mark_unknown(job_id, info["lease_id"])
                except Exception:
                    pass

    def _claim_and_send(self, now: float) -> None:
        for lane in _LANES:
            with self._lock:
                lane_busy = lane in self._worker_busy or any(
                    info["lane"] == lane
                    for info in self._inflight.values())
            if lane_busy:
                continue
            try:
                if not self.queue.has_pending(lane):
                    continue
                claim = self.queue.claim(lane, live=True)
            except Exception:
                return
            if claim is None:
                continue
            job, lease_id = claim["job"], claim["lease_id"]
            raw = json.dumps(job, ensure_ascii=False,
                             separators=(",", ":")).encode("utf-8")
            announcement = transfer_announcement("J", job["id"], raw)
            priority = _PRIO_CONTROL if lane == "control" else _PRIO_NORMAL
            lease_seconds = 60 if lane == "control" else 960
            with self._lock:
                self._inflight[job["id"]] = {
                    "lane": lane, "lease_id": lease_id, "acked": False,
                    "started": False, "sent_at": now,
                    "deadline": now + lease_seconds,
                }
            begin = {"type": "job_begin", "lane": lane,
                     "lease_id": lease_id, "job_id": job["id"],
                     "transfer": announcement}
            if not self._sender.put(priority, 1, encode_live_text(begin)):
                return
            for chunk in split_transfer("J", job["id"], raw):
                if not self._sender.put(priority, 2, chunk):
                    return
