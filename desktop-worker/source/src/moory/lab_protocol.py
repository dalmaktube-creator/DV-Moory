"""Experimental primitives for an isolated laptop lab; no network service.

This module is intentionally not registered as an MCP tool and does not execute
commands or access the host filesystem. Do not expose it as a service without
persistent anti-replay state, independent identities, TLS and security review.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import threading
import time
from collections import OrderedDict
from typing import Any

# One signed job must carry a whole code patch/diff in a single transfer:
# 1 MiB message budget, 500 KB signed payload (see signed_exec), so agents
# never split a patch into dozens of tiny jobs that spam the worker log.
MAX_MESSAGE_BYTES = 1048576
MAX_PAYLOAD_BYTES = 500000
MAX_CLOCK_SKEW_SECONDS = 60
_ID = re.compile(r"[a-f0-9]{32}\Z")
_HEX_MAC = re.compile(r"[a-f0-9]{64}\Z")

def clean_job_title(value: object) -> str:
    """Validate the short human title shown in the worker log (display only)."""
    if not isinstance(value, str):
        raise ProtocolError("invalid job title")
    title = " ".join(value.split())
    if not 3 <= len(title.split()) <= 12 or len(title) > 90 or any(ord(c) < 32 for c in title):
        raise ProtocolError("invalid job title")
    return title

class ProtocolError(ValueError):
    """An invalid or unauthorized message, without exposing secret values."""


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ProtocolError("duplicate JSON field")
        obj[key] = value
    return obj


def decode_job(raw: bytes) -> dict[str, Any]:
    """Parse a narrowly defined diagnostic job, rejecting unknown fields."""
    if not isinstance(raw, bytes) or len(raw) > MAX_MESSAGE_BYTES:
        raise ProtocolError("invalid message length")
    try:
        job = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ProtocolError("invalid JSON") from exc
    if not isinstance(job, dict) or not isinstance(job.get("id"), str) or not _ID.fullmatch(job["id"]):
        raise ProtocolError("invalid job id")
    action = job.get("action")
    if not isinstance(action, str):
        raise ProtocolError("invalid action")
    fields = {"device_info": {"id", "action"}, "run_tests": {"id", "action"}, "list_files": {"id", "action", "path"},
              "read_text": {"id", "action", "path"},
              "write_text": {"id", "action", "path", "text", "expected_sha256"},
              "exec_signed": {"id", "action", "payload", "signature"},
              # Emergency desktop control: same signed transport shape as
              # exec_signed (payload/signature, optional display title);
              # the queue routes it to the separate control lane.
              "desktop_signed": {"id", "action", "payload", "signature"}}
    if action not in fields or set(job) not in (fields[action], fields[action] | {'title'}):
        raise ProtocolError("unsupported action or fields")
    if 'title' in job:
        job['title'] = clean_job_title(job['title'])
    if action in ("list_files", "read_text", "write_text") and (not isinstance(job["path"], str) or len(job["path"]) > 512):
        raise ProtocolError("invalid path")
    if action == "write_text":
        if not isinstance(job["text"], str) or len(job["text"].encode("utf-8")) > MAX_PAYLOAD_BYTES:
            raise ProtocolError("invalid text")
        expected = job["expected_sha256"]
        if not isinstance(expected, str) or not (expected == "new" or _HEX_MAC.fullmatch(expected)):
            raise ProtocolError("invalid expected hash")
    if action in ("exec_signed", "desktop_signed"):
        if not isinstance(job["payload"], str) or len(job["payload"].encode("utf-8")) > MAX_PAYLOAD_BYTES:
            raise ProtocolError("invalid execution payload")
        if not isinstance(job["signature"], str) or not re.fullmatch(r"[a-f0-9]{768}", job["signature"]):
            raise ProtocolError("invalid execution signature")
    return job


def _signed_data(method: str, path: str, timestamp: int, nonce: str, body: bytes) -> bytes:
    if method not in ("GET", "POST") or path not in ("/lab/v1/poll", "/lab/v1/result", "/lab/v1/live"):
        raise ProtocolError("invalid request target")
    if type(timestamp) is not int or timestamp < 0 or timestamp > 9999999999:
        raise ProtocolError("invalid timestamp")
    if not isinstance(nonce, str) or not _ID.fullmatch(nonce):
        raise ProtocolError("invalid nonce")
    if not isinstance(body, bytes) or len(body) > MAX_MESSAGE_BYTES:
        raise ProtocolError("invalid request body")
    digest = hashlib.sha256(body).hexdigest()
    return f"moory-lab-v1\n{method}\n{path}\n{timestamp}\n{nonce}\n{digest}".encode("ascii")


def sign_request(key: bytes, method: str, path: str, timestamp: int, nonce: str, body: bytes) -> str:
    if not isinstance(key, bytes) or len(key) < 32:
        raise ProtocolError("key must be at least 32 bytes")
    return hmac.new(key, _signed_data(method, path, timestamp, nonce, body), hashlib.sha256).hexdigest()


class ReplayGuard:
    """Thread-safe bounded *in-memory* guard for testing only, not deployment.

    Reject when full rather than evicting unexpired nonces. State is lost on
    restart and is not shared between processes, so production needs durable,
    atomic replay protection and separate keys per identity.
    """
    def __init__(self, capacity: int = 10000):
        if type(capacity) is not int or not 1 <= capacity <= 100000:
            raise ValueError("invalid capacity")
        self.capacity = capacity
        self._seen: OrderedDict[str, int] = OrderedDict()
        self._lock = threading.Lock()

    def verify(self, key: bytes, method: str, path: str, timestamp: int, nonce: str,
               body: bytes, signature: str, *, now: int | None = None) -> None:
        now = int(time.time()) if now is None else now
        if type(now) is not int:
            raise ProtocolError("invalid clock")
        expected = sign_request(key, method, path, timestamp, nonce, body)
        if not isinstance(signature, str) or not _HEX_MAC.fullmatch(signature):
            raise ProtocolError("authentication failed")
        if abs(now - timestamp) > MAX_CLOCK_SKEW_SECONDS or not hmac.compare_digest(expected, signature):
            raise ProtocolError("authentication failed")
        with self._lock:
            # Timestamp may be in the future, so retain until it can no longer
            # pass the clock-skew check; scan all because arrival order varies.
            for old_nonce, expiry in list(self._seen.items()):
                if expiry < now:
                    del self._seen[old_nonce]
            if nonce in self._seen:
                raise ProtocolError("replayed request")
            if len(self._seen) >= self.capacity:
                raise ProtocolError("replay guard full")
            self._seen[nonce] = timestamp + MAX_CLOCK_SKEW_SECONDS

# ---------------------------------------------------------------------------
# Live channel (stage 4): one outbound WebSocket from the worker to the
# gateway, wss on the same lab domain/port 443 through the reverse proxy.
# Stdlib RFC 6455 framing only -- no new dependency on either side.  The
# worker key never travels in the URL: the upgrade request is HMAC-signed
# exactly like poll/result (GET /lab/v1/live, empty body, durable nonce).
# Small control messages are JSON text frames; anything large (a signed job,
# a result, a JPEG screenshot) moves as numbered binary chunks so a
# priority control message (cancel) can jump between chunks instead of
# waiting behind one big frame.  Screenshots therefore cross the wire as
# raw JPEG bytes, never base64-in-JSON, and are only re-encoded into the
# queue result on the server, where the existing delete-after-read and
# one-hour sweep rules apply unchanged.
# ---------------------------------------------------------------------------

LIVE_PATH = "/lab/v1/live"
LIVE_VERSION = 1
LIVE_HEARTBEAT_SECONDS = 15
LIVE_TIMEOUT_SECONDS = 45
LIVE_HELLO_TIMEOUT_SECONDS = 10
LIVE_TRANSFER_TIMEOUT_SECONDS = 30
MAX_LIVE_TEXT_BYTES = 16384
LIVE_CHUNK_BYTES = 16384
MAX_LIVE_TRANSFER_BYTES = MAX_MESSAGE_BYTES
MAX_LIVE_CHUNKS = 32
MAX_LIVE_SCREENSHOTS = 4
MAX_LIVE_SCREENSHOT_BYTES = 131072
LIVE_CAPABILITIES = ("jobs", "control", "binary_screenshot", "cancel",
                     "heartbeat", "unknown_state")
_WS_OPCODES = (1, 2, 8, 9, 10)
_CHUNK_MAGIC = b"ML1"
_CHUNK_KINDS = ("J", "R", "S")  # job, result, screenshot


def encode_ws_frame(opcode: int, payload: bytes,
                    mask_key: bytes | None = None) -> bytes:
    """Encode one unfragmented RFC 6455 frame (client frames are masked)."""
    if opcode not in _WS_OPCODES or not isinstance(payload, bytes):
        raise ProtocolError("invalid websocket frame")
    if opcode >= 8 and len(payload) > 125:
        raise ProtocolError("invalid websocket frame")
    if mask_key is not None and len(mask_key) != 4:
        raise ProtocolError("invalid websocket frame")
    length = len(payload)
    mask_bit = 0x80 if mask_key else 0
    if length < 126:
        header = bytes((0x80 | opcode, mask_bit | length))
    elif length <= 0xFFFF:
        header = bytes((0x80 | opcode, mask_bit | 126)) + \
            length.to_bytes(2, "big")
    else:
        header = bytes((0x80 | opcode, mask_bit | 127)) + \
            length.to_bytes(8, "big")
    if not mask_key:
        return header + payload
    masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return header + mask_key + masked


class WSFrameDecoder:
    """Incremental, strict frame decoder for the live channel.

    Fragmented messages, RSV bits, non-minimal lengths, oversize frames
    and wrong masking (clients must mask, servers must not) are all
    rejected: both peers are ours and only ever send whole frames.
    """

    def __init__(self, *, expect_masked: bool):
        self.expect_masked = expect_masked
        self._buffer = bytearray()

    def feed(self, data: bytes) -> list[tuple[int, bytes]]:
        if not isinstance(data, bytes):
            raise ProtocolError("invalid websocket frame")
        self._buffer.extend(data)
        if len(self._buffer) > MAX_LIVE_TRANSFER_BYTES:
            raise ProtocolError("websocket frame too large")
        frames = []
        while True:
            frame = self._try_parse()
            if frame is None:
                return frames
            frames.append(frame)

    def _try_parse(self):
        buf = self._buffer
        if len(buf) < 2:
            return None
        fin, opcode = buf[0] & 0x80, buf[0] & 0x0F
        if not fin or buf[0] & 0x70 or opcode not in _WS_OPCODES:
            raise ProtocolError("invalid websocket frame")
        masked = bool(buf[1] & 0x80)
        if masked != self.expect_masked:
            raise ProtocolError("invalid websocket frame")
        length = buf[1] & 0x7F
        offset = 2
        if length == 126:
            if len(buf) < offset + 2:
                return None
            length = int.from_bytes(buf[offset:offset + 2], "big")
            offset += 2
            if length < 126:
                raise ProtocolError("invalid websocket frame")
        elif length == 127:
            if len(buf) < offset + 8:
                return None
            length = int.from_bytes(buf[offset:offset + 8], "big")
            offset += 8
            if length <= 0xFFFF or length > MAX_LIVE_TRANSFER_BYTES:
                raise ProtocolError("invalid websocket frame")
        cap = 125 if opcode >= 8 else (
            MAX_LIVE_TEXT_BYTES if opcode == 1
            else LIVE_CHUNK_BYTES + 64)
        if length > cap:
            raise ProtocolError("websocket frame too large")
        if masked:
            if len(buf) < offset + 4:
                return None
            mask_key = bytes(buf[offset:offset + 4])
            offset += 4
        else:
            mask_key = None
        if len(buf) < offset + length:
            return None
        payload = bytes(buf[offset:offset + length])
        del buf[:offset + length]
        if mask_key:
            payload = bytes(b ^ mask_key[i % 4]
                            for i, b in enumerate(payload))
        if opcode == 8 and len(payload) == 1:
            raise ProtocolError("invalid websocket frame")
        return opcode, payload


def chunk_binary(kind: str, transfer_id: str, seq: int, total: int,
                 data: bytes) -> bytes:
    if kind not in _CHUNK_KINDS or not _ID.fullmatch(transfer_id or ""):
        raise ProtocolError("invalid live chunk")
    if not (0 <= seq < total <= MAX_LIVE_CHUNKS) \
            or len(data) > LIVE_CHUNK_BYTES:
        raise ProtocolError("invalid live chunk")
    return (_CHUNK_MAGIC + kind.encode("ascii")
            + bytes.fromhex(transfer_id)
            + seq.to_bytes(2, "big") + total.to_bytes(2, "big") + data)


def parse_binary_chunk(payload: bytes) -> dict:
    header = len(_CHUNK_MAGIC) + 1 + 16 + 4
    if not isinstance(payload, bytes) or len(payload) < header \
            or not payload.startswith(_CHUNK_MAGIC):
        raise ProtocolError("invalid live chunk")
    kind = chr(payload[3])
    seq = int.from_bytes(payload[20:22], "big")
    total = int.from_bytes(payload[22:24], "big")
    data = payload[header:]
    if kind not in _CHUNK_KINDS or not (0 <= seq < total <= MAX_LIVE_CHUNKS) \
            or len(data) > LIVE_CHUNK_BYTES:
        raise ProtocolError("invalid live chunk")
    return {"kind": kind, "transfer_id": payload[4:20].hex(),
            "seq": seq, "total": total, "data": data}


def split_transfer(kind: str, transfer_id: str, data: bytes) -> list[bytes]:
    """Split one transfer into binary chunk frame payloads (may be empty)."""
    if not isinstance(data, bytes) or len(data) > MAX_LIVE_TRANSFER_BYTES:
        raise ProtocolError("live transfer too large")
    parts = [data[i:i + LIVE_CHUNK_BYTES]
             for i in range(0, len(data), LIVE_CHUNK_BYTES)] or [b""]
    if len(parts) > MAX_LIVE_CHUNKS:
        raise ProtocolError("live transfer too large")
    return [chunk_binary(kind, transfer_id, seq, len(parts), part)
            for seq, part in enumerate(parts)]


class TransferAssembler:
    """Reassemble one announced transfer; verify size and SHA-256.

    A transfer is announced by a text control message (total bytes, chunk
    count, digest) before its chunks.  Duplicate identical chunks are
    ignored, conflicting chunks or any cap breach abort the transfer.
    """

    def __init__(self, kind: str, transfer_id: str, total_bytes: int,
                 chunks: int, sha256: str):
        if kind not in _CHUNK_KINDS or not _ID.fullmatch(transfer_id or ""):
            raise ProtocolError("invalid live transfer")
        if type(total_bytes) is not int \
                or not 0 <= total_bytes <= MAX_LIVE_TRANSFER_BYTES:
            raise ProtocolError("invalid live transfer")
        expected = max(1, -(-total_bytes // LIVE_CHUNK_BYTES))
        if type(chunks) is not int or chunks != expected \
                or chunks > MAX_LIVE_CHUNKS:
            raise ProtocolError("invalid live transfer")
        if not isinstance(sha256, str) or not _HEX_MAC.fullmatch(sha256):
            raise ProtocolError("invalid live transfer")
        self.kind, self.transfer_id = kind, transfer_id
        self.total_bytes, self.chunks, self.sha256 = total_bytes, chunks, sha256
        self._parts: dict[int, bytes] = {}
        self.received_bytes = 0

    def add(self, chunk: dict) -> bytes | None:
        if chunk["kind"] != self.kind \
                or chunk["transfer_id"] != self.transfer_id \
                or chunk["total"] != self.chunks:
            raise ProtocolError("invalid live chunk")
        seq, data = chunk["seq"], chunk["data"]
        if seq in self._parts:
            if self._parts[seq] != data:
                raise ProtocolError("conflicting live chunk")
            return None
        if seq < self.chunks - 1 and len(data) != LIVE_CHUNK_BYTES:
            raise ProtocolError("invalid live chunk")
        self._parts[seq] = data
        self.received_bytes += len(data)
        if self.received_bytes > self.total_bytes:
            raise ProtocolError("live transfer too large")
        if len(self._parts) < self.chunks:
            return None
        joined = b"".join(self._parts[i] for i in range(self.chunks))
        if len(joined) != self.total_bytes or not hmac.compare_digest(
                hashlib.sha256(joined).hexdigest(), self.sha256):
            raise ProtocolError("live transfer digest mismatch")
        return joined


def transfer_announcement(kind: str, transfer_id: str, data: bytes) -> dict:
    chunks = max(1, -(-len(data) // LIVE_CHUNK_BYTES))
    return {"kind": kind, "transfer_id": transfer_id,
            "total_bytes": len(data), "chunks": chunks,
            "sha256": hashlib.sha256(data).hexdigest()}


def parse_live_text(raw: bytes) -> dict:
    if not isinstance(raw, bytes) or len(raw) > MAX_LIVE_TEXT_BYTES:
        raise ProtocolError("invalid live message")
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ProtocolError("invalid live message") from exc
    if not isinstance(obj, dict) or not isinstance(obj.get("type"), str) \
            or not re.fullmatch(r"[a-z_]{1,32}", obj["type"]):
        raise ProtocolError("invalid live message")
    return obj


def encode_live_text(obj: dict) -> bytes:
    raw = json.dumps(obj, ensure_ascii=False,
                     separators=(",", ":")).encode("utf-8")
    if len(raw) > MAX_LIVE_TEXT_BYTES:
        raise ProtocolError("live message too large")
    return raw


def validate_hello(obj: dict) -> dict:
    """Validate the worker hello: version, instance id, capabilities."""
    if set(obj) != {"type", "version", "worker_instance_id",
                    "worker_version", "capabilities", "busy_lanes"} \
            or obj.get("type") != "hello" or obj.get("version") != LIVE_VERSION:
        raise ProtocolError("invalid hello")
    if not isinstance(obj["worker_instance_id"], str) \
            or not _ID.fullmatch(obj["worker_instance_id"]):
        raise ProtocolError("invalid hello")
    if not isinstance(obj["worker_version"], str) \
            or not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", obj["worker_version"]):
        raise ProtocolError("invalid hello")
    caps = obj["capabilities"]
    if not isinstance(caps, list) or len(caps) > len(LIVE_CAPABILITIES) \
            or any(c not in LIVE_CAPABILITIES for c in caps) \
            or len(set(caps)) != len(caps):
        raise ProtocolError("invalid hello")
    busy = obj["busy_lanes"]
    if not isinstance(busy, list) or any(
            lane not in ("normal", "control") for lane in busy) \
            or len(set(busy)) != len(busy):
        raise ProtocolError("invalid hello")
    return obj


def live_backoff_delay(attempt: int, random_value: float) -> float:
    """Exponential reconnect backoff with jitter: 1s doubling to a 60s cap."""
    if type(attempt) is not int or attempt < 0:
        raise ProtocolError("invalid backoff attempt")
    base = min(60.0, float(2 ** min(attempt, 6)))
    jitter = min(max(float(random_value), 0.0), 1.0)
    return base * (1.0 + 0.3 * jitter)


def extract_screenshots(result: dict, new_id) -> tuple[dict, list[dict]]:
    """Strip base64 screenshots out of a result for binary transfer.

    Returns (stripped_result, transfers) where each transfer carries the
    raw JPEG bytes.  The stripped screenshot dict keeps its metadata
    (size, region, scale, frame id) plus a transfer id; the server puts
    the base64 back with :func:`reinsert_screenshots` before completing
    the queue job, so the stored result shape is unchanged.
    """
    import base64 as _base64
    import copy as _copy
    stripped = _copy.deepcopy(result)
    transfers: list[dict] = []
    total = 0

    def walk(node, depth):
        nonlocal total
        if depth > 12:
            raise ProtocolError("result too deeply nested")
        if isinstance(node, dict):
            if node.get("format") == "jpeg" \
                    and node.get("encoding") == "base64" \
                    and isinstance(node.get("data"), str):
                try:
                    raw = _base64.b64decode(node["data"], validate=True)
                except ValueError as exc:
                    raise ProtocolError("invalid screenshot data") from exc
                if len(raw) > MAX_LIVE_SCREENSHOT_BYTES:
                    raise ProtocolError("screenshot too large for live channel")
                total += len(raw)
                if len(transfers) >= MAX_LIVE_SCREENSHOTS \
                        or total > MAX_LIVE_TRANSFER_BYTES:
                    raise ProtocolError("too many screenshots for live channel")
                transfer_id = new_id()
                if not _ID.fullmatch(transfer_id or ""):
                    raise ProtocolError("invalid transfer id")
                transfers.append({"transfer_id": transfer_id, "data": raw})
                node["data"] = None
                node["encoding"] = "binary-live"
                node["transfer_id"] = transfer_id
                return
            for value in node.values():
                walk(value, depth + 1)
        elif isinstance(node, list):
            for value in node:
                walk(value, depth + 1)

    walk(stripped, 0)
    return stripped, transfers


def reinsert_screenshots(result: dict, received: dict) -> dict:
    """Put received binary screenshots back as base64 (queue result shape)."""
    import base64 as _base64
    seen = set()

    def walk(node, depth):
        if depth > 12:
            raise ProtocolError("result too deeply nested")
        if isinstance(node, dict):
            if node.get("encoding") == "binary-live":
                transfer_id = node.get("transfer_id")
                if transfer_id not in received or transfer_id in seen:
                    raise ProtocolError("missing screenshot transfer")
                seen.add(transfer_id)
                node["data"] = _base64.b64encode(
                    received[transfer_id]).decode("ascii")
                node["encoding"] = "base64"
                del node["transfer_id"]
                return
            for value in node.values():
                walk(value, depth + 1)
        elif isinstance(node, list):
            for value in node:
                walk(value, depth + 1)

    walk(result, 0)
    if seen != set(received):
        raise ProtocolError("unexpected screenshot transfer")
    return result
