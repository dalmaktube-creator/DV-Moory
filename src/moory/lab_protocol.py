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

MAX_MESSAGE_BYTES = 262144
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
        if not isinstance(job["text"], str) or len(job["text"].encode("utf-8")) > 100000:
            raise ProtocolError("invalid text")
        expected = job["expected_sha256"]
        if not isinstance(expected, str) or not (expected == "new" or _HEX_MAC.fullmatch(expected)):
            raise ProtocolError("invalid expected hash")
    if action in ("exec_signed", "desktop_signed"):
        if not isinstance(job["payload"], str) or len(job["payload"].encode("utf-8")) > 100000:
            raise ProtocolError("invalid execution payload")
        if not isinstance(job["signature"], str) or not re.fullmatch(r"[a-f0-9]{768}", job["signature"]):
            raise ProtocolError("invalid execution signature")
    return job


def _signed_data(method: str, path: str, timestamp: int, nonce: str, body: bytes) -> bytes:
    if method not in ("GET", "POST") or path not in ("/lab/v1/poll", "/lab/v1/result"):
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
