"""Stage 4 live WebSocket channel + queue unknown state tests.

Runs the real gateway and the real worker live client over loopback
(plain HTTP upgrade only because the gateway itself is loopback behind
the TLS proxy; the client refuses non-https origins in production).
"""
import base64
import http.client
import importlib.util
import json
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from moory.lab_gateway import Gateway, DurableReplayGuard
from moory.lab_live import LiveRegistry, LiveSession, _PrioritySender
from moory.lab_protocol import (
    LIVE_CAPABILITIES, ProtocolError, TransferAssembler, WSFrameDecoder,
    encode_live_text, encode_ws_frame, extract_screenshots,
    live_backoff_delay, parse_binary_chunk, reinsert_screenshots,
    sign_request, split_transfer, transfer_announcement, validate_hello,
)
from moory.lab_queue import LabQueue

_WORKER = Path(__file__).resolve().parent.parent / "desktop-worker" \
    / "source" / "lab-worker"
sys.path.insert(0, str(_WORKER))
_spec = importlib.util.spec_from_file_location(
    "live_client", _WORKER / "live_client.py")
live_client = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(live_client)

KEY = b"k" * 32
INSTANCE = "a" * 32


def wait_for(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.02)
    return predicate()


class LiveProtocolTests(unittest.TestCase):
    def test_frame_roundtrip_and_strictness(self):
        decoder = WSFrameDecoder(expect_masked=True)
        frames = decoder.feed(
            encode_ws_frame(1, b"hello", mask_key=b"1234")
            + encode_ws_frame(9, b"hb", mask_key=b"1234"))
        self.assertEqual(frames, [(1, b"hello"), (9, b"hb")])
        # Unmasked client frame, fragmented frame, oversize text.
        with self.assertRaises(ProtocolError):
            WSFrameDecoder(expect_masked=True).feed(
                encode_ws_frame(1, b"hello"))
        with self.assertRaises(ProtocolError):
            WSFrameDecoder(expect_masked=False).feed(
                bytes((0x01, 2)) + b"hi")
        with self.assertRaises(ProtocolError):
            WSFrameDecoder(expect_masked=False).feed(
                encode_ws_frame(1, b"x" * 20000))

    def test_chunk_assembly_digest_and_caps(self):
        data = b"y" * 40000
        ann = transfer_announcement("S", "b" * 32, data)
        assembler = TransferAssembler(
            "S", "b" * 32, ann["total_bytes"], ann["chunks"], ann["sha256"])
        out = None
        for chunk in split_transfer("S", "b" * 32, data):
            out = assembler.add(parse_binary_chunk(chunk)) or out
        self.assertEqual(out, data)
        bad = TransferAssembler(
            "S", "b" * 32, ann["total_bytes"], ann["chunks"], "0" * 64)
        with self.assertRaises(ProtocolError):
            for chunk in split_transfer("S", "b" * 32, data):
                bad.add(parse_binary_chunk(chunk))
        with self.assertRaises(ProtocolError):
            TransferAssembler("S", "b" * 32, 10 ** 9, 1, "0" * 64)

    def test_hello_validation_and_backoff(self):
        hello = {"type": "hello", "version": 1,
                 "worker_instance_id": INSTANCE,
                 "worker_version": "live-1",
                 "capabilities": list(LIVE_CAPABILITIES),
                 "busy_lanes": ["normal"]}
        self.assertEqual(validate_hello(hello), hello)
        for mutate in (
                lambda h: h.update(worker_instance_id="nope"),
                lambda h: h.update(capabilities=["root_shell"]),
                lambda h: h.update(version=2),
                lambda h: h.update(extra=1)):
            bad = dict(hello)
            mutate(bad)
            with self.assertRaises(ProtocolError):
                validate_hello(bad)
        self.assertEqual(live_backoff_delay(0, 0.0), 1.0)
        self.assertEqual(live_backoff_delay(1, 0.0), 2.0)
        self.assertLessEqual(live_backoff_delay(30, 1.0), 78.0)
        self.assertGreater(live_backoff_delay(3, 1.0),
                           live_backoff_delay(3, 0.0))

    def test_screenshot_extract_and_reinsert(self):
        shot = {"format": "jpeg", "encoding": "base64",
                "data": base64.b64encode(b"\xff\xd8jpeg").decode(),
                "width": 1600, "scale": 0.8333}
        result = {"ok": True, "data": {"observation": {"screenshot": shot}}}
        stripped, transfers = extract_screenshots(result, lambda: "c" * 32)
        stripped_shot = stripped["data"]["observation"]["screenshot"]
        self.assertIsNone(stripped_shot["data"])
        self.assertEqual(stripped_shot["encoding"], "binary-live")
        self.assertEqual(transfers[0]["data"], b"\xff\xd8jpeg")
        restored = reinsert_screenshots(
            stripped, {"c" * 32: transfers[0]["data"]})
        self.assertEqual(
            restored["data"]["observation"]["screenshot"]["data"],
            shot["data"])
        stripped2, _ = extract_screenshots(result, lambda: "c" * 32)
        with self.assertRaises(ProtocolError):
            reinsert_screenshots(stripped2, {})

    def test_priority_sender_orders_control_before_chunks(self):
        sent = []

        class FakeSock:
            def sendall(self, data):
                sent.append(data)

        sender = _PrioritySender(FakeSock())
        sender.put(1, 2, b"normal-chunk")
        sender.put(1, 2, b"normal-chunk-2")
        sender.put(0, 1, b"cancel-job")
        sender.close()
        sender.run(lambda: None)
        decoder = WSFrameDecoder(expect_masked=False)
        frames = []
        for raw in sent:
            frames.extend(decoder.feed(raw))
        self.assertEqual([payload for _, payload in frames],
                         [b"cancel-job", b"normal-chunk",
                          b"normal-chunk-2"])


class UnknownQueueTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "queue.sqlite"
        self.queue = LabQueue(self.db)
        self.now = int(time.time())

    def submit(self, job_id, action="device_info"):
        job = {"id": job_id, "action": action}
        if action == "desktop_signed":
            job.update(payload="{}", signature="a" * 768,
                       title="توقف اضطراری کار در حال اجرا")
        self.queue.submit(json.dumps(job, ensure_ascii=False).encode(),
                          now=self.now)
        return job

    def test_unknown_never_rerun_and_late_result_resolves(self):
        self.submit("a" * 32)
        claim = self.queue.claim("normal", now=self.now, live=True)
        self.assertTrue(self.queue.mark_unknown(
            "a" * 32, claim["lease_id"], now=self.now + 5))
        state = self.queue.get("a" * 32, now=self.now + 6)
        self.assertEqual(state["state"], "unknown")
        self.assertTrue(state["result"]["unknown"])
        # Reading unknown does not delete it; it is never claimed again.
        self.assertEqual(
            self.queue.get("a" * 32, consume=True,
                           now=self.now + 6)["state"], "unknown")
        self.assertIsNone(self.queue.claim("normal", now=self.now + 1000))
        # Late result with the original lease resolves it; a duplicate
        # delivery afterwards is a harmless no-op.
        self.queue.complete("a" * 32, claim["lease_id"], {"ok": True},
                            now=self.now + 1010)
        self.assertEqual(self.queue.get("a" * 32, now=self.now + 1011),
                         {"state": "done", "result": {"ok": True}})
        self.queue.complete("a" * 32, claim["lease_id"], {"ok": True},
                            now=self.now + 1012)
        with self.assertRaises(ProtocolError):
            self.queue.complete("a" * 32, "f" * 32, {"ok": True},
                                now=self.now + 1012)

    def test_expired_live_lease_unknown_expired_poll_lease_pending(self):
        self.submit("a" * 32)
        self.queue.claim("normal", now=self.now, live=True)
        self.submit("b" * 32)
        claim = self.queue.claim("normal", now=self.now + 2000)
        self.assertEqual(claim["job"]["id"], "b" * 32)
        self.assertEqual(
            self.queue.get("a" * 32, now=self.now + 2000)["state"],
            "unknown")
        # The poll-claimed job returns to pending after its lease.
        claim2 = self.queue.claim("normal", now=self.now + 4000)
        self.assertEqual(claim2["job"]["id"], "b" * 32)

    def test_old_schema_migrates_preserving_jobs(self):
        old = Path(self.db).with_name("old.sqlite")
        with sqlite3.connect(old) as db:
            db.execute(
                "CREATE TABLE jobs (id TEXT PRIMARY KEY, request BLOB NOT NULL,"
                " lane TEXT NOT NULL DEFAULT 'normal',"
                " state TEXT NOT NULL CHECK(state IN"
                " ('pending','leased','done','cancelled')),"
                " created INTEGER NOT NULL, lease_until INTEGER,"
                " lease_id TEXT, result TEXT, completed_at INTEGER)")
            job = {"id": "d" * 32, "action": "device_info"}
            db.execute("INSERT INTO jobs VALUES (?,?,?,?,?,?,?,?,?)",
                       (job["id"], json.dumps(job).encode(), "normal",
                        "pending", self.now, None, None, None, None))
        queue = LabQueue(old)
        self.assertEqual(queue.get("d" * 32, now=self.now)["state"],
                         "pending")
        claim = queue.claim("normal", now=self.now, live=True)
        self.assertTrue(queue.mark_unknown("d" * 32, claim["lease_id"],
                                           now=self.now + 1))


class LiveGatewayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "queue.sqlite"
        self.queue = LabQueue(self.db)
        self.server = Gateway(("127.0.0.1", 0), self.queue,
                              DurableReplayGuard(self.db), KEY)
        thread = threading.Thread(target=self.server.serve_forever,
                                  daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.stop = threading.Event()
        self.addCleanup(self.stop.set)
        self.received = []
        self.client = None

    def start_client(self, on_job, heartbeat=0.2):
        self.client = live_client.LiveClient(
            f"http://127.0.0.1:{self.server.server_port}", KEY, INSTANCE,
            on_job=on_job, busy_lanes=lambda: set(),
            heartbeat_seconds=heartbeat, timeout_seconds=5,
            allow_insecure_localhost=True)
        threading.Thread(target=self.client.run_forever,
                         args=(self.stop,), daemon=True).start()
        self.assertTrue(self.client.connected.wait(5),
                        "live client did not connect")
        return self.client

    def submit(self, job_id, action="device_info"):
        job = {"id": job_id, "action": action}
        if action == "desktop_signed":
            job.update(payload="{}", signature="a" * 768,
                       title="گرفتن اسکرین‌شات زنده از برنامه")
        self.queue.submit(json.dumps(job, ensure_ascii=False).encode())

    def test_connect_dispatch_binary_screenshot_and_heartbeat(self):
        def on_job(job, lease, lane):
            self.received.append((job["id"], lane))
            self.client.send_started(job["id"])
            if job["action"] == "desktop_signed":
                jpeg = b"\xff\xd8" + b"x" * 50000
                result = {"ok": True, "data": {"screenshot": {
                    "format": "jpeg", "mime": "image/jpeg",
                    "encoding": "base64",
                    "data": base64.b64encode(jpeg).decode(),
                    "width": 1600, "height": 900, "bytes": len(jpeg),
                    "region": {"x": 0, "y": 0, "width": 1920,
                               "height": 1080},
                    "scale": 0.8333, "frame_id": "e" * 32,
                    "unchanged": False}}}
            else:
                result = {"ok": True, "data": {"hello": "world"}}
            threading.Thread(
                target=lambda: self.client.send_result(
                    job["id"], lease, result), daemon=True).start()

        self.start_client(on_job)
        self.submit("1" * 32)
        self.submit("2" * 32, "desktop_signed")
        for job_id in ("1" * 32, "2" * 32):
            state = wait_for(lambda: (self.queue.get(job_id) or {})
                             .get("state") == "done" and
                             self.queue.get(job_id))
            self.assertEqual(state["state"], "done", job_id)
        shot = self.queue.get("2" * 32)["result"]["data"]["screenshot"]
        self.assertEqual(base64.b64decode(shot["data"])[:2], b"\xff\xd8")
        self.assertEqual(shot["scale"], 0.8333)
        # Heartbeats keep the channel up well past several intervals.
        time.sleep(0.7)
        self.assertTrue(self.client.connected.is_set())
        self.submit("3" * 32)
        self.assertTrue(wait_for(
            lambda: (self.queue.get("3" * 32) or {}).get("state")
            == "done"))

    def test_control_cancel_runs_beside_long_normal_job(self):
        normal_started = threading.Event()
        release = threading.Event()
        order = []

        def on_job(job, lease, lane):
            def run():
                self.client.send_started(job["id"])
                if lane == "normal":
                    normal_started.set()
                    release.wait(5)
                order.append(lane)
                self.client.send_result(job["id"], lease, {"ok": True})
            threading.Thread(target=run, daemon=True).start()

        self.start_client(on_job)
        self.submit("1" * 32)
        self.assertTrue(normal_started.wait(5))
        self.submit("2" * 32, "desktop_signed")  # cancel rides control
        self.assertTrue(wait_for(
            lambda: (self.queue.get("2" * 32) or {}).get("state")
            == "done"))
        self.assertEqual(order, ["control"])  # normal still running
        release.set()
        self.assertTrue(wait_for(
            lambda: (self.queue.get("1" * 32) or {}).get("state")
            == "done"))

    def test_disconnect_mid_run_unknown_not_rerun_late_resolves(self):
        started = threading.Event()
        leases = {}

        def on_job(job, lease, lane):
            leases[job["id"]] = lease
            self.client.send_started(job["id"])
            started.set()  # never sends a result on this connection

        self.start_client(on_job)
        self.submit("1" * 32)
        self.assertTrue(started.wait(5))
        # Drop the connection mid-run.
        conn = self.client._current()
        conn.close()
        state = wait_for(lambda: (self.queue.get("1" * 32) or {})
                         .get("state") == "unknown"
                         and self.queue.get("1" * 32))
        self.assertEqual(state["state"], "unknown")
        self.assertTrue(state["result"]["unknown"])
        # Reconnect (client backoff) must not redeliver the job.
        self.assertTrue(wait_for(lambda: self.client.connected.is_set()))
        time.sleep(0.5)
        self.assertEqual(len(leases), 1)
        # Late delivery with the original lease resolves it.
        self.queue.complete("1" * 32, leases["1" * 32], {"ok": True})
        self.assertEqual(self.queue.get("1" * 32)["state"], "done")

    def test_upgrade_auth_disabled_and_no_key_in_url(self):
        def upgrade(path, signature=None, nonce="b" * 32):
            now = int(time.time())
            sig = signature or sign_request(KEY, "GET", "/lab/v1/live",
                                            now, nonce, b"")
            conn = http.client.HTTPConnection(
                "127.0.0.1", self.server.server_port, timeout=3)
            conn.request("GET", path, headers={
                "Upgrade": "websocket", "Connection": "Upgrade",
                "Sec-WebSocket-Version": "13",
                "Sec-WebSocket-Key": base64.b64encode(b"0" * 16).decode(),
                "X-Lab-Timestamp": str(now), "X-Lab-Nonce": nonce,
                "X-Lab-Signature": sig})
            response = conn.getresponse()
            response.read()
            conn.close()
            return response.status

        self.assertEqual(upgrade("/lab/v1/live", signature="0" * 64), 401)
        self.assertEqual(upgrade("/lab/v1/live?key=secret"), 404)
        self.server.live_enabled = False
        self.assertEqual(upgrade("/lab/v1/live", nonce="c" * 32), 503)

    def test_fresh_connection_replaces_stale_one(self):
        registry = LiveRegistry()
        socks = []
        sessions = []
        for _ in range(2):
            left, right = socket.socketpair()
            socks.extend([left, right])
            session = LiveSession(right, self.queue, registry,
                                  heartbeat_seconds=0.1,
                                  timeout_seconds=3, hello_timeout=3)
            sessions.append(session)
            threading.Thread(target=session.run, daemon=True).start()
        hello = {"type": "hello", "version": 1,
                 "worker_instance_id": INSTANCE,
                 "worker_version": "live-1",
                 "capabilities": list(LIVE_CAPABILITIES),
                 "busy_lanes": []}
        decoders = [WSFrameDecoder(expect_masked=False) for _ in socks[::2]]
        for index, sock in enumerate(socks[::2]):
            sock.sendall(encode_ws_frame(
                1, encode_live_text(hello), mask_key=b"1234"))
            time.sleep(0.2)
        self.assertIs(registry.get(INSTANCE), sessions[1])
        # Stale socket receives a close frame; fresh one got welcome+ping.
        stale_frames = []
        socks[0].settimeout(2)
        try:
            while True:
                data = socks[0].recv(65536)
                if not data:
                    break
                stale_frames.extend(decoders[0].feed(data))
                if any(op == 8 for op, _ in stale_frames):
                    break
        except socket.timeout:
            pass
        self.assertTrue(any(op == 8 for op, _ in stale_frames),
                        stale_frames)
        fresh_frames = []
        socks[2].settimeout(2)
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and not (
                any(op == 1 for op, _ in fresh_frames)
                and any(op == 9 for op, _ in fresh_frames)):
            data = socks[2].recv(65536)
            if data:
                fresh_frames.extend(decoders[1].feed(data))
        self.assertTrue(any(op == 1 for op, _ in fresh_frames))
        self.assertTrue(any(op == 9 for op, _ in fresh_frames),
                        "server heartbeat ping missing")
        for session in sessions:
            session.close()
        for sock in socks:
            sock.close()


if __name__ == "__main__":
    unittest.main()
