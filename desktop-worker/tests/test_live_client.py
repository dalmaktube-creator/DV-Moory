"""Tests for live_client.py (stage 4 worker side). Run anywhere.

The bundled worker Python is stdlib-only, so the client is too; these
tests cover the priority sender (cancel/ack ahead of screenshot
chunks), binary screenshot result transfer, and origin rules.  The
full gateway<->client round trip lives in tests/test_laptop_lab_live.py.
"""
import base64
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock

_BASE = Path(__file__).resolve().parents[1] / "source"
sys.path.insert(0, str(_BASE / "lab-worker"))
sys.path.insert(0, str(_BASE / "src"))
import live_client  # noqa: E402
from moory.lab_protocol import WSFrameDecoder, parse_binary_chunk, \
    parse_live_text  # noqa: E402


class PrioritySenderTests(unittest.TestCase):
    def test_control_frames_jump_screenshot_chunks(self):
        sent = []
        sock = Mock()
        sock.sendall.side_effect = sent.append
        conn = live_client._Connection(sock)
        conn.put(live_client._PRIO_SCREENSHOT, 2, b"shot-chunk-1")
        conn.put(live_client._PRIO_SCREENSHOT, 2, b"shot-chunk-2")
        conn.put_text(live_client._PRIO_CONTROL,
                      {"type": "ack", "job_id": "a" * 32})
        conn.put(live_client._PRIO_RESULT, 2, b"result-chunk")
        conn.close()
        conn.sender_loop()
        decoder = WSFrameDecoder(expect_masked=True)
        frames = []
        for raw in sent:
            frames.extend(decoder.feed(raw))
        payloads = [payload for _, payload in frames]
        self.assertEqual(parse_live_text(payloads[0])["type"], "ack")
        self.assertEqual(payloads[1], b"result-chunk")
        self.assertEqual(payloads[2:], [b"shot-chunk-1", b"shot-chunk-2"])


class SendResultTests(unittest.TestCase):
    def make_client(self):
        client = live_client.LiveClient(
            "https://lab.example.com", b"k" * 32, "a" * 32,
            on_job=lambda *args: None, busy_lanes=lambda: set())
        sock = Mock()
        sent = []
        sock.sendall.side_effect = sent.append
        conn = live_client._Connection(sock)
        client._connection = conn
        sender = threading.Thread(target=conn.sender_loop, daemon=True)
        sender.start()
        return client, conn, sent

    def test_screenshot_travels_binary_not_base64(self):
        client, conn, sent = self.make_client()
        jpeg = b"\xff\xd8" + b"z" * 40000
        result = {"ok": True, "data": {"screenshot": {
            "format": "jpeg", "encoding": "base64",
            "data": base64.b64encode(jpeg).decode(),
            "width": 1600, "scale": 0.8333, "frame_id": "e" * 32}}}
        timer = threading.Timer(
            0.2, lambda: conn.resolve_result_ack("1" * 32, True))
        timer.start()
        self.assertTrue(client.send_result("1" * 32, "2" * 32, result))
        timer.join()
        conn.close()
        decoder = WSFrameDecoder(expect_masked=True)
        frames = []
        for raw in sent:
            frames.extend(decoder.feed(raw))
        begin = parse_live_text(frames[0][1])
        self.assertEqual(begin["type"], "result_begin")
        self.assertEqual(len(begin["screenshots"]), 1)
        self.assertEqual(begin["screenshots"][0]["total_bytes"], len(jpeg))
        binary = [payload for opcode, payload in frames if opcode == 2]
        chunks = [parse_binary_chunk(payload) for payload in binary]
        shot = b"".join(c["data"] for c in chunks if c["kind"] == "S")
        self.assertEqual(shot, jpeg)
        # No base64 of the picture anywhere on the wire.
        wire = b"".join(payload for _, payload in frames)
        self.assertNotIn(base64.b64encode(jpeg)[:64], wire)

    def test_send_result_without_connection_falls_back(self):
        client = live_client.LiveClient(
            "https://lab.example.com", b"k" * 32, "a" * 32,
            on_job=lambda *args: None, busy_lanes=lambda: set())
        self.assertFalse(client.send_result("1" * 32, "2" * 32,
                                            {"ok": True}))

    def test_plain_http_origin_refused_in_production(self):
        client = live_client.LiveClient(
            "http://lab.example.com", b"k" * 32, "a" * 32,
            on_job=lambda *args: None, busy_lanes=lambda: set())
        with self.assertRaises(ValueError):
            client._connect()


if __name__ == "__main__":
    unittest.main()
