"""Settings, chunked batches, screenshot contract and ping tests.

Run anywhere: python3 -m unittest discover -s desktop-worker/tests
"""
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

BASE = Path(__file__).resolve().parents[1] / "source"
sys.path.insert(0, str(BASE / "src"))
sys.path.insert(0, str(BASE / "lab-worker"))
import desktop_fast as df
import desktop_input as di
import live_client
import worker_settings as ws


class SettingsTests(unittest.TestCase):
    def test_defaults_match_previous_behaviour(self):
        d = ws.defaults()
        self.assertEqual((d["screenshot_max_edge"], d["screenshot_quality"],
                          d["screenshot_max_kb"], d["click_hold_ms"],
                          d["chunk_size"]), (1600, 80, 80, 30, 32))
        self.assertEqual(d["preset"], "balanced")

    def test_presets_and_clamp(self):
        fast = ws.apply_preset("fast")
        self.assertEqual((fast["chunk_size"], fast["screenshot_max_kb"]), (64, 48))
        precise = ws.apply_preset("precise")
        self.assertEqual((precise["chunk_size"], precise["screenshot_max_edge"]),
                         (16, 1920))
        clamped = ws.clamp({"chunk_size": 999, "screenshot_max_kb": 1,
                            "click_hold_ms": True, "preset": "bogus",
                            "screenshot_mode": "bogus", "unknown": 5})
        self.assertEqual(clamped["chunk_size"], 256)
        self.assertEqual(clamped["screenshot_max_kb"], 16)
        self.assertEqual(clamped["click_hold_ms"], 30)  # bool rejected
        self.assertEqual(clamped["preset"], "balanced")
        self.assertEqual(clamped["screenshot_mode"], "fit")
        for value in (0, 64, 256):
            self.assertEqual(
                ws.clamp({"chunk_size": value})["chunk_size"], value)
        self.assertEqual(ws.clamp({"chunk_size": 257})["chunk_size"], 256)
        self.assertEqual(ws.clamp({"chunk_size": -1})["chunk_size"], 0)

    def test_file_roundtrip_and_corrupt_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ws.SETTINGS_FILENAME
            path.write_text(json.dumps(
                {"version": 1, "preset": "custom", "chunk_size": 8,
                 "screenshot_max_kb": 40}), encoding="utf-8")
            loaded = ws.load(tmp)
            self.assertEqual((loaded["chunk_size"],
                              loaded["screenshot_max_kb"]), (8, 40))
            path.write_text("{corrupt", encoding="utf-8")
            self.assertEqual(ws.load(tmp), ws.defaults())
            store = ws.SettingsStore(tmp)
            path.write_text(json.dumps({"chunk_size": 16}), encoding="utf-8")
            self.assertEqual(store.reload()["chunk_size"], 16)


class SpeedTests(unittest.TestCase):
    def test_drag_speed_units(self):
        # 100 px at 40 ms/100px -> 40 ms; explicit duration always wins.
        out = di.validate_actions(
            [{"type": "drag", "x1": 0, "y1": 0, "x2": 100, "y2": 0}],
            settings={"drag_ms_per_100px": 40})
        self.assertEqual(out[0]["duration_ms"], 40)
        out = di.validate_actions(
            [{"type": "drag", "x1": 0, "y1": 0, "x2": 100, "y2": 0,
              "duration_ms": 999}], settings={"drag_ms_per_100px": 40})
        self.assertEqual(out[0]["duration_ms"], 999)
        out = di.validate_actions(
            [{"type": "drag", "x1": 0, "y1": 0, "x2": 5, "y2": 5}],
            settings={"drag_default_ms": 123})
        self.assertEqual(out[0]["duration_ms"], 123)

    def test_chunk_ranges(self):
        self.assertEqual(di.chunk_ranges(64, 32), [(0, 32), (32, 64)])
        self.assertEqual(di.chunk_ranges(64, 64), [(0, 64)])
        self.assertEqual(di.chunk_ranges(256, 256), [(0, 256)])
        self.assertEqual(di.chunk_ranges(3, 0), [(0, 1), (1, 2), (2, 3)])
        self.assertEqual(di.chunk_ranges(300, 257), [(0, 256), (256, 300)])
        self.assertEqual(di.chunk_ranges(10, 8), [(0, 8), (8, 10)])
        self.assertEqual(di.chunk_ranges(0, 32), [])


class ChunkedBatchTests(unittest.TestCase):
    def _run(self, steps, settings=None, cancel=None, perform=None):
        perform = perform or mock.Mock(return_value={"ok": True})
        with mock.patch.object(df.desktop_input, "perform", perform):
            out = df.run_steps(steps, observe="none", settings=settings,
                               cancel_event=cancel)
        return out, perform

    def test_64_clicks_run_as_two_default_chunks(self):
        steps = [{"type": "click", "x": i, "y": i} for i in range(64)]
        out, perform = self._run(steps)
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["steps_completed"], 64)
        self.assertEqual(out["chunks"], 2)
        self.assertEqual([len(c.args[0]) for c in perform.call_args_list],
                         [32, 32])
        self.assertEqual([r["index"] for r in out["results"]],
                         list(range(64)))

    def test_chunk_size_setting_and_cancel_between_chunks(self):
        steps = [{"type": "click", "x": i, "y": i} for i in range(64)]
        cancel = threading.Event()
        calls = []

        def perform(chunk, **kwargs):
            calls.append(len(chunk))
            cancel.set()  # cancel lands after the first chunk
            return {"ok": True}

        out, _ = self._run(steps, settings={"chunk_size": 8,
                                            "chunk_pause_ms": 0},
                           cancel=cancel, perform=perform)
        self.assertFalse(out["ok"])
        self.assertEqual(calls, [8])
        self.assertEqual(out["steps_completed"], 8)
        self.assertEqual(out["failed_step"], 8)
        self.assertEqual(out["results"][-1]["error_code"], "CANCELLED")
        self.assertTrue(out["partial"])

    def test_observation_error_separate_from_step_success(self):
        steps = [{"type": "click", "x": 1, "y": 1}]
        with mock.patch.object(df.desktop_input, "perform",
                               return_value={"ok": True}), \
                mock.patch.object(df.desktop_input, "capture_screenshot",
                                  side_effect=RuntimeError("black")):
            out = df.run_steps(steps, observe="screenshot")
        self.assertTrue(out["ok"])  # steps succeeded
        self.assertFalse(out["observation_ok"])
        self.assertIn("black", out["observation_error"])


class PingTests(unittest.TestCase):
    def test_ewma(self):
        tracker = live_client.PingTracker(alpha=0.2)
        first = tracker.sample(100)
        self.assertEqual(first["ping_ewma_ms"], 100)
        second = tracker.sample(50)
        self.assertEqual(second["ping_ms"], 50)
        self.assertEqual(second["ping_ewma_ms"], 90)  # .2*50+.8*100
        self.assertEqual((second["ping_min_ms"], second["ping_max_ms"],
                          second["ping_samples"]), (50, 100, 2))


if __name__ == "__main__":
    unittest.main()
