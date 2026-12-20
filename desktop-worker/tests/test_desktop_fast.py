"""Tests for desktop_fast.py stages 1-3 (window state, element action,
run_steps). Run anywhere: the PowerShell UIA backend is replaced with a
fake that mimics its JSON contract, including fingerprint re-checks.
On Windows one extra test reads the real window list.
"""
import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

_BASE = Path(__file__).resolve().parents[1] / "source" / "lab-worker"
sys.path.insert(0, str(_BASE))
import desktop_fast as df  # noqa: E402


def element(index, role, name, bounds=None, patterns=(), state=None,
            automation_id="", depth=1):
    return {
        "index": index, "depth": depth, "role": role, "name": name,
        "automation_id": automation_id, "class_name": "",
        "bounds": bounds or {"x": 10 * index, "y": 20, "width": 80,
                             "height": 30},
        "patterns": list(patterns),
        "state": state or {"enabled": True, "offscreen": False,
                           "focused": False, "password": False},
    }


class FakeBackend:
    """Mimics the PowerShell UIA JSON contract."""

    def __init__(self):
        self.window = {"hwnd": 111, "title": "Paint", "class_name": "MSPaint",
                       "pid": 42, "bounds": {"x": 0, "y": 0, "width": 800,
                                             "height": 600},
                       "enabled": True, "offscreen": False,
                       "minimized": False, "visible": True,
                       "foreground": True}
        self.screen = {"x": 0, "y": 0, "width": 1920, "height": 1080}
        self.elements = [
            element(0, "Window", "Paint", depth=0,
                    bounds={"x": 0, "y": 0, "width": 800, "height": 600}),
            element(1, "Button", "Save", patterns=["Invoke"]),
            element(2, "Edit", "Name", patterns=["Value"],
                    state={"enabled": True, "offscreen": False,
                           "focused": False, "password": False,
                           "value_length": 0, "value_readonly": False}),
            element(3, "Text", "Hint"),
            element(4, "CheckBox", "Grid", patterns=["Toggle"],
                    state={"enabled": True, "offscreen": False,
                           "focused": False, "password": False,
                           "toggle": "Off"}),
        ]
        self.calls = []
        self.keyboard_only = False
        self.partial = False

    def __call__(self, request, timeout):
        self.calls.append(copy.deepcopy(request))
        op = request["op"]
        if op == "list_windows":
            return {"ok": True, "windows": [copy.deepcopy(self.window)],
                    "screen": self.screen, "foreground_hwnd": 111}
        if op == "window_state":
            if request["hwnd"] not in (0, 111):
                return {"ok": False, "error_code": "NO_WINDOW"}
            elements = copy.deepcopy(
                self.elements[:request["max_elements"]])
            return {"ok": True, "window": copy.deepcopy(self.window),
                    "screen": self.screen, "elements": elements,
                    "partial": self.partial or
                    len(elements) < len(self.elements),
                    "partial_reason": "budget" if
                    len(elements) < len(self.elements) else ""}
        if op == "element_action":
            index = request["index"]
            if index >= len(self.elements):
                return {"ok": False, "error_code": "STALE"}
            current = self.elements[index]
            expected = request["expected"]
            if (current["role"] != expected["role"]
                    or current["name"] != expected["name"]
                    or current["automation_id"] != expected["automation_id"]
                    or current["bounds"] != expected["bounds"]):
                return {"ok": False, "error_code": "STALE"}
            before = copy.deepcopy(current)
            method, done = "", False
            action = request["action"]
            if action == "click":
                if "Invoke" in current["patterns"]:
                    method, done = "invoke", True
                    self.elements.append(element(
                        len(self.elements), "Text", "Saved"))
                elif "Toggle" in current["patterns"]:
                    method, done = "toggle", True
                    current["state"]["toggle"] = "On"
                else:
                    method = "pointer_needed"
            elif action == "focus":
                method, done = "set_focus", True
                current["state"]["focused"] = True
            elif action == "type":
                if self.keyboard_only:
                    method = "keyboard_needed"
                    current["state"]["focused"] = True
                    current["state"]["value_length"] = len(request["text"])
                else:
                    method, done = "value", True
                    current["state"]["value_length"] = len(request["text"])
            bounds = current["bounds"]
            return {"ok": True, "method": method, "done": done,
                    "center": {"x": bounds["x"] + bounds["width"] // 2,
                               "y": bounds["y"] + bounds["height"] // 2},
                    "focused": current["state"]["focused"],
                    "before": before, "after": copy.deepcopy(current),
                    "window": copy.deepcopy(self.window),
                    "screen": self.screen}
        return {"ok": False, "error_code": "INVALID_REQUEST"}


class FastDesktopTestCase(unittest.TestCase):
    def setUp(self):
        self.backend = FakeBackend()
        df._backend = self.backend
        df._store = df._SnapshotStore()
        self.perform = Mock(return_value={"ok": True})
        self.capture = Mock(return_value={
            "format": "jpeg", "data": "AAAA", "width": 800, "height": 600,
            "bytes": 3, "region": {}, "scale": 1.0})
        patcher1 = patch.object(df.desktop_input, "perform", self.perform)
        patcher2 = patch.object(df.desktop_input, "capture_screenshot",
                                self.capture)
        patcher1.start(); patcher2.start()
        self.addCleanup(patcher1.stop); self.addCleanup(patcher2.stop)

    def state(self, **kw):
        kw.setdefault("screenshot", False)
        return df.window_state(**kw)


class Stage1WindowStateTests(FastDesktopTestCase):
    def test_list_windows(self):
        out = df.list_windows(limit=10)
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["windows"][0]["title"], "Paint")
        self.assertEqual(out["foreground_hwnd"], 111)

    def test_window_state_tokens_tree_and_screenshot_region(self):
        out = df.window_state(screenshot=True, max_width=1280)
        self.assertEqual(out["element_count"], 5)
        self.assertFalse(out["partial"])
        self.assertTrue(out["snapshot_id"].startswith("s"))
        tokens = [e["token"] for e in out["elements"]]
        self.assertEqual(len(set(tokens)), 5)
        self.assertTrue(all(t.startswith(out["snapshot_id"] + ":")
                            for t in tokens))
        button = out["elements"][1]
        self.assertEqual((button["role"], button["name"]),
                         ("Button", "Save"))
        self.assertEqual(button["bounds"]["width"], 80)
        self.assertIn("Invoke", button["patterns"])
        # Screenshot is clipped to the window bounds.
        region = self.capture.call_args.kwargs["region"]
        self.assertEqual(region, {"x": 0, "y": 0, "width": 800,
                                  "height": 600})

    def test_walk_budget_marks_partial(self):
        out = self.state(max_elements=2, max_depth=3)
        self.assertTrue(out["partial"])
        self.assertEqual(out["partial_reason"], "budget")
        self.assertEqual(out["element_count"], 2)
        request = self.backend.calls[-1]
        self.assertEqual((request["max_elements"], request["max_depth"]),
                         (2, 3))

    def test_unknown_window_is_clear_error(self):
        with self.assertRaises(df.FastDesktopError) as ctx:
            self.state(hwnd=999)
        self.assertEqual(ctx.exception.code, "NO_WINDOW")

    def test_invalid_arguments_rejected(self):
        for kw in ({"max_elements": 0}, {"max_elements": 501},
                   {"max_depth": 33}, {"hwnd": -1}, {"hwnd": True},
                   {"screenshot": "yes"}):
            with self.assertRaises(df.FastDesktopError):
                self.state(**kw)


class Stage2ElementActionTests(FastDesktopTestCase):
    def test_click_by_token_with_verification_and_token_spent(self):
        token = self.state()["elements"][1]["token"]
        out = df.element_action(token, "click")
        self.assertTrue(out["ok"])
        self.assertEqual(out["method"], "invoke")
        self.assertTrue(out["verification"]["checked"])
        # Snapshot is spent after acting: reuse is STALE, never a re-click.
        with self.assertRaises(df.StaleTokenError):
            df.element_action(token, "click")

    def test_new_snapshot_supersedes_old_tokens(self):
        old = self.state()["elements"][1]["token"]
        self.state()
        with self.assertRaises(df.StaleTokenError) as ctx:
            df.element_action(old, "click")
        self.assertEqual(ctx.exception.code, "STALE")
        self.assertIn("window_state", str(ctx.exception))

    def test_unknown_and_malformed_tokens_are_stale(self):
        for token in ("s00000009:1", "nonsense", "", None, "s123:1"):
            with self.assertRaises(df.StaleTokenError):
                df.element_action(token, "click")

    def test_reshuffled_ui_is_stale_and_never_clicks(self):
        token = self.state()["elements"][1]["token"]
        self.backend.elements[1]["name"] = "Delete"  # UI changed
        with self.assertRaises(df.StaleTokenError):
            df.element_action(token, "click")
        self.perform.assert_not_called()

    def test_expired_snapshot_is_stale(self):
        now = [1000.0]
        df._store = df._SnapshotStore(ttl=10, clock=lambda: now[0])
        token = self.state()["elements"][1]["token"]
        now[0] += 11
        with self.assertRaises(df.StaleTokenError):
            df.element_action(token, "click")

    def test_type_via_value_pattern_never_echoes_text(self):
        token = self.state()["elements"][2]["token"]
        secret = "متن محرمانه تست"
        out = df.element_action(token, "type", text=secret)
        self.assertEqual(out["method"], "value")
        self.assertTrue(out["verification"]["value_length_matches"])
        self.assertNotIn(secret, str(out))

    def test_type_keyboard_fallback_selects_all_first(self):
        self.backend.keyboard_only = True
        token = self.state()["elements"][2]["token"]
        out = df.element_action(token, "type", text="سلام")
        self.assertEqual(out["method"], "keyboard")
        actions = self.perform.call_args.args[0]
        self.assertEqual(actions[0], {"type": "key", "keys": ["ctrl", "a"]})
        self.assertEqual(actions[1]["type"], "type")
        self.assertTrue(out["verification"]["value_length_matches"])

    def test_focus_and_pointer_click_fallback(self):
        token = self.state()["elements"][2]["token"]
        out = df.element_action(token, "focus")
        self.assertTrue(out["verification"]["focused"])
        token = self.state()["elements"][3]["token"]  # Text: no pattern
        out = df.element_action(token, "click")
        self.assertEqual(out["method"], "pointer")
        actions = self.perform.call_args.args[0]
        self.assertEqual(actions[0]["type"], "click")

    def test_toggle_click_verifies_state_change(self):
        token = self.state()["elements"][4]["token"]
        out = df.element_action(token, "click")
        self.assertEqual(out["method"], "toggle")
        self.assertTrue(out["verification"]["changed"])


class Stage3RunStepsTests(FastDesktopTestCase):
    def test_validate_steps_caps_and_shapes(self):
        self.assertEqual(len(df.validate_steps(
            [{"type": "wait", "ms": 0}] * 64)), 64)
        self.assertEqual(len(df.validate_steps(
            [{"type": "wait", "ms": 0}] * 256)), 256)
        for bad in ([], [{"type": "wait", "ms": 0}] * 257,
                    [{"type": "teleport"}],
                    [{"type": "element_click"}],
                    [{"type": "element_click", "token": "bad"}],
                    [{"type": "element_type", "token": "s00000001:1"}],
                    [{"type": "click", "x": 1}],
                    "not-a-list"):
            with self.assertRaises(df.FastDesktopError):
                df.validate_steps(bad)

    def test_all_steps_validated_before_anything_runs(self):
        steps = [{"type": "click", "x": 1, "y": 2},
                 {"type": "click", "x": "bad", "y": 2}]
        with self.assertRaises(df.FastDesktopError):
            df.run_steps(steps, observe="none")
        self.perform.assert_not_called()

    def test_stale_token_fails_before_first_step(self):
        steps = [{"type": "click", "x": 1, "y": 2},
                 {"type": "element_click", "token": "s00000009:1"}]
        with self.assertRaises(df.StaleTokenError):
            df.run_steps(steps, observe="none")
        self.perform.assert_not_called()

    def test_mixed_batch_with_final_observation_and_diff(self):
        token = self.state()["elements"][1]["token"]  # Save button
        out = df.run_steps([
            {"type": "move", "x": 5, "y": 5},
            {"type": "element_click", "token": token},
            {"type": "wait", "ms": 1},
            {"type": "key", "keys": ["escape"]},
        ], observe="both")
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["steps_completed"], 4)
        self.assertIsNone(out["failed_step"])
        state = out["observation"]["window_state"]
        self.assertIsNotNone(state["screenshot"])
        self.assertTrue(all("token" in e for e in state["elements"]))
        # Clicking Save added the "Saved" element: diff must show it.
        self.assertEqual(out["diff"]["added_count"], 1)
        self.assertIn("Saved", out["diff"]["added"][0])
        self.assertEqual(out["diff"]["before_count"], 5)
        self.assertEqual(out["diff"]["after_count"], 6)

    def test_stops_at_first_failure_and_still_observes(self):
        # One chunk of 3; the chunk reports 1 completed before failing,
        # so the partial report names step 1 and step 2 never runs.
        failure = df.desktop_input.DesktopInputError(
            "input blocked", completed=1)
        self.perform.side_effect = [failure]
        out = df.run_steps([
            {"type": "click", "x": 1, "y": 1},
            {"type": "click", "x": 2, "y": 2},
            {"type": "click", "x": 3, "y": 3},
        ], observe="window_state")
        self.assertFalse(out["ok"])
        self.assertEqual(out["failed_step"], 1)
        self.assertEqual(out["steps_completed"], 1)
        self.assertEqual(len(out["results"]), 2)  # third never ran
        self.assertTrue(out["partial"])
        self.assertEqual([r["index"] for r in out["results"]], [0, 1])
        self.assertIn("window_state", out["observation"])

    def test_observe_none_and_screenshot_only(self):
        out = df.run_steps([{"type": "wait", "ms": 0}], observe="none")
        self.assertIsNone(out["observation"])
        out = df.run_steps([{"type": "wait", "ms": 0}],
                           observe="screenshot")
        self.assertIsNotNone(out["observation"]["screenshot"])
        args, kwargs = self.capture.call_args
        self.assertEqual(kwargs["max_width"], 0)  # worker settings decide
        self.assertEqual(kwargs["settings"]["screenshot_max_edge"], 1600)


@unittest.skipUnless(sys.platform == "win32", "real UIA needs Windows")
class RealWindowsTests(unittest.TestCase):
    def test_real_list_windows(self):
        df._backend = df._run_ps
        df._store = df._SnapshotStore()
        try:
            out = df.list_windows(limit=5, timeout=20)
        except df.FastDesktopError as exc:
            self.fail(f"real UIA list_windows failed: {exc}")
        self.assertTrue(out["ok"])
        self.assertIsInstance(out["windows"], list)
        for window in out["windows"]:
            self.assertIn("hwnd", window)
            self.assertIn("title", window)


if __name__ == "__main__":
    unittest.main(verbosity=2)
