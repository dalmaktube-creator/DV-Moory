"""Local tests for desktop_input.py. Run anywhere (incl. Linux):

    python3 /tmp/test_desktop_input.py        # or: python3 -m unittest

Validation and SendInput event construction are pure and fully covered
here. Real SendInput / GDI capture needs a Windows desktop and is only
checked for the clear non-Windows error.
"""
import copy
import ctypes
import importlib.util
import sys
import unittest

from pathlib import Path
_PATH = str(Path(__file__).resolve().parents[1] / "source" / "lab-worker" / "desktop_input.py")
_spec = importlib.util.spec_from_file_location("desktop_input", _PATH)
di = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(di)


class ValidateValidTests(unittest.TestCase):
    def test_all_action_types_and_defaults(self):
        actions = [
            {"type": "move", "x": 10, "y": -5},
            {"type": "click", "x": 1, "y": 2},
            {"type": "double_click", "x": 1, "y": 2, "button": "RIGHT"},
            {"type": "drag", "x1": 0, "y1": 0, "x2": 100, "y2": 50},
            {"type": "scroll", "x": 5, "y": 5, "delta_y": -3},
            {"type": "type", "text": "سلام hello"},
            {"type": "key", "keys": ["Control", "Shift", "S"]},
            {"type": "wait", "ms": 250},
        ]
        out = di.validate_actions(actions)
        self.assertEqual(out[1]["button"], "left")
        self.assertEqual(out[2]["button"], "right")
        self.assertEqual(out[3]["duration_ms"], 300)
        self.assertEqual(out[4]["delta_x"], 0)
        self.assertEqual(out[6]["keys"], ["ctrl", "shift", "s"])

    def test_empty_list_is_valid(self):
        self.assertEqual(di.validate_actions([]), [])

    def test_input_not_mutated(self):
        actions = [{"type": "click", "x": 1, "y": 2},
                   {"type": "key", "keys": ["esc"]}]
        snapshot = copy.deepcopy(actions)
        di.validate_actions(actions)
        self.assertEqual(actions, snapshot)

    def test_persian_zwnj_and_emoji_text_ok(self):
        text = "می‌خواهم 😀 test\nخط دوم\tپایان"
        out = di.validate_actions([{"type": "type", "text": text}])
        self.assertEqual(out[0]["text"], text)

    def test_key_aliases(self):
        out = di.validate_actions(
            [{"type": "key", "keys": ["return", "pgdn", "super"]}])
        self.assertEqual(out[0]["keys"], ["enter", "pagedown", "win"])


class ValidateInvalidTests(unittest.TestCase):
    def assert_invalid(self, actions, needle=None):
        with self.assertRaises(di.DesktopInputError) as ctx:
            di.validate_actions(actions)
        if needle:
            self.assertIn(needle, str(ctx.exception))
        return str(ctx.exception)

    def test_not_a_list(self):
        self.assert_invalid({"type": "move", "x": 1, "y": 2}, "list")
        self.assert_invalid("move", "list")

    def test_too_many_actions(self):
        self.assertEqual(len(di.validate_actions(
            [{"type": "wait", "ms": 0}] * 256)), 256)
        self.assert_invalid([{"type": "wait", "ms": 0}] * 257, "256")

    def test_unknown_type_and_non_dict(self):
        self.assert_invalid([{"type": "teleport", "x": 1, "y": 2}], "actions[0]")
        self.assert_invalid([["move", 1, 2]])
        self.assert_invalid([{"x": 1, "y": 2}])  # missing type

    def test_missing_and_unknown_fields(self):
        self.assert_invalid([{"type": "click", "x": 1}], "missing")
        self.assert_invalid(
            [{"type": "click", "x": 1, "y": 2, "speed": 9}], "unknown field")

    def test_bool_and_float_coords_rejected(self):
        self.assert_invalid([{"type": "move", "x": True, "y": 2}], "integer")
        self.assert_invalid([{"type": "move", "x": 1.0, "y": 2}], "integer")
        self.assert_invalid([{"type": "move", "x": "1", "y": 2}], "integer")

    def test_coord_range(self):
        self.assert_invalid([{"type": "move", "x": 10 ** 9, "y": 0}])

    def test_bad_button(self):
        self.assert_invalid(
            [{"type": "click", "x": 1, "y": 2, "button": "side"}], "button")

    def test_scroll_needs_nonzero_delta(self):
        self.assert_invalid([{"type": "scroll", "x": 1, "y": 2}], "non-zero")
        self.assert_invalid(
            [{"type": "scroll", "x": 1, "y": 2, "delta_y": 101}])

    def test_text_rules(self):
        self.assert_invalid([{"type": "type", "text": ""}], "empty")
        self.assert_invalid([{"type": "type", "text": "x" * 2001}])
        self.assert_invalid([{"type": "type", "text": "a\x00b"}], "control")
        self.assert_invalid([{"type": "type", "text": "a\x1bb"}], "control")
        self.assert_invalid([{"type": "type", "text": "\ud800"}], "surrogate")
        self.assert_invalid([{"type": "type", "text": 42}], "string")

    def test_total_text_cap(self):
        chunk = {"type": "type", "text": "x" * 2000}
        self.assert_invalid([chunk, chunk, chunk], "total")

    def test_key_rules(self):
        self.assert_invalid([{"type": "key", "keys": []}])
        self.assert_invalid([{"type": "key", "keys": ["ctrl", "control"]}])
        self.assert_invalid([{"type": "key", "keys": ["hyper"]}])
        self.assert_invalid([{"type": "key", "keys": "ctrl+s"}])
        self.assert_invalid(
            [{"type": "key", "keys": ["a", "b", "c", "d", "e", "f", "g"]}])

    def test_wait_and_drag_caps(self):
        self.assert_invalid([{"type": "wait", "ms": -1}])
        self.assert_invalid([{"type": "wait", "ms": 10_001}])
        self.assert_invalid([{"type": "wait", "ms": 10_000}] * 4, "total")
        self.assert_invalid([{"type": "drag", "x1": 0, "y1": 0, "x2": 1,
                              "y2": 1, "duration_ms": 5001}])

    def test_error_never_echoes_typed_text(self):
        secret = "s3cr3t-متن-محرمانه"
        message = self.assert_invalid(
            [{"type": "type", "text": secret + "\x00"}])
        self.assertNotIn(secret, message)
        message = self.assert_invalid(
            [{"type": "type", "text": secret, "extra": 1}])
        self.assertNotIn(secret, message)


class RegionAndWidthTests(unittest.TestCase):
    def test_region_forms(self):
        self.assertIsNone(di._validate_region(None))
        self.assertEqual(di._validate_region((1, 2, 300, 200)),
                         {"x": 1, "y": 2, "width": 300, "height": 200})
        self.assertEqual(
            di._validate_region({"x": -1920, "y": 0, "width": 1920, "height": 1080})["x"],
            -1920)

    def test_region_invalid(self):
        for bad in ({"x": 0, "y": 0, "width": 10}, (0, 0, 0, 10),
                    (0, 0, 10, -1), (0.5, 0, 10, 10), "full", (0, 0, 10)):
            with self.assertRaises(di.DesktopInputError):
                di._validate_region(bad)

    def test_max_width(self):
        self.assertEqual(di._validate_max_width(1280), 1280)
        for bad in (True, 100, 4000, "1280"):
            with self.assertRaises(di.DesktopInputError):
                di._validate_max_width(bad)

    def test_scaled_size(self):
        self.assertEqual(di._scaled_size(1920, 1080, 1280), (1280, 720))
        self.assertEqual(di._scaled_size(800, 600, 1280), (800, 600))
        self.assertEqual(di._scaled_size(1000, 333, 500), (500, 166))

    def test_jpeg_budget_math(self):
        # base64 of _JPEG_MAX_BYTES must stay within the ~90k budget
        import base64
        encoded = base64.b64encode(b"\0" * di._JPEG_MAX_BYTES)
        self.assertLessEqual(len(encoded), di.SCREENSHOT_MAX_B64 + 4)


class EventConstructionTests(unittest.TestCase):
    def test_input_struct_size(self):
        if ctypes.sizeof(ctypes.c_void_p) == 8:
            self.assertEqual(ctypes.sizeof(di._INPUT), 40)
            self.assertEqual(ctypes.sizeof(di._MOUSEINPUT), 32)
            self.assertEqual(ctypes.sizeof(di._KEYBDINPUT), 24)

    def test_normalize_axis_corners_and_center(self):
        # virtual screen x from -1920, width 3840
        self.assertEqual(di._normalize_axis(-1920, -1920, 3840), 0)
        self.assertEqual(di._normalize_axis(1919, -1920, 3840), 65535)
        self.assertEqual(di._normalize_axis(0, 0, 1920), 0)
        self.assertEqual(di._normalize_axis(1919, 0, 1920), 65535)
        mid = di._normalize_axis(960, 0, 1921)
        self.assertEqual(mid, 32768)  # round(960*65535/1920)

    def test_move_event_flags(self):
        event = di._move_event(1919, 1079, (0, 0, 1920, 1080))
        self.assertEqual(event.type, 0)  # INPUT_MOUSE
        self.assertEqual((event.u.mi.dx, event.u.mi.dy), (65535, 65535))
        self.assertTrue(event.u.mi.dwFlags & 0x8000)  # ABSOLUTE
        self.assertTrue(event.u.mi.dwFlags & 0x4000)  # VIRTUALDESK
        self.assertTrue(event.u.mi.dwFlags & 0x0001)  # MOVE

    def test_scroll_events_signed_data(self):
        (event,) = di._scroll_events(0, -3)
        self.assertEqual(event.u.mi.dwFlags, 0x0800)  # WHEEL
        self.assertEqual(event.u.mi.mouseData, (-360) & 0xFFFFFFFF)
        events = di._scroll_events(2, 1)
        self.assertEqual([e.u.mi.dwFlags for e in events], [0x0800, 0x1000])
        self.assertEqual(events[1].u.mi.mouseData, 240)

    def test_combo_press_and_reverse_release(self):
        events = di._combo_events(["ctrl", "shift", "s"])
        self.assertEqual([e.u.ki.wVk for e in events],
                         [0x11, 0x10, 0x53, 0x53, 0x10, 0x11])
        self.assertEqual([bool(e.u.ki.dwFlags & 0x0002) for e in events],
                         [False, False, False, True, True, True])

    def test_extended_key_flag(self):
        down, up = di._combo_events(["left"])
        self.assertTrue(down.u.ki.dwFlags & 0x0001)
        self.assertTrue(up.u.ki.dwFlags & 0x0001)
        down, _ = di._combo_events(["a"])
        self.assertFalse(down.u.ki.dwFlags & 0x0001)

    def test_type_persian_unicode_units(self):
        events = di._type_events("سلام")
        scans = [e.u.ki.wScan for e in events if not e.u.ki.dwFlags & 0x0002]
        self.assertEqual(scans, [ord(c) for c in "سلام"])
        for event in events:
            self.assertEqual(event.u.ki.wVk, 0)
            self.assertTrue(event.u.ki.dwFlags & 0x0004)  # UNICODE

    def test_type_astral_surrogate_pair(self):
        events = di._type_events("😀")
        scans = [e.u.ki.wScan for e in events if not e.u.ki.dwFlags & 0x0002]
        raw = "😀".encode("utf-16-le")
        self.assertEqual(scans, [int.from_bytes(raw[:2], "little"),
                                 int.from_bytes(raw[2:], "little")])

    def test_type_newline_tab_become_real_keys(self):
        events = di._type_events("a\r\nb\tc")
        vks = [e.u.ki.wVk for e in events if not e.u.ki.dwFlags & 0x0002]
        self.assertEqual(vks, [0, 0x0D, 0, 0x09, 0])  # a, Enter, b, Tab, c
        # CRLF produced exactly one Enter press
        enters = [e for e in events if e.u.ki.wVk == 0x0D
                  and not e.u.ki.dwFlags & 0x0002]
        self.assertEqual(len(enters), 1)

    def test_button_flags(self):
        down, up = di._button_events("right")
        self.assertEqual((down.u.mi.dwFlags, up.u.mi.dwFlags), (0x0008, 0x0010))


@unittest.skipIf(sys.platform == "win32", "non-Windows error path only")
class PlatformTests(unittest.TestCase):
    def test_perform_raises_clear_error_off_windows(self):
        with self.assertRaises(di.DesktopInputError) as ctx:
            di.perform([{"type": "click", "x": 1, "y": 2}])
        self.assertIn("Windows", str(ctx.exception))
        self.assertEqual(ctx.exception.completed, 0)

    def test_capture_raises_clear_error_off_windows(self):
        with self.assertRaises(di.DesktopInputError) as ctx:
            di.capture_screenshot()
        self.assertIn("Windows", str(ctx.exception))

    def test_validation_runs_before_platform_check(self):
        with self.assertRaises(di.DesktopInputError) as ctx:
            di.perform([{"type": "nope"}])
        self.assertIn("actions[0]", str(ctx.exception))

    def test_perform_argument_validation(self):
        with self.assertRaises(di.DesktopInputError):
            di.perform([], screenshot="yes")
        with self.assertRaises(di.DesktopInputError):
            di.perform([], region=(0, 0, 0, 10))
        with self.assertRaises(di.DesktopInputError):
            di.perform([], max_width=10)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class FastScreenshotTests(unittest.TestCase):
    """Stage 5: fingerprint/unchanged, black ladder, adaptive quality."""

    def test_black_frame_detection(self):
        self.assertTrue(di._is_black_frame(b"\x00" * 40000))
        self.assertTrue(di._is_black_frame(bytes([2, 3, 2, 255]) * 10000))
        self.assertFalse(di._is_black_frame(bytes([10, 20, 200, 255]) * 10000))
        # Mostly dark with a bright taskbar strip is a real screen.
        pixels = b"\x00" * 36000 + bytes([200, 200, 200, 255]) * 1000
        self.assertFalse(di._is_black_frame(pixels))

    def test_frame_fingerprint_depends_on_pixels_and_region(self):
        region = {"x": 0, "y": 0, "width": 10, "height": 10}
        a = di._frame_fingerprint(b"x" * 400, region)
        self.assertEqual(a, di._frame_fingerprint(b"x" * 400, region))
        self.assertNotEqual(a, di._frame_fingerprint(b"y" * 400, region))
        self.assertNotEqual(a, di._frame_fingerprint(
            b"x" * 400, {**region, "x": 5}))

    def test_adaptive_quality_lands_in_budget_few_attempts(self):
        calls = []

        def encode(quality):
            calls.append(quality)
            return b"x" * int(2000 * quality)

        data, quality, attempts = di._choose_jpeg(encode, 80250, 80)
        self.assertLessEqual(len(data), 80250)
        self.assertLessEqual(attempts, 3)
        self.assertLessEqual(len(calls), 3)
        # Far under budget: one extra attempt raises quality for text,
        # still within the 3-encode budget.
        data, quality, attempts = di._choose_jpeg(
            lambda q: b"x" * 1000, 80250, 80)
        self.assertEqual(quality, 88)
        self.assertLessEqual(attempts, 3)
        # Fixed quality: exact quality first, hard cap still wins.
        data, quality, attempts = di._choose_jpeg(
            lambda q: b"x" * int(2000 * q), 80250, 90, fixed_quality=True)
        self.assertLessEqual(len(data), 80250)
        self.assertLess(quality, 90)
        self.assertLessEqual(attempts, 3)
        # Never fits: caller shrinks width instead.
        self.assertIsNone(di._choose_jpeg(
            lambda q: b"x" * 200000, 80250, 80))

    def test_initial_quality_by_size_and_memory(self):
        # Owner ceiling is authoritative; remembered quality is reused.
        self.assertEqual(di._initial_quality(400_000, None), 80)
        self.assertEqual(di._initial_quality(400_000, None, ceiling=88), 88)
        self.assertEqual(di._initial_quality(1_000_000, None, ceiling=88), 84)
        self.assertEqual(di._initial_quality(2_000_000, None), 80)
        self.assertEqual(di._initial_quality(2_000_000, 62), 62)
        self.assertEqual(di._initial_quality(2_000_000, 90), 80)

    def test_capture_ladder_order(self):
        self.assertEqual(di._capture_ladder(None),
                         ("bitblt_captureblt", "bitblt"))
        self.assertEqual(di._capture_ladder(123),
                         ("bitblt_captureblt", "bitblt", "printwindow"))

    def _fake_capture(self, pixels_by_method):
        """Run _capture with faked grab/read/encode; return (shot, calls)."""
        calls = []
        region = {"x": 0, "y": 0, "width": 100, "height": 50}

        def grab(win, reg, method, hwnd):
            calls.append(method)
            return object(), object(), object(), object()

        def read(gdi32, mem_dc, bitmap, width, height):
            return pixels_by_method[calls[-1]]

        def encode(gdiplus, ole32, kernel32, bitmap, max_edge, settings):
            assert len(b"\xff\xd8jpeg") <= settings["screenshot_max_kb"] * 1024
            return b"\xff\xd8jpeg", 100, 50, 80, 1, False

        saved = (di._grab_bitmap, di._read_pixels,
                 di._encode_jpeg_budgeted, di._release_bitmap,
                 di._last_frame)
        di._grab_bitmap, di._read_pixels = grab, read
        di._encode_jpeg_budgeted = encode
        di._release_bitmap = lambda *args: None
        di._last_frame = None
        try:
            shot = di._capture((None,) * 5, region, 1600)
            return shot, calls, region
        finally:
            (di._grab_bitmap, di._read_pixels, di._encode_jpeg_budgeted,
             di._release_bitmap, di._last_frame) = saved

    def test_unchanged_frame_skips_encode_and_data(self):
        pixels = bytes([30, 60, 90, 255]) * 5000
        region = {"x": 0, "y": 0, "width": 100, "height": 50}
        calls = []
        encodes = []

        def grab(win, reg, method, hwnd):
            calls.append(method)
            return object(), object(), object(), object()

        def encode(gdiplus, ole32, kernel32, bitmap, max_edge, settings):
            encodes.append(1)
            return b"\xff\xd8jpeg", 100, 50, 80, 1, False

        saved = (di._grab_bitmap, di._read_pixels,
                 di._encode_jpeg_budgeted, di._release_bitmap,
                 di._last_frame)
        di._grab_bitmap = grab
        di._read_pixels = lambda *args: pixels
        di._encode_jpeg_budgeted = encode
        di._release_bitmap = lambda *args: None
        di._last_frame = None
        try:
            first = di._capture((None,) * 5, region, 1600)
            second = di._capture((None,) * 5, region, 1600,
                                 unchanged_since=first["frame_id"])
        finally:
            (di._grab_bitmap, di._read_pixels, di._encode_jpeg_budgeted,
             di._release_bitmap, di._last_frame) = saved
        self.assertFalse(first["unchanged"])
        self.assertEqual(first["scale"], 1.0)
        for key in ("max_edge", "quality", "bytes", "kb", "max_kb", "mode",
                    "preset", "source_width", "source_height",
                    "encode_attempts", "capped"):
            self.assertIn(key, first)
        self.assertLessEqual(first["bytes"], first["max_kb"] * 1024)
        self.assertTrue(second["unchanged"])
        self.assertIsNone(second["data"])
        self.assertEqual(second["bytes"], 0)
        self.assertEqual(second["frame_id"], first["frame_id"])
        self.assertEqual(second["scale"], first["scale"])
        self.assertEqual(len(encodes), 1)  # second shot never encoded

    def test_black_ladder_falls_through_and_errors_clearly(self):
        bright = bytes([30, 60, 90, 255]) * 5000
        shot, calls, _ = self._fake_capture(
            {"bitblt_captureblt": b"\x00" * 20000, "bitblt": bright})
        self.assertEqual(calls, ["bitblt_captureblt", "bitblt"])
        self.assertEqual(shot["method"], "bitblt")
        with self.assertRaises(di.DesktopInputError) as ctx:
            self._fake_capture({"bitblt_captureblt": b"\x00" * 20000,
                                "bitblt": b"\x00" * 20000})
        self.assertEqual(ctx.exception.code, "SCREENSHOT_BLACK")
        self.assertIn("black", str(ctx.exception))

    def test_unchanged_since_validation(self):
        self.assertIsNone(di._validate_unchanged_since(None))
        self.assertEqual(di._validate_unchanged_since("a" * 32), "a" * 32)
        with self.assertRaises(di.DesktopInputError):
            di._validate_unchanged_since("not-a-frame")
