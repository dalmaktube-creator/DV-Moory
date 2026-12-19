"""Windows desktop input + screenshot for the isolated lab worker VM.

Standalone, standard-library only (ctypes). No third-party packages.

Public API
----------
validate_actions(actions) -> list[dict]
    Strictly validate and normalize an action list. Works on any platform
    (no Windows calls), never mutates the input, and never echoes typed
    text back in error messages.

perform(actions, screenshot=True, region=None, max_width=1600) -> dict
    Validate, then execute the actions on the interactive Windows desktop
    via SendInput, then optionally capture a JPEG screenshot.
    Returns {"ok": True, "actions_performed": int,
             "screen": {"x", "y", "width", "height"},
             "screenshot": {...} | None}
    where screenshot is {"format": "jpeg", "mime": "image/jpeg",
    "encoding": "base64", "data": <base64 str>, "width", "height",
    "bytes": <jpeg byte count>, "region": {...}, "scale": float}.
    The JPEG is kept at or below ~80_000 bytes (base64 ~107_000 characters)
    by lowering JPEG quality and, if needed, shrinking the image, so a
    full-screen shot stays readable without bloating the result.

capture_screenshot(region=None, max_width=1600, unchanged_since=None,
                   hwnd=None) -> dict
    Screenshot only, same dict shape as perform()'s "screenshot" value,
    plus "frame_id", "unchanged", "quality", "method", "capture_ms" and
    "encode_ms".  Pass the previous shot's frame_id as unchanged_since:
    if the captured pixels are identical (same region and max_width),
    the reply is {"unchanged": True, "data": None, ...} with the
    previous size/scale and no JPEG is encoded or transferred at all.
    hwnd enables the PrintWindow rung of the capture ladder for a
    window-sized region.  A frame that stays black through the whole
    ladder raises DesktopInputError with code "SCREENSHOT_BLACK"
    instead of returning a useless black picture.

Actions (list of dicts, exact key sets; unknown/missing keys are rejected)
---------------------------------------------------------------------------
{"type": "move",         "x": int, "y": int}
{"type": "click",        "x": int, "y": int, "button": "left"|"right"|"middle" = "left"}
{"type": "double_click", "x": int, "y": int, "button": ... = "left"}
{"type": "drag",         "x1": int, "y1": int, "x2": int, "y2": int,
                         "button": ... = "left", "duration_ms": int = 300}
{"type": "scroll",       "x": int, "y": int,
                         "delta_y": int = 0, "delta_x": int = 0}
                         # wheel notches; delta_y > 0 scrolls up (wheel
                         # forward), delta_x > 0 scrolls right. At least
                         # one of them must be non-zero.
{"type": "type",         "text": str}
                         # Unicode typing (Persian/English/emoji alike),
                         # layout-independent. "\\n"/"\\r\\n" -> Enter,
                         # "\\t" -> Tab. Other control characters rejected.
{"type": "key",          "keys": [str, ...]}
                         # e.g. ["ctrl", "shift", "s"], ["alt", "tab"],
                         # ["enter"], ["f5"]. Pressed in order, released
                         # in reverse order.
{"type": "wait",         "ms": int}

Coordinates are physical pixels in virtual-screen space (the whole
multi-monitor desktop; x/y may be negative for monitors left of / above
the primary). The process is made per-monitor DPI aware so coordinates
and screenshots are in real pixels, not scaled ones. Every coordinate
must land inside the virtual screen or perform() raises before acting.

region is None (whole virtual screen), a dict
{"x": int, "y": int, "width": int, "height": int}, or a 4-tuple/list
(x, y, width, height); it must lie fully inside the virtual screen.

Limits (validation): at most 100 actions, 2000 chars per "type" action,
5000 typed chars total, wait <= 10s each and <= 30s of wait+drag total,
scroll within +/-100 notches, at most 6 keys per combo.

Errors: everything raises DesktopInputError (a ValueError) with a clear
message: non-Windows platform, locked / non-interactive desktop
(Winlogon secure desktop, UAC prompt, session 0 service), coordinates
outside the screen, or a partial SendInput. If execution fails midway,
the exception's ``completed`` attribute says how many actions already
ran; earlier actions are NOT rolled back. Typed text is never logged
and never included in errors or results.

Limitations: the mouse cursor is not drawn into screenshots; protected
(DRM) content may capture as black; Ctrl+Alt+Del cannot be synthesized
by SendInput; punctuation key names ("minus", "slash", ...) follow the
US layout's virtual-key codes (use "type" for layout-independent text);
input goes to whatever window has focus, exactly like a real keyboard.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import re
import sys
import threading
import time

__all__ = ["DesktopInputError", "validate_actions", "perform", "capture_screenshot"]

# --------------------------------------------------------------------------
# Limits / constants
# --------------------------------------------------------------------------

MAX_ACTIONS = 100
MAX_TEXT_CHARS = 2000
MAX_TOTAL_TEXT_CHARS = 5000
MAX_WAIT_MS = 10_000
MAX_TOTAL_WAIT_MS = 30_000
MAX_DRAG_MS = 5_000
MAX_SCROLL_NOTCHES = 100
MAX_KEYS_PER_COMBO = 6
_COORD_MIN, _COORD_MAX = -65_536, 65_535

SCREENSHOT_MAX_B64 = 107_000  # base64 chars; JPEG stays ~80 KB and readable
_JPEG_MAX_BYTES = SCREENSHOT_MAX_B64 * 3 // 4
_MIN_SCREENSHOT_WIDTH = 240

_BUTTONS = ("left", "right", "middle")


class DesktopInputError(ValueError):
    """Invalid actions, wrong platform, locked desktop, or input failure.

    ``completed`` is the number of actions that already executed when an
    execution-time failure happened (0 for validation/platform errors).
    """

    def __init__(self, message: str, completed: int = 0,
                 code: str = "DESKTOP_INPUT_ERROR"):
        super().__init__(message)
        self.completed = completed
        self.code = code


# --------------------------------------------------------------------------
# Key table: name -> (virtual-key code, is_extended)
# --------------------------------------------------------------------------

def _build_key_table() -> dict[str, tuple[int, bool]]:
    table: dict[str, tuple[int, bool]] = {}
    for i in range(26):  # a-z
        table[chr(ord("a") + i)] = (0x41 + i, False)
    for i in range(10):  # 0-9 (top row)
        table[str(i)] = (0x30 + i, False)
        table[f"numpad{i}"] = (0x60 + i, False)
    for i in range(1, 25):  # f1-f24
        table[f"f{i}"] = (0x70 + i - 1, False)
    named = {
        "ctrl": (0x11, False), "lctrl": (0xA2, False), "rctrl": (0xA3, True),
        "shift": (0x10, False), "lshift": (0xA0, False), "rshift": (0xA1, False),
        "alt": (0x12, False), "lalt": (0xA4, False), "ralt": (0xA5, True),
        "win": (0x5B, True), "rwin": (0x5C, True), "menu": (0x5D, True),
        "enter": (0x0D, False), "numpad_enter": (0x0D, True),
        "escape": (0x1B, False), "tab": (0x09, False), "space": (0x20, False),
        "backspace": (0x08, False), "delete": (0x2E, True),
        "insert": (0x2D, True), "home": (0x24, True), "end": (0x23, True),
        "pageup": (0x21, True), "pagedown": (0x22, True),
        "left": (0x25, True), "up": (0x26, True),
        "right": (0x27, True), "down": (0x28, True),
        "capslock": (0x14, False), "numlock": (0x90, True),
        "scrolllock": (0x91, False), "printscreen": (0x2C, True),
        "pause": (0x13, False),
        # US-layout punctuation virtual keys.
        "minus": (0xBD, False), "equal": (0xBB, False),
        "comma": (0xBC, False), "period": (0xBE, False),
        "slash": (0xBF, False), "backslash": (0xDC, False),
        "semicolon": (0xBA, False), "quote": (0xDE, False),
        "bracketleft": (0xDB, False), "bracketright": (0xDD, False),
        "backtick": (0xC0, False),
        "multiply": (0x6A, False), "add": (0x6B, False),
        "subtract": (0x6D, False), "decimal": (0x6E, False),
        "divide": (0x6F, True),
    }
    table.update(named)
    return table


_KEYS = _build_key_table()
_KEY_ALIASES = {
    "control": "ctrl", "esc": "escape", "del": "delete", "ins": "insert",
    "return": "enter", "spacebar": "space", "pgup": "pageup",
    "pgdn": "pagedown", "meta": "win", "super": "win", "cmd": "win",
    "apps": "menu", "prtsc": "printscreen", "capslk": "capslock",
}


# --------------------------------------------------------------------------
# Validation (pure; runs on any platform)
# --------------------------------------------------------------------------

# type -> (required fields, optional fields with defaults)
_ACTION_FIELDS: dict[str, tuple[frozenset, dict]] = {
    "move": (frozenset({"x", "y"}), {}),
    "click": (frozenset({"x", "y"}), {"button": "left"}),
    "double_click": (frozenset({"x", "y"}), {"button": "left"}),
    "drag": (frozenset({"x1", "y1", "x2", "y2"}),
             {"button": "left", "duration_ms": 300}),
    "scroll": (frozenset({"x", "y"}), {"delta_x": 0, "delta_y": 0}),
    "type": (frozenset({"text"}), {}),
    "key": (frozenset({"keys"}), {}),
    "wait": (frozenset({"ms"}), {}),
}


def _fail(index: int, message: str) -> DesktopInputError:
    return DesktopInputError(f"actions[{index}]: {message}")


def _check_int(index: int, field: str, value, lo: int, hi: int) -> int:
    if type(value) is not int:  # rejects bool and float, even integral ones
        raise _fail(index, f"'{field}' must be an integer")
    if not lo <= value <= hi:
        raise _fail(index, f"'{field}' must be between {lo} and {hi}")
    return value


def _check_coord(index: int, field: str, value) -> int:
    return _check_int(index, field, value, _COORD_MIN, _COORD_MAX)


def _check_button(index: int, value) -> str:
    if not isinstance(value, str) or value.strip().lower() not in _BUTTONS:
        raise _fail(index, "'button' must be 'left', 'right' or 'middle'")
    return value.strip().lower()


def _check_text(index: int, value) -> str:
    if not isinstance(value, str):
        raise _fail(index, "'text' must be a string")
    if not value:
        raise _fail(index, "'text' must not be empty")
    if len(value) > MAX_TEXT_CHARS:
        raise _fail(index, f"'text' exceeds {MAX_TEXT_CHARS} characters")
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise _fail(index, "'text' contains a lone surrogate")
        if (code < 0x20 and ch not in "\n\r\t") or code == 0x7F:
            raise _fail(index, "'text' contains a control character "
                               "(only \\n, \\r, \\t are allowed)")
    return value


def _check_keys(index: int, value) -> list[str]:
    if not isinstance(value, (list, tuple)):
        raise _fail(index, "'keys' must be a list of key names")
    if not 1 <= len(value) <= MAX_KEYS_PER_COMBO:
        raise _fail(index, f"'keys' must contain 1..{MAX_KEYS_PER_COMBO} keys")
    normalized: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise _fail(index, "every key name must be a non-empty string")
        name = item.strip().lower()
        name = _KEY_ALIASES.get(name, name)
        if name not in _KEYS:
            raise _fail(index, "unknown key name (see module docstring)")
        if name in normalized:
            raise _fail(index, "duplicate key in combo")
        normalized.append(name)
    return normalized


def validate_actions(actions) -> list[dict]:
    """Validate ``actions`` strictly; return a normalized copy.

    Defaults are filled in, key/button names normalized. The input is not
    mutated. An empty list is valid (perform() then only screenshots).
    Error messages name the offending index/field but never echo values,
    so typed text cannot leak through them.
    """
    if not isinstance(actions, list):
        raise DesktopInputError("actions must be a list of action dicts")
    if len(actions) > MAX_ACTIONS:
        raise DesktopInputError(f"at most {MAX_ACTIONS} actions per call")

    normalized: list[dict] = []
    total_text = 0
    total_wait_ms = 0

    for i, action in enumerate(actions):
        if not isinstance(action, dict):
            raise _fail(i, "action must be a dict")
        kind = action.get("type")
        if not isinstance(kind, str) or kind not in _ACTION_FIELDS:
            raise _fail(i, "unknown or missing action 'type'")
        required, optional = _ACTION_FIELDS[kind]
        fields = set(action) - {"type"}
        missing = required - fields
        unknown = fields - required - set(optional)
        if missing:
            raise _fail(i, f"missing field(s): {', '.join(sorted(missing))}")
        if unknown:
            raise _fail(i, f"unknown field(s): {', '.join(sorted(unknown))}")

        out: dict = {"type": kind}
        for field, default in optional.items():
            out[field] = action.get(field, default)

        if kind in ("move", "click", "double_click", "scroll"):
            out["x"] = _check_coord(i, "x", action["x"])
            out["y"] = _check_coord(i, "y", action["y"])
        if kind in ("click", "double_click", "drag"):
            out["button"] = _check_button(i, out["button"])
        if kind == "drag":
            for field in ("x1", "y1", "x2", "y2"):
                out[field] = _check_coord(i, field, action[field])
            out["duration_ms"] = _check_int(
                i, "duration_ms", out["duration_ms"], 0, MAX_DRAG_MS)
            total_wait_ms += out["duration_ms"]
        elif kind == "scroll":
            out["delta_x"] = _check_int(i, "delta_x", out["delta_x"],
                                         -MAX_SCROLL_NOTCHES, MAX_SCROLL_NOTCHES)
            out["delta_y"] = _check_int(i, "delta_y", out["delta_y"],
                                         -MAX_SCROLL_NOTCHES, MAX_SCROLL_NOTCHES)
            if out["delta_x"] == 0 and out["delta_y"] == 0:
                raise _fail(i, "scroll needs a non-zero delta_x or delta_y")
        elif kind == "type":
            out["text"] = _check_text(i, action["text"])
            total_text += len(out["text"])
            if total_text > MAX_TOTAL_TEXT_CHARS:
                raise _fail(i, f"total typed text exceeds "
                               f"{MAX_TOTAL_TEXT_CHARS} characters")
        elif kind == "key":
            out["keys"] = _check_keys(i, action["keys"])
        elif kind == "wait":
            out["ms"] = _check_int(i, "ms", action["ms"], 0, MAX_WAIT_MS)
            total_wait_ms += out["ms"]

        if total_wait_ms > MAX_TOTAL_WAIT_MS:
            raise _fail(i, f"total wait/drag time exceeds {MAX_TOTAL_WAIT_MS} ms")
        normalized.append(out)

    return normalized


def _validate_region(region) -> dict | None:
    if region is None:
        return None
    if isinstance(region, dict):
        if set(region) != {"x", "y", "width", "height"}:
            raise DesktopInputError(
                "region dict must have exactly x, y, width, height")
        values = [region[k] for k in ("x", "y", "width", "height")]
    elif isinstance(region, (list, tuple)) and len(region) == 4:
        values = list(region)
    else:
        raise DesktopInputError(
            "region must be None, a dict {x, y, width, height}, "
            "or a 4-tuple (x, y, width, height)")
    names = ("x", "y", "width", "height")
    out = {}
    for name, value in zip(names, values):
        if type(value) is not int:
            raise DesktopInputError(f"region '{name}' must be an integer")
        out[name] = value
    if not (_COORD_MIN <= out["x"] <= _COORD_MAX
            and _COORD_MIN <= out["y"] <= _COORD_MAX):
        raise DesktopInputError("region x/y out of range")
    if not (1 <= out["width"] <= 16_384 and 1 <= out["height"] <= 16_384):
        raise DesktopInputError("region width/height must be 1..16384")
    return out


def _validate_max_width(max_width) -> int:
    if type(max_width) is not int or not 160 <= max_width <= 3840:
        raise DesktopInputError("max_width must be an integer 160..3840")
    return max_width


def _scaled_size(width: int, height: int, max_width: int) -> tuple[int, int]:
    """Size after downscaling to max_width (never upscales, keeps aspect)."""
    if width <= max_width:
        return width, height
    return max_width, max(1, round(height * max_width / width))


_FRAME_ID = re.compile(r"[a-f0-9]{32}\Z")


def _validate_unchanged_since(value):
    if value is None:
        return None
    if not isinstance(value, str) or not _FRAME_ID.fullmatch(value):
        raise DesktopInputError(
            "unchanged_since must be a frame_id from a previous screenshot")
    return value


def _validate_hwnd(value):
    if value is None:
        return None
    if type(value) is not int or not 0 < value < 2 ** 63:
        raise DesktopInputError("hwnd must be a positive integer or None")
    return value


def _frame_fingerprint(pixels: bytes, region: dict) -> str:
    """Identity of one captured frame: raw pixels plus where they came from."""
    digest = hashlib.sha256(pixels)
    digest.update("{width}x{height}@{x},{y}".format(**region).encode())
    return digest.hexdigest()[:32]


def _is_black_frame(pixels: bytes) -> bool:
    """Near-total black on a sampled scan (locked/protected/DRM capture).

    A genuinely dark but real screen has some sampled channel well above
    the threshold; a failed capture is uniformly ~0.
    """
    if len(pixels) < 4:
        return True
    step = max(4, (len(pixels) // 20000 // 4) * 4)
    peak = 0
    total = 0
    count = 0
    for i in range(0, len(pixels) - 3, step):
        b, g, r = pixels[i], pixels[i + 1], pixels[i + 2]
        peak = max(peak, b, g, r)
        total += b + g + r
        count += 1
    if peak > 24:
        return False
    return count == 0 or total / (count * 3) <= 4.0


def _initial_quality(pixel_count: int, last_quality) -> int:
    """Adaptive JPEG start quality: remember what fit last time at this
    size; small crops start high (readable text), full frames at 80."""
    if type(last_quality) is int and 16 <= last_quality <= 88:
        return last_quality
    if pixel_count <= 500_000:
        return 88
    if pixel_count <= 1_200_000:
        return 84
    return 80


def _choose_jpeg(encode, budget: int, start_quality: int):
    """Encode with at most a few attempts, landing near the byte budget.

    ``encode(quality) -> bytes``.  Returns (data, quality) or None when
    even the lowest quality overflows (caller then shrinks the width).
    The old ladder encoded at 88, 80, 72, ... until one fit; this jumps
    by the measured overflow ratio and spends one extra attempt to
    raise quality again when the first try lands far under budget, so
    a full 1600px frame stays readable at ~80 KB.
    """
    quality = start_quality
    best = None
    for _ in range(4):
        data = encode(quality)
        if len(data) <= budget:
            if best is None or quality > best[1]:
                best = (data, quality)
            if len(data) < budget * 0.55 and quality < 88:
                quality = min(88, quality + 8)
                continue
            return best
        if quality <= 16:
            return best
        # JPEG size grows roughly with quality^1.25 here; invert that
        # instead of walking the old fixed ladder one rung at a time.
        quality = max(16, min(quality - 6,
                              int(quality * (budget / len(data)) ** 0.8)))
    return best


def _capture_ladder(hwnd) -> tuple:
    """Capture methods in order; PrintWindow only helps a known window."""
    methods = ["bitblt_captureblt", "bitblt"]
    if hwnd:
        methods.append("printwindow")
    return tuple(methods)


# --------------------------------------------------------------------------
# SendInput event construction (pure; unit-testable off Windows)
# --------------------------------------------------------------------------

_INPUT_MOUSE, _INPUT_KEYBOARD = 0, 1
_MOUSEEVENTF_MOVE = 0x0001
_MOUSEEVENTF_LEFTDOWN, _MOUSEEVENTF_LEFTUP = 0x0002, 0x0004
_MOUSEEVENTF_RIGHTDOWN, _MOUSEEVENTF_RIGHTUP = 0x0008, 0x0010
_MOUSEEVENTF_MIDDLEDOWN, _MOUSEEVENTF_MIDDLEUP = 0x0020, 0x0040
_MOUSEEVENTF_WHEEL, _MOUSEEVENTF_HWHEEL = 0x0800, 0x1000
_MOUSEEVENTF_VIRTUALDESK, _MOUSEEVENTF_ABSOLUTE = 0x4000, 0x8000
_KEYEVENTF_EXTENDEDKEY, _KEYEVENTF_KEYUP, _KEYEVENTF_UNICODE = 0x0001, 0x0002, 0x0004
_WHEEL_DELTA = 120

_BUTTON_FLAGS = {
    "left": (_MOUSEEVENTF_LEFTDOWN, _MOUSEEVENTF_LEFTUP),
    "right": (_MOUSEEVENTF_RIGHTDOWN, _MOUSEEVENTF_RIGHTUP),
    "middle": (_MOUSEEVENTF_MIDDLEDOWN, _MOUSEEVENTF_MIDDLEUP),
}


class _MOUSEINPUT(ctypes.Structure):
    _fields_ = [("dx", ctypes.c_int32), ("dy", ctypes.c_int32),
                ("mouseData", ctypes.c_uint32), ("dwFlags", ctypes.c_uint32),
                ("time", ctypes.c_uint32), ("dwExtraInfo", ctypes.c_size_t)]


class _KEYBDINPUT(ctypes.Structure):
    _fields_ = [("wVk", ctypes.c_uint16), ("wScan", ctypes.c_uint16),
                ("dwFlags", ctypes.c_uint32), ("time", ctypes.c_uint32),
                ("dwExtraInfo", ctypes.c_size_t)]


class _HARDWAREINPUT(ctypes.Structure):
    _fields_ = [("uMsg", ctypes.c_uint32), ("wParamL", ctypes.c_uint16),
                ("wParamH", ctypes.c_uint16)]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [("mi", _MOUSEINPUT), ("ki", _KEYBDINPUT), ("hi", _HARDWAREINPUT)]


class _INPUT(ctypes.Structure):
    _fields_ = [("type", ctypes.c_uint32), ("u", _INPUT_UNION)]


class _RECT(ctypes.Structure):
    _fields_ = [("left", ctypes.c_int), ("top", ctypes.c_int),
                ("right", ctypes.c_int), ("bottom", ctypes.c_int)]


class _POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_int32), ("y", ctypes.c_int32)]


def _mouse_event(flags: int, dx: int = 0, dy: int = 0, data: int = 0) -> _INPUT:
    event = _INPUT()
    event.type = _INPUT_MOUSE
    event.u.mi.dx, event.u.mi.dy = dx, dy
    event.u.mi.mouseData = data & 0xFFFFFFFF
    event.u.mi.dwFlags = flags
    return event


def _key_event(vk: int, scan: int, flags: int) -> _INPUT:
    event = _INPUT()
    event.type = _INPUT_KEYBOARD
    event.u.ki.wVk, event.u.ki.wScan, event.u.ki.dwFlags = vk, scan, flags
    return event


def _normalize_axis(value: int, origin: int, size: int) -> int:
    """Map a virtual-screen pixel to SendInput's 0..65535 absolute range."""
    if size <= 1:
        return 0
    return max(0, min(65_535, round((value - origin) * 65_535 / (size - 1))))


def _move_event(x: int, y: int, virt: tuple[int, int, int, int]) -> _INPUT:
    vx, vy, vw, vh = virt
    return _mouse_event(
        _MOUSEEVENTF_MOVE | _MOUSEEVENTF_ABSOLUTE | _MOUSEEVENTF_VIRTUALDESK,
        _normalize_axis(x, vx, vw), _normalize_axis(y, vy, vh))


def _button_events(button: str) -> tuple[_INPUT, _INPUT]:
    down, up = _BUTTON_FLAGS[button]
    return _mouse_event(down), _mouse_event(up)


def _scroll_events(delta_x: int, delta_y: int) -> list[_INPUT]:
    events = []
    if delta_y:
        events.append(_mouse_event(_MOUSEEVENTF_WHEEL, data=delta_y * _WHEEL_DELTA))
    if delta_x:
        events.append(_mouse_event(_MOUSEEVENTF_HWHEEL, data=delta_x * _WHEEL_DELTA))
    return events


def _combo_events(keys: list[str]) -> list[_INPUT]:
    events = []
    for name in keys:  # press in order
        vk, extended = _KEYS[name]
        events.append(_key_event(vk, 0, _KEYEVENTF_EXTENDEDKEY if extended else 0))
    for name in reversed(keys):  # release in reverse order
        vk, extended = _KEYS[name]
        flags = _KEYEVENTF_KEYUP | (_KEYEVENTF_EXTENDEDKEY if extended else 0)
        events.append(_key_event(vk, 0, flags))
    return events


def _type_events(text: str) -> list[_INPUT]:
    """Unicode key events for text; layout-independent (Persian included).

    Each UTF-16 code unit (surrogate pairs for astral characters) is sent
    as KEYEVENTF_UNICODE down+up with wVk=0. Newlines become real Enter
    presses and tabs real Tab presses, which apps handle more reliably
    than unicode control characters.
    """
    events: list[_INPUT] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch in "\r\n":
            if ch == "\r" and i + 1 < len(text) and text[i + 1] == "\n":
                i += 1  # CRLF is one Enter
            vk = _KEYS["enter"][0]
            events += [_key_event(vk, 0, 0), _key_event(vk, 0, _KEYEVENTF_KEYUP)]
        elif ch == "\t":
            vk = _KEYS["tab"][0]
            events += [_key_event(vk, 0, 0), _key_event(vk, 0, _KEYEVENTF_KEYUP)]
        else:
            raw = ch.encode("utf-16-le")
            for offset in range(0, len(raw), 2):
                unit = int.from_bytes(raw[offset:offset + 2], "little")
                events.append(_key_event(0, unit, _KEYEVENTF_UNICODE))
                events.append(_key_event(0, unit,
                                         _KEYEVENTF_UNICODE | _KEYEVENTF_KEYUP))
        i += 1
    return events


# --------------------------------------------------------------------------
# Windows plumbing (loaded lazily; module imports fine anywhere)
# --------------------------------------------------------------------------

_win = None
_dpi_done = False


def _require_windows() -> None:
    if sys.platform != "win32":
        raise DesktopInputError(
            "desktop input/screenshot requires Windows; "
            f"this process is running on {sys.platform!r}")


def _load_win():
    global _win
    if _win is not None:
        return _win
    _require_windows()
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
    gdiplus = ctypes.WinDLL("gdiplus", use_last_error=True)
    ole32 = ctypes.WinDLL("ole32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    vp, u32, i32 = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int32
    user32.SendInput.argtypes = [u32, vp, ctypes.c_int]
    user32.SendInput.restype = u32
    user32.GetCursorPos.argtypes = [ctypes.POINTER(_POINT)]
    user32.GetCursorPos.restype = ctypes.c_int
    user32.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
    user32.SetCursorPos.restype = ctypes.c_int
    user32.GetSystemMetrics.argtypes = [ctypes.c_int]
    user32.GetSystemMetrics.restype = ctypes.c_int
    user32.OpenInputDesktop.argtypes = [u32, ctypes.c_int, u32]
    user32.OpenInputDesktop.restype = vp
    user32.GetUserObjectInformationW.argtypes = [vp, ctypes.c_int, vp, u32,
                                                  ctypes.POINTER(u32)]
    user32.GetUserObjectInformationW.restype = ctypes.c_int
    user32.CloseDesktop.argtypes = [vp]
    user32.CloseDesktop.restype = ctypes.c_int
    user32.GetDC.argtypes = [vp]
    user32.GetDC.restype = vp
    user32.ReleaseDC.argtypes = [vp, vp]
    user32.ReleaseDC.restype = ctypes.c_int

    gdi32.CreateCompatibleDC.argtypes = [vp]
    gdi32.CreateCompatibleDC.restype = vp
    gdi32.CreateCompatibleBitmap.argtypes = [vp, ctypes.c_int, ctypes.c_int]
    gdi32.CreateCompatibleBitmap.restype = vp
    gdi32.SelectObject.argtypes = [vp, vp]
    gdi32.SelectObject.restype = vp
    # BitBlt(hdcDest, x, y, w, h, hdcSrc, xSrc, ySrc, rop)
    gdi32.BitBlt.argtypes = [vp] + [ctypes.c_int] * 4 + [vp] + [ctypes.c_int] * 2 + [u32]
    gdi32.BitBlt.restype = ctypes.c_int
    gdi32.DeleteObject.argtypes = [vp]
    gdi32.DeleteObject.restype = ctypes.c_int
    gdi32.DeleteDC.argtypes = [vp]
    gdi32.DeleteDC.restype = ctypes.c_int
    gdi32.GetDIBits.argtypes = [vp, vp, u32, u32, vp, vp, u32]
    gdi32.GetDIBits.restype = ctypes.c_int
    user32.PrintWindow.argtypes = [vp, vp, u32]
    user32.PrintWindow.restype = ctypes.c_int
    user32.GetWindowRect.argtypes = [vp, ctypes.POINTER(_RECT)]
    user32.GetWindowRect.restype = ctypes.c_int

    ole32.CreateStreamOnHGlobal.argtypes = [vp, ctypes.c_int, ctypes.POINTER(vp)]
    ole32.CreateStreamOnHGlobal.restype = i32
    ole32.GetHGlobalFromStream.argtypes = [vp, ctypes.POINTER(vp)]
    ole32.GetHGlobalFromStream.restype = i32
    kernel32.GlobalSize.argtypes = [vp]
    kernel32.GlobalSize.restype = ctypes.c_size_t
    kernel32.GlobalLock.argtypes = [vp]
    kernel32.GlobalLock.restype = vp
    kernel32.GlobalUnlock.argtypes = [vp]
    kernel32.GlobalUnlock.restype = ctypes.c_int

    # Every GDI+ handle/pointer argument needs an explicit c_void_p
    # argtype: without one ctypes passes Python ints as C int and a
    # handle above 2**31 raises ArgumentError (int too long to convert),
    # which made screenshots fail intermittently depending on the handle.
    gdiplus.GdiplusStartup.argtypes = [ctypes.POINTER(vp), vp, vp]
    gdiplus.GdipCreateBitmapFromHBITMAP.argtypes = [vp, vp, ctypes.POINTER(vp)]
    gdiplus.GdipCreateBitmapFromScan0.argtypes = [
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, vp,
        ctypes.POINTER(vp)]
    gdiplus.GdipGetImageWidth.argtypes = [vp, ctypes.POINTER(u32)]
    gdiplus.GdipGetImageHeight.argtypes = [vp, ctypes.POINTER(u32)]
    gdiplus.GdipGetImageGraphicsContext.argtypes = [vp, ctypes.POINTER(vp)]
    gdiplus.GdipSetInterpolationMode.argtypes = [vp, ctypes.c_int]
    gdiplus.GdipDrawImageRectI.argtypes = [vp, vp] + [ctypes.c_int] * 4
    gdiplus.GdipSaveImageToStream.argtypes = [vp, vp, vp, vp]
    gdiplus.GdipDisposeImage.argtypes = [vp]
    gdiplus.GdipDeleteGraphics.argtypes = [vp]
    gdiplus.GdipGetImageEncodersSize.argtypes = [ctypes.POINTER(u32),
                                                 ctypes.POINTER(u32)]
    gdiplus.GdipGetImageEncoders.argtypes = [u32, u32, vp]
    for name in ("GdiplusStartup", "GdipCreateBitmapFromHBITMAP",
                 "GdipCreateBitmapFromScan0", "GdipGetImageWidth",
                 "GdipGetImageHeight", "GdipGetImageGraphicsContext",
                 "GdipSetInterpolationMode", "GdipDrawImageRectI",
                 "GdipSaveImageToStream", "GdipDisposeImage",
                 "GdipDeleteGraphics", "GdipGetImageEncodersSize",
                 "GdipGetImageEncoders"):
        getattr(gdiplus, name).restype = ctypes.c_int  # GpStatus
    gdiplus.GdiplusShutdown.argtypes = [vp]
    gdiplus.GdiplusShutdown.restype = None

    _win = (user32, gdi32, gdiplus, ole32, kernel32)
    return _win


def _ensure_dpi_awareness(user32) -> None:
    """Per-monitor DPI awareness so coords/captures are physical pixels.

    Best effort: if the host process already set a different awareness,
    these calls simply fail and coordinates follow that earlier setting.
    """
    global _dpi_done
    if _dpi_done:
        return
    _dpi_done = True
    try:  # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 == (HANDLE)-4
        if user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            return
    except Exception:
        pass
    try:
        shcore = ctypes.WinDLL("shcore", use_last_error=True)
        if shcore.SetProcessDpiAwareness(2) == 0:  # PROCESS_PER_MONITOR_DPI_AWARE
            return
    except Exception:
        pass
    try:
        user32.SetProcessDPIAware()
    except Exception:
        pass


def _ensure_interactive_desktop(user32) -> None:
    """Raise a clear error when the screen is locked / not interactive."""
    desktop = user32.OpenInputDesktop(0, 0, 0x0001)  # DESKTOP_READOBJECTS
    if not desktop:
        err = ctypes.get_last_error()
        raise DesktopInputError(
            "no interactive desktop is available (screen locked, UAC/secure "
            f"desktop, or running as a session-0 service); Win32 error {err}. "
            "Unlock the VM console session and retry.")
    try:
        buf = ctypes.create_unicode_buffer(256)
        needed = ctypes.c_uint32(0)
        ok = user32.GetUserObjectInformationW(
            desktop, 2, buf, ctypes.sizeof(buf), ctypes.byref(needed))  # UOI_NAME
        name = buf.value if ok else ""
    finally:
        user32.CloseDesktop(desktop)
    if name and name.lower() != "default":
        raise DesktopInputError(
            f"desktop is locked or on a secure screen (input desktop: "
            f"{name!r}); unlock the VM console session and retry.")


def _virtual_screen(user32) -> tuple[int, int, int, int]:
    # SM_XVIRTUALSCREEN=76, SM_YVIRTUALSCREEN=77, SM_CXVIRTUALSCREEN=78,
    # SM_CYVIRTUALSCREEN=79
    vx, vy = user32.GetSystemMetrics(76), user32.GetSystemMetrics(77)
    vw, vh = user32.GetSystemMetrics(78), user32.GetSystemMetrics(79)
    if vw <= 0 or vh <= 0:
        raise DesktopInputError("could not read virtual screen size")
    return vx, vy, vw, vh


def _check_inside(x: int, y: int, virt, what: str) -> None:
    vx, vy, vw, vh = virt
    if not (vx <= x < vx + vw and vy <= y < vy + vh):
        raise DesktopInputError(
            f"{what} ({x}, {y}) is outside the virtual screen "
            f"(x {vx}..{vx + vw - 1}, y {vy}..{vy + vh - 1})")


def _send(user32, events: list[_INPUT]) -> None:
    if not events:
        return
    array = (_INPUT * len(events))(*events)
    sent = user32.SendInput(len(events), ctypes.byref(array),
                            ctypes.sizeof(_INPUT))
    if sent != len(events):
        err = ctypes.get_last_error()
        raise DesktopInputError(
            f"SendInput inserted {sent} of {len(events)} events "
            f"(Win32 error {err}); the desktop may have locked or another "
            "process is blocking input (UIPI).")


def _move_to(user32, x: int, y: int, virt) -> None:
    """Move via SendInput, then verify/correct to the exact pixel."""
    _send(user32, [_move_event(x, y, virt)])
    point = _POINT()
    if user32.GetCursorPos(ctypes.byref(point)) and (point.x, point.y) != (x, y):
        user32.SetCursorPos(x, y)
        if user32.GetCursorPos(ctypes.byref(point)) and (point.x, point.y) != (x, y):
            raise DesktopInputError(
                f"cursor did not land on ({x}, {y}); it is at "
                f"({point.x}, {point.y}) - another process may be clipping "
                "or moving the cursor.")


# --------------------------------------------------------------------------
# Screenshot: GDI capture + GDI+ JPEG encode, size-budgeted
# --------------------------------------------------------------------------

class _GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
                ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]


def _guid(data1, data2, data3, data4: bytes) -> _GUID:
    guid = _GUID(data1, data2, data3)
    for i, byte in enumerate(data4):
        guid.Data4[i] = byte
    return guid


# Well-known GDI+ encoder CLSID / parameter GUID (fallback if enumeration
# of installed encoders fails for any reason).
_JPEG_CLSID = _guid(0x557CF406, 0x1A04, 0x11D3,
                    bytes([0x9A, 0x73, 0x00, 0x00, 0xF8, 0x1E, 0xF3, 0x2D]))
_ENCODER_QUALITY = _guid(0x1D5BE4B5, 0xFA4A, 0x452D,
                         bytes([0x9C, 0xDD, 0x5D, 0xB3, 0x51, 0x05, 0xE7, 0xEB]))


class _ImageCodecInfo(ctypes.Structure):
    _fields_ = [("Clsid", _GUID), ("FormatID", _GUID),
                ("CodecName", ctypes.c_wchar_p), ("DllName", ctypes.c_wchar_p),
                ("FormatDescription", ctypes.c_wchar_p),
                ("FilenameExtension", ctypes.c_wchar_p),
                ("MimeType", ctypes.c_wchar_p),
                ("Flags", ctypes.c_uint32), ("Version", ctypes.c_uint32),
                ("SigCount", ctypes.c_uint32), ("SigSize", ctypes.c_uint32),
                ("SigPattern", ctypes.c_void_p), ("SigMask", ctypes.c_void_p)]


class _EncoderParameter(ctypes.Structure):
    _fields_ = [("Guid", _GUID), ("NumberOfValues", ctypes.c_uint32),
                ("Type", ctypes.c_uint32), ("Value", ctypes.c_void_p)]


class _EncoderParameters(ctypes.Structure):
    _fields_ = [("Count", ctypes.c_uint32),
                ("Parameter", _EncoderParameter * 1)]


class _GdiplusStartupInput(ctypes.Structure):
    _fields_ = [("GdiplusVersion", ctypes.c_uint32),
                ("DebugEventCallback", ctypes.c_void_p),
                ("SuppressBackgroundThread", ctypes.c_int),
                ("SuppressExternalCodecs", ctypes.c_int)]


def _jpeg_encoder_clsid(gdiplus) -> _GUID:
    try:
        count, size = ctypes.c_uint32(0), ctypes.c_uint32(0)
        if gdiplus.GdipGetImageEncodersSize(ctypes.byref(count),
                                            ctypes.byref(size)) != 0 or not size.value:
            return _JPEG_CLSID
        buf = ctypes.create_string_buffer(size.value)
        if gdiplus.GdipGetImageEncoders(count.value, size.value, buf) != 0:
            return _JPEG_CLSID
        base = ctypes.addressof(buf)
        for i in range(count.value):
            info = _ImageCodecInfo.from_address(base + i * ctypes.sizeof(_ImageCodecInfo))
            if info.MimeType and info.MimeType.lower() == "image/jpeg":
                clsid = info.Clsid  # copy out; buf is freed on return
                return _guid(clsid.Data1, clsid.Data2, clsid.Data3,
                             bytes(clsid.Data4))
    except Exception:
        pass
    return _JPEG_CLSID


def _com_release(ptr) -> None:
    if not ptr:
        return
    vtable = ctypes.cast(ptr, ctypes.POINTER(ctypes.c_void_p))[0]
    release = ctypes.cast(
        ctypes.cast(vtable, ctypes.POINTER(ctypes.c_void_p))[2],
        ctypes.WINFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p))
    release(ptr)


def _save_jpeg(gdiplus, ole32, kernel32, image, clsid, quality: int) -> bytes:
    stream = ctypes.c_void_p()
    hr = ole32.CreateStreamOnHGlobal(None, 1, ctypes.byref(stream))
    if hr != 0 or not stream:
        raise DesktopInputError(f"could not create JPEG stream (HRESULT {hr:#x})")
    try:
        quality_value = ctypes.c_uint32(quality)
        params = _EncoderParameters()
        params.Count = 1
        params.Parameter[0].Guid = _ENCODER_QUALITY
        params.Parameter[0].NumberOfValues = 1
        params.Parameter[0].Type = 4  # EncoderParameterValueTypeLong
        params.Parameter[0].Value = ctypes.cast(
            ctypes.byref(quality_value), ctypes.c_void_p)
        status = gdiplus.GdipSaveImageToStream(
            image, stream, ctypes.byref(clsid), ctypes.byref(params))
        if status != 0:
            raise DesktopInputError(f"GDI+ JPEG encode failed (status {status})")
        hglobal = ctypes.c_void_p()
        hr = ole32.GetHGlobalFromStream(stream, ctypes.byref(hglobal))
        if hr != 0 or not hglobal:
            raise DesktopInputError(f"could not read JPEG stream (HRESULT {hr:#x})")
        size = kernel32.GlobalSize(hglobal)
        locked = kernel32.GlobalLock(hglobal)
        if not locked:
            raise DesktopInputError("could not lock JPEG stream memory")
        try:
            return ctypes.string_at(locked, size)
        finally:
            kernel32.GlobalUnlock(hglobal)
    finally:
        _com_release(stream.value)


# The capture path stays ready between shots: GDI+ is started once for
# the process and the JPEG encoder CLSID is enumerated once, instead of
# paying both on every screenshot.  Captures are serialized so the
# caches and the last-frame fingerprint are race-free.  Desktop
# Duplication was deliberately not adopted: in this VM it is the least
# stable rung, and the optimized BitBlt path below is the contract.
_capture_lock = threading.Lock()
_gdiplus_token = None
_jpeg_clsid_cache = None
_last_frame = None
_last_quality = {}


def _ensure_gdiplus(gdiplus):
    global _gdiplus_token, _jpeg_clsid_cache
    if _gdiplus_token is None:
        token = ctypes.c_void_p()
        startup = _GdiplusStartupInput(1, None, 0, 0)
        if gdiplus.GdiplusStartup(ctypes.byref(token),
                                  ctypes.byref(startup), None) != 0:
            raise DesktopInputError("GDI+ startup failed")
        _gdiplus_token = token
        _jpeg_clsid_cache = _jpeg_encoder_clsid(gdiplus)
    return _jpeg_clsid_cache


class _BitmapInfoHeader(ctypes.Structure):
    _fields_ = [("biSize", ctypes.c_uint32), ("biWidth", ctypes.c_int32),
                ("biHeight", ctypes.c_int32), ("biPlanes", ctypes.c_uint16),
                ("biBitCount", ctypes.c_uint16),
                ("biCompression", ctypes.c_uint32),
                ("biSizeImage", ctypes.c_uint32),
                ("biXPelsPerMeter", ctypes.c_int32),
                ("biYPelsPerMeter", ctypes.c_int32),
                ("biClrUsed", ctypes.c_uint32),
                ("biClrImportant", ctypes.c_uint32)]


def _read_pixels(gdi32, mem_dc, bitmap, width: int, height: int) -> bytes:
    """Raw top-down BGRA pixels, for fingerprint + black detection."""
    header = _BitmapInfoHeader()
    header.biSize = ctypes.sizeof(header)
    header.biWidth = width
    header.biHeight = -height
    header.biPlanes = 1
    header.biBitCount = 32
    header.biCompression = 0  # BI_RGB
    buffer = ctypes.create_string_buffer(width * height * 4)
    lines = gdi32.GetDIBits(mem_dc, bitmap, 0, height, buffer,
                            ctypes.byref(header), 0)  # DIB_RGB_COLORS
    if lines != height:
        raise DesktopInputError("could not read captured pixels")
    return buffer.raw


def _encode_jpeg_budgeted(gdiplus, ole32, kernel32, hbitmap,
                          max_width: int) -> tuple[bytes, int, int, int]:
    """Encode HBITMAP as JPEG <= ~80 KB; returns (jpeg, w, h, quality).

    Adaptive quality (see _choose_jpeg) with the last quality that fit
    at this size as the start; width shrinks only when quality alone
    cannot fit the budget.
    """
    clsid = _ensure_gdiplus(gdiplus)
    image = ctypes.c_void_p()
    try:
        if gdiplus.GdipCreateBitmapFromHBITMAP(
                hbitmap, None, ctypes.byref(image)) != 0 or not image:
            raise DesktopInputError("GDI+ could not wrap the captured bitmap")
        src_w, src_h = ctypes.c_uint32(0), ctypes.c_uint32(0)
        gdiplus.GdipGetImageWidth(image, ctypes.byref(src_w))
        gdiplus.GdipGetImageHeight(image, ctypes.byref(src_h))
        if not src_w.value or not src_h.value:
            raise DesktopInputError("captured bitmap has zero size")
        size_key = (src_w.value, src_h.value, max_width)
        target_w = min(src_w.value, max_width)
        while True:
            target_h = max(1, round(src_h.value * target_w / src_w.value))
            scaled = None
            try:
                if target_w == src_w.value:
                    encode_image = image
                else:
                    scaled = ctypes.c_void_p()
                    # PixelFormat32bppARGB = 0x26200A
                    if gdiplus.GdipCreateBitmapFromScan0(
                            target_w, target_h, 0, 0x26200A, None,
                            ctypes.byref(scaled)) != 0 or not scaled:
                        raise DesktopInputError(
                            "GDI+ could not allocate scaled bitmap")
                    graphics = ctypes.c_void_p()
                    try:
                        if gdiplus.GdipGetImageGraphicsContext(
                                scaled, ctypes.byref(graphics)) != 0:
                            raise DesktopInputError(
                                "GDI+ graphics context failed")
                        # InterpolationModeHighQualityBicubic = 7
                        gdiplus.GdipSetInterpolationMode(graphics, 7)
                        if gdiplus.GdipDrawImageRectI(
                                graphics, image, 0, 0,
                                target_w, target_h) != 0:
                            raise DesktopInputError(
                                "GDI+ image scaling failed")
                    finally:
                        if graphics:
                            gdiplus.GdipDeleteGraphics(graphics)
                    encode_image = scaled
                start = _initial_quality(
                    target_w * target_h, _last_quality.get(size_key))
                chosen = _choose_jpeg(
                    lambda q: _save_jpeg(gdiplus, ole32, kernel32,
                                         encode_image, clsid, q),
                    _JPEG_MAX_BYTES, start)
                if chosen is not None:
                    data, quality = chosen
                    _last_quality[size_key] = quality
                    if len(_last_quality) > 16:
                        _last_quality.pop(next(iter(_last_quality)))
                    return data, target_w, target_h, quality
            finally:
                if scaled:
                    gdiplus.GdipDisposeImage(scaled)
            if target_w <= _MIN_SCREENSHOT_WIDTH:
                raise DesktopInputError(
                    "screenshot could not be compressed under the size budget")
            target_w = max(_MIN_SCREENSHOT_WIDTH, int(target_w * 0.85))
    finally:
        if image:
            gdiplus.GdipDisposeImage(image)


def _grab_bitmap(win, region: dict, method: str, hwnd):
    """Capture into a fresh bitmap via one ladder method.

    Returns (mem_dc, bitmap, old_object, screen_dc); caller cleans up.
    """
    user32, gdi32 = win[0], win[1]
    width, height = region["width"], region["height"]
    screen_dc = user32.GetDC(None)
    if not screen_dc:
        raise DesktopInputError("could not get screen device context "
                                "(desktop may be locked)")
    mem_dc = bitmap = old_object = None
    try:
        mem_dc = gdi32.CreateCompatibleDC(screen_dc)
        bitmap = gdi32.CreateCompatibleBitmap(screen_dc, width, height)
        if not mem_dc or not bitmap:
            raise DesktopInputError("could not allocate capture bitmap")
        old_object = gdi32.SelectObject(mem_dc, bitmap)
        if method == "printwindow":
            rect = _RECT()
            if not user32.GetWindowRect(ctypes.c_void_p(hwnd),
                                        ctypes.byref(rect)) \
                    or rect.right - rect.left != width \
                    or rect.bottom - rect.top != height:
                raise DesktopInputError(
                    "PrintWindow needs a window-sized region")
            # PW_RENDERFULLCONTENT = 2 (DWM-composited content)
            if not user32.PrintWindow(ctypes.c_void_p(hwnd), mem_dc, 2):
                raise DesktopInputError("PrintWindow capture failed")
        else:
            rop = 0x00CC0020  # SRCCOPY
            if method == "bitblt_captureblt":
                rop |= 0x40000000  # CAPTUREBLT: include layered windows
            if not gdi32.BitBlt(mem_dc, 0, 0, width, height,
                                screen_dc, region["x"], region["y"], rop):
                err = ctypes.get_last_error()
                raise DesktopInputError(
                    f"screen capture (BitBlt) failed, Win32 error {err}; "
                    "the desktop may be locked")
        return mem_dc, bitmap, old_object, screen_dc
    except BaseException:
        if mem_dc and old_object:
            gdi32.SelectObject(mem_dc, old_object)
        if bitmap:
            gdi32.DeleteObject(bitmap)
        if mem_dc:
            gdi32.DeleteDC(mem_dc)
        user32.ReleaseDC(None, screen_dc)
        raise


def _release_bitmap(win, mem_dc, bitmap, old_object, screen_dc) -> None:
    user32, gdi32 = win[0], win[1]
    if mem_dc and old_object:
        gdi32.SelectObject(mem_dc, old_object)
    if bitmap:
        gdi32.DeleteObject(bitmap)
    if mem_dc:
        gdi32.DeleteDC(mem_dc)
    user32.ReleaseDC(None, screen_dc)


def _capture(win, region: dict, max_width: int, hwnd=None,
             unchanged_since=None) -> dict:
    global _last_frame
    user32, gdi32, gdiplus, ole32, kernel32 = win
    width, height = region["width"], region["height"]
    with _capture_lock:
        started = time.monotonic()
        last_error = None
        for method in _capture_ladder(hwnd):
            try:
                mem_dc, bitmap, old_object, screen_dc = _grab_bitmap(
                    win, region, method, hwnd)
            except DesktopInputError as exc:
                last_error = exc
                continue
            try:
                pixels = _read_pixels(gdi32, mem_dc, bitmap, width, height)
                if _is_black_frame(pixels):
                    last_error = DesktopInputError(
                        "screenshot is black (screen locked, secure "
                        "desktop, or protected content); unlock the VM "
                        "console session and retry",
                        code="SCREENSHOT_BLACK")
                    continue
                capture_ms = round((time.monotonic() - started) * 1000)
                frame_id = _frame_fingerprint(pixels, region)
                if unchanged_since is not None \
                        and frame_id == unchanged_since \
                        and _last_frame is not None \
                        and _last_frame["frame_id"] == frame_id \
                        and _last_frame["region"] == region \
                        and _last_frame["max_width"] == max_width:
                    # No encode, no transfer: the caller already has
                    # this exact frame; scale/size repeat for reference.
                    return {
                        "format": "jpeg", "mime": "image/jpeg",
                        "encoding": "base64", "data": None,
                        "unchanged": True, "frame_id": frame_id,
                        "width": _last_frame["width"],
                        "height": _last_frame["height"],
                        "bytes": 0, "region": dict(region),
                        "scale": _last_frame["scale"],
                        "quality": _last_frame["quality"],
                        "method": method, "capture_ms": capture_ms,
                        "encode_ms": 0,
                    }
                encode_started = time.monotonic()
                jpeg, out_w, out_h, quality = _encode_jpeg_budgeted(
                    gdiplus, ole32, kernel32, bitmap, max_width)
                encode_ms = round(
                    (time.monotonic() - encode_started) * 1000)
                scale = round(out_w / width, 4)
                _last_frame = {
                    "frame_id": frame_id, "region": dict(region),
                    "max_width": max_width, "width": out_w,
                    "height": out_h, "scale": scale, "quality": quality,
                }
                return {
                    "format": "jpeg", "mime": "image/jpeg",
                    "encoding": "base64",
                    "data": base64.b64encode(jpeg).decode("ascii"),
                    "unchanged": False, "frame_id": frame_id,
                    "width": out_w, "height": out_h,
                    "bytes": len(jpeg), "region": dict(region),
                    "scale": scale, "quality": quality,
                    "method": method, "capture_ms": capture_ms,
                    "encode_ms": encode_ms,
                }
            finally:
                _release_bitmap(win, mem_dc, bitmap, old_object, screen_dc)
        raise last_error or DesktopInputError("screen capture failed")



def capture_screenshot(region=None, max_width: int = 1600,
                       unchanged_since=None, hwnd=None) -> dict:
    """Capture the full virtual screen or ``region`` as budgeted JPEG.

    With unchanged_since=<previous frame_id> an identical frame returns
    unchanged=True with data=None and skips encoding entirely.
    """
    region = _validate_region(region)
    max_width = _validate_max_width(max_width)
    unchanged_since = _validate_unchanged_since(unchanged_since)
    hwnd = _validate_hwnd(hwnd)
    win = _load_win()
    user32 = win[0]
    _ensure_dpi_awareness(user32)
    _ensure_interactive_desktop(user32)
    vx, vy, vw, vh = _virtual_screen(user32)
    if region is None:
        region = {"x": vx, "y": vy, "width": vw, "height": vh}
    else:
        _check_inside(region["x"], region["y"], (vx, vy, vw, vh), "region origin")
        _check_inside(region["x"] + region["width"] - 1,
                      region["y"] + region["height"] - 1,
                      (vx, vy, vw, vh), "region corner")
    return _capture(win, region, max_width, hwnd=hwnd,
                    unchanged_since=unchanged_since)


# --------------------------------------------------------------------------
# Execution
# --------------------------------------------------------------------------

def _execute(user32, action: dict, virt) -> None:
    kind = action["type"]
    if kind == "move":
        _move_to(user32, action["x"], action["y"], virt)
    elif kind in ("click", "double_click"):
        _move_to(user32, action["x"], action["y"], virt)
        down, up = _button_events(action["button"])
        _send(user32, [down])
        try:
            time.sleep(0.03)
        finally:
            _send(user32, [up])
        if kind == "double_click":
            time.sleep(0.08)  # well inside the system double-click time
            _send(user32, [down])
            try:
                time.sleep(0.03)
            finally:
                _send(user32, [up])
    elif kind == "drag":
        _move_to(user32, action["x1"], action["y1"], virt)
        down, up = _button_events(action["button"])
        _send(user32, [down])
        try:
            duration = action["duration_ms"]
            steps = max(1, min(60, duration // 16)) if duration else 1
            for step in range(1, steps + 1):
                x = round(action["x1"] + (action["x2"] - action["x1"]) * step / steps)
                y = round(action["y1"] + (action["y2"] - action["y1"]) * step / steps)
                _send(user32, [_move_event(x, y, virt)])
                if duration:
                    time.sleep(duration / steps / 1000)
        finally:
            # Always release the button, at the exact end point.
            try:
                _send(user32, [_move_event(action["x2"], action["y2"], virt)])
            finally:
                _send(user32, [up])
    elif kind == "scroll":
        _move_to(user32, action["x"], action["y"], virt)
        _send(user32, _scroll_events(action["delta_x"], action["delta_y"]))
    elif kind == "type":
        # One character per SendInput, with a short pause between
        # characters: a single batch of KEYEVENTF_UNICODE events
        # corrupts Persian text in Windows 11 Notepad (the first word
        # survives, the rest collapses to one repeated letter).
        # _type_events encodes astral characters as a surrogate pair,
        # so one Python character per batch keeps the pair together.
        text = action["text"]
        for i, ch in enumerate(text):
            _send(user32, _type_events(ch))
            if i + 1 < len(text):
                time.sleep(0.015)
    elif kind == "key":
        _send(user32, _combo_events(action["keys"]))
    elif kind == "wait":
        time.sleep(action["ms"] / 1000)


def _action_points(action: dict) -> list[tuple[int, int]]:
    kind = action["type"]
    if kind in ("move", "click", "double_click", "scroll"):
        return [(action["x"], action["y"])]
    if kind == "drag":
        return [(action["x1"], action["y1"]), (action["x2"], action["y2"])]
    return []


def perform(actions, screenshot: bool = True, region=None,
            max_width: int = 1600, unchanged_since=None) -> dict:
    """Execute ``actions`` on the Windows desktop, then screenshot.

    All coordinates and the region are bounds-checked against the virtual
    screen before anything runs. On a mid-sequence failure the raised
    DesktopInputError.completed counts the actions that already ran
    (including when only the final screenshot fails).
    """
    normalized = validate_actions(actions)
    if type(screenshot) is not bool:
        raise DesktopInputError("screenshot must be a bool")
    region = _validate_region(region)
    max_width = _validate_max_width(max_width)
    unchanged_since = _validate_unchanged_since(unchanged_since)

    win = _load_win()  # raises a clear error off Windows
    user32 = win[0]
    _ensure_dpi_awareness(user32)
    _ensure_interactive_desktop(user32)
    virt = _virtual_screen(user32)
    vx, vy, vw, vh = virt

    for i, action in enumerate(normalized):
        for x, y in _action_points(action):
            try:
                _check_inside(x, y, virt, f"actions[{i}] point")
            except DesktopInputError as exc:
                raise DesktopInputError(str(exc), completed=0) from None
    if region is not None:
        _check_inside(region["x"], region["y"], virt, "region origin")
        _check_inside(region["x"] + region["width"] - 1,
                      region["y"] + region["height"] - 1, virt, "region corner")

    completed = 0
    try:
        for action in normalized:
            _execute(user32, action, virt)
            completed += 1
        shot = None
        if screenshot:
            capture_region = region or {"x": vx, "y": vy, "width": vw, "height": vh}
            shot = _capture(win, capture_region, max_width,
                            unchanged_since=unchanged_since)
    except DesktopInputError as exc:
        exc.completed = completed
        raise

    return {
        "ok": True,
        "actions_performed": completed,
        "screen": {"x": vx, "y": vy, "width": vw, "height": vh},
        "screenshot": shot,
    }
