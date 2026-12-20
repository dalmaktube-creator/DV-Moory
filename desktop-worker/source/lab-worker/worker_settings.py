"""Versioned, owner-controlled Worker settings (desktop speed + screenshot).

The C# Worker popup writes ``desktop-settings.json`` in the state folder
(beside ``settings.json``); this module is the single Python reader.  Every
value is clamped to a safe range, unknown/missing/corrupt data falls back
to the balanced defaults (the previous hard-coded behaviour), and a preset
is only a named bundle of the same fields -- editing any field in the
popup switches the preset to ``custom``.  No secrets live in this file.
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

SETTINGS_VERSION = 1
SETTINGS_FILENAME = "desktop-settings.json"
ENV_PATH = "MOORY_DESKTOP_SETTINGS"

# field -> (default, minimum, maximum) for integer fields.
INT_FIELDS = {
    # Screenshot contract: longest edge (px), JPEG quality ceiling,
    # hard byte budget in KiB enforced inside the Worker.
    "screenshot_max_edge": (1600, 320, 2560),
    "screenshot_quality": (80, 16, 95),
    "screenshot_max_kb": (80, 16, 150),
    # Input speed, all milliseconds unless the name says otherwise.
    "click_hold_ms": (30, 0, 500),          # button down -> up pause
    "double_click_gap_ms": (80, 10, 400),   # between the two clicks
    "step_delay_ms": (0, 0, 2000),          # pause between batch steps
    "type_interval_ms": (15, 0, 200),       # pause between typed chars
    # Drag speed with a clear unit: ms per 100 px travelled.  0 keeps the
    # per-action duration_ms (default 300 ms) exactly as before.
    "drag_ms_per_100px": (0, 0, 2000),
    "drag_default_ms": (300, 0, 5000),      # drag without duration_ms
    # Chunked batch execution inside the Worker (outer cap 256; 0 = 1).
    "chunk_size": (32, 0, 256),
    "chunk_pause_ms": (25, 0, 2000),        # pause between chunks
}
BOOL_FIELDS = {
    # Owner take-back: first physical click/key during a job freezes
    # agent input (desktop_freeze.py).  Default on for safety.
    "freeze_enabled": True,
}
CHOICE_FIELDS = {
    "preset": ("balanced", ("fast", "balanced", "precise", "custom")),
    # fit = shrink quality/edge until under max_kb; fixed = encode at the
    # chosen quality first, max_kb still wins as a hard cap.
    "screenshot_mode": ("fit", ("fit", "fixed")),
}

PRESETS = {
    "fast": {
        "screenshot_max_edge": 1280, "screenshot_quality": 70,
        "screenshot_max_kb": 48, "screenshot_mode": "fit",
        "click_hold_ms": 15, "double_click_gap_ms": 60,
        "step_delay_ms": 0, "type_interval_ms": 8,
        "drag_ms_per_100px": 40, "drag_default_ms": 150,
        "chunk_size": 64, "chunk_pause_ms": 0,
    },
    "balanced": {name: spec[0] for name, spec in INT_FIELDS.items()} | {
        "screenshot_mode": "fit"},
    "precise": {
        "screenshot_max_edge": 1920, "screenshot_quality": 88,
        "screenshot_max_kb": 120, "screenshot_mode": "fit",
        "click_hold_ms": 50, "double_click_gap_ms": 100,
        "step_delay_ms": 20, "type_interval_ms": 25,
        "drag_ms_per_100px": 120, "drag_default_ms": 500,
        "chunk_size": 16, "chunk_pause_ms": 50,
    },
}


def defaults() -> dict:
    out = {name: spec[0] for name, spec in INT_FIELDS.items()}
    out.update({name: spec[0] for name, spec in CHOICE_FIELDS.items()})
    out.update(BOOL_FIELDS)
    out["version"] = SETTINGS_VERSION
    return out


def clamp(raw) -> dict:
    """Normalize any mapping into a complete, in-range settings dict."""
    out = defaults()
    if not isinstance(raw, dict):
        return out
    for name, (_, lo, hi) in INT_FIELDS.items():
        value = raw.get(name)
        if type(value) is int:  # bool is not int here (type check)
            out[name] = max(lo, min(hi, value))
    for name, (_, choices) in CHOICE_FIELDS.items():
        if raw.get(name) in choices:
            out[name] = raw[name]
    for name in BOOL_FIELDS:
        if type(raw.get(name)) is bool:
            out[name] = raw[name]
    return out


def apply_preset(name: str) -> dict:
    """Full settings dict for a named preset (custom = balanced base)."""
    base = defaults()
    if name in PRESETS:
        base.update(PRESETS[name])
        base["preset"] = name
    return clamp(base)


def settings_path(state_dir=None) -> Path | None:
    env = os.environ.get(ENV_PATH)
    if env:
        return Path(env)
    if state_dir:
        return Path(state_dir) / SETTINGS_FILENAME
    return None


def load(state_dir=None) -> dict:
    """Read + clamp the settings file; any problem means defaults."""
    path = settings_path(state_dir)
    if path is None:
        return defaults()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return defaults()
    if isinstance(raw, dict) and raw.get("version") not in (None, SETTINGS_VERSION):
        # Unknown future version: keep only fields we understand, clamped.
        raw = {k: v for k, v in raw.items()
               if k in INT_FIELDS or k in CHOICE_FIELDS or k in BOOL_FIELDS}
    return clamp(raw)


class SettingsStore:
    """Thread-safe current settings with explicit reload (popup save)."""

    def __init__(self, state_dir=None):
        self._state_dir = state_dir
        self._lock = threading.Lock()
        self._current = load(state_dir)

    def get(self) -> dict:
        with self._lock:
            return dict(self._current)

    def reload(self) -> dict:
        fresh = load(self._state_dir)
        with self._lock:
            self._current = fresh
        return dict(fresh)

    def replace(self, raw) -> dict:
        """Adopt an in-memory dict (tests / live preview), clamped."""
        fresh = clamp(raw)
        with self._lock:
            self._current = fresh
        return dict(fresh)
