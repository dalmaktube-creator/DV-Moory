"""Fast desktop contract for the isolated lab worker VM (stages 1-3).

Stage 1: list_windows() and window_state() -- window list plus one window's
UI Automation tree (name / role / bounds / state), a screenshot of that
window (or the whole screen), element tokens bound to a snapshot, a walk
budget and a partial-tree flag when the budget cuts the walk short.

Stage 2: element_action() -- click / type / focus by element token, with a
read-back verification and a clear STALE error when the token's snapshot is
gone, expired, superseded, or the element no longer matches its snapshot
fingerprint. A stale token never acts on a different element.

Stage 3: run_steps() -- at most 256 steps, every step validated before
anything runs, execution stops at the first failure, and one final
observation (window state and/or screenshot) plus a short diff summary is
returned.

Architecture note: the worker EXE is a .NET WinForms shell embedding a
Python payload; all desktop logic lives in this Python layer, so a FlaUI
NuGet reference in the shell would need a new C# bridge to reach it.
Instead UIA is read through the built-in Windows PowerShell
UIAutomationClient assemblies (the Agent-S pc.ps1 pattern): one fixed
script, request JSON on stdin, response JSON on stdout, no new dependency
and no shell text built from caller data. Patterns follow Cua Driver
(window-first observation, snapshot-bound element tokens, walk budget,
run_steps) and FlaUI-MCP / agent-desktop (snapshot refs, STALE refusal).

Element identity across calls: each PowerShell invocation re-walks the same
window in the same deterministic order and verifies the element fingerprint
(role, name, automation id, bounds) before acting, so a reshuffled UI is
refused as STALE instead of clicking whatever moved into that slot.

Security: this module is only reached through the controller-signed
control lane (signature, recipient, expiry and anti-replay are verified in
signed_exec before the handler runs). Typed text is never logged, never
echoed in errors or results, and element values are never returned (only
a value length for type verification, and never for password fields).
Snapshots live only in worker memory, expire after SNAPSHOT_TTL_SECONDS,
and are capped; a new snapshot of a window supersedes the previous one.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time

import desktop_input

__all__ = [
    "FastDesktopError", "StaleTokenError", "list_windows", "window_state",
    "element_action", "run_steps", "validate_steps", "handle",
    "MAX_STEPS", "SNAPSHOT_TTL_SECONDS",
]

MAX_STEPS = 256
MAX_WINDOWS = 100
DEFAULT_MAX_ELEMENTS = 250
MAX_ELEMENTS = 500
DEFAULT_MAX_DEPTH = 12
MAX_DEPTH = 32
SNAPSHOT_TTL_SECONDS = 120
MAX_SNAPSHOTS = 8
MAX_DELAY_MS = 2_000
# With a screenshot in the same result, cap returned elements so the
# whole result stays inside the 262144-byte transport limit.  The cap
# shrinks as the owner screenshot budget grows (see _element_cap).
MAX_ELEMENTS_WITH_SCREENSHOT = 300


def _element_cap(settings) -> int:
    cfg = desktop_input._resolve_settings(settings)
    # ~107k base64 chars at the 80 KiB default -> 300 elements; scale
    # the element allowance down for larger screenshot budgets.
    over = max(0, cfg["screenshot_max_kb"] - 80)
    return max(50, MAX_ELEMENTS_WITH_SCREENSHOT - over * 2)
_TOKEN = re.compile(r"s([0-9a-f]{8}):([0-9]{1,4})\Z")
_ELEMENT_ACTIONS = ("click", "type", "focus")
_OBSERVE_MODES = ("none", "screenshot", "window_state", "both")


class FastDesktopError(ValueError):
    """Invalid request or UIA failure. ``code`` is machine-readable."""

    def __init__(self, message: str, code: str = "FAST_DESKTOP_ERROR"):
        super().__init__(message)
        self.code = code


class StaleTokenError(FastDesktopError):
    def __init__(self, message: str = (
            "STALE: element token is stale or unknown; "
            "call window_state again to refresh")):
        super().__init__(message, code="STALE")


# --------------------------------------------------------------------------
# Snapshot store (worker memory only)
# --------------------------------------------------------------------------

class _SnapshotStore:
    def __init__(self, ttl=SNAPSHOT_TTL_SECONDS, cap=MAX_SNAPSHOTS,
                 clock=time.monotonic):
        self.ttl = ttl
        self.cap = cap
        self.clock = clock
        self.lock = threading.Lock()
        self.counter = 0
        self.by_id: dict[int, dict] = {}

    def mint(self, hwnd, elements, max_elements, max_depth):
        with self.lock:
            self._prune()
            # A fresh snapshot of a window supersedes its previous one:
            # tokens from the older snapshot become STALE.
            for sid in [s for s, v in self.by_id.items()
                        if v["hwnd"] == hwnd]:
                del self.by_id[sid]
            self.counter += 1
            sid = self.counter
            self.by_id[sid] = {
                "hwnd": hwnd, "elements": elements,
                "max_elements": max_elements, "max_depth": max_depth,
                "created": self.clock(),
            }
            while len(self.by_id) > self.cap:
                del self.by_id[min(self.by_id)]
            return sid

    def get(self, sid):
        with self.lock:
            self._prune()
            snap = self.by_id.get(sid)
            return dict(snap) if snap else None

    def invalidate(self, sid):
        with self.lock:
            self.by_id.pop(sid, None)

    def _prune(self):
        now = self.clock()
        for sid in [s for s, v in self.by_id.items()
                    if now - v["created"] > self.ttl]:
            del self.by_id[sid]


_store = _SnapshotStore()


def _token(snapshot_id: int, index: int) -> str:
    return f"s{snapshot_id:08x}:{index}"


def _parse_token(token) -> tuple[int, int]:
    if not isinstance(token, str):
        raise StaleTokenError()
    match = _TOKEN.fullmatch(token.strip())
    if not match:
        raise StaleTokenError(
            "STALE: malformed element token; call window_state again")
    return int(match.group(1), 16), int(match.group(2))


def _fingerprint(element: dict) -> dict:
    return {
        "role": element.get("role", ""),
        "name": element.get("name", ""),
        "automation_id": element.get("automation_id", ""),
        "bounds": element.get("bounds"),
    }


# --------------------------------------------------------------------------
# Validation helpers (pure; run on any platform)
# --------------------------------------------------------------------------

def _check_int(name, value, lo, hi):
    if type(value) is not int or not lo <= value <= hi:
        raise FastDesktopError(f"{name} must be an integer {lo}..{hi}",
                               code="INVALID_REQUEST")
    return value


def _check_bool(name, value):
    if type(value) is not bool:
        raise FastDesktopError(f"{name} must be a bool",
                               code="INVALID_REQUEST")
    return value


def _check_hwnd(value):
    if value is None:
        return None
    if type(value) is not int or not 0 < value < 2 ** 63:
        raise FastDesktopError("hwnd must be a positive integer or null",
                               code="INVALID_REQUEST")
    return value


def _check_text(value):
    # Reuse desktop_input's rules so typed-text limits stay identical and
    # error messages never echo the text.
    try:
        return desktop_input.validate_actions(
            [{"type": "type", "text": value}])[0]["text"]
    except desktop_input.DesktopInputError as exc:
        raise FastDesktopError(str(exc), code="INVALID_REQUEST") from None


def _validate_element_step(index, step):
    kind = step["type"]
    fields = set(step) - {"type"}
    required = {"token"} | ({"text"} if kind == "element_type" else set())
    if fields != required:
        raise FastDesktopError(
            f"steps[{index}]: {kind} needs exactly "
            f"{', '.join(sorted(required))}", code="INVALID_REQUEST")
    _parse_token(step["token"])  # shape only; liveness checked by caller
    out = {"type": kind, "token": step["token"]}
    if kind == "element_type":
        out["text"] = _check_text(step["text"])
    return out


def validate_steps(steps, settings=None) -> list[dict]:
    """Validate every step before anything runs; return normalized copy.

    Coordinate steps reuse desktop_input.validate_actions (same limits,
    typed text never echoed). Element steps carry a snapshot token.
    Total typed text and total wait/drag time are capped across the batch
    exactly as in one desktop_input call.
    """
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS:
        raise FastDesktopError(
            f"steps must hold 1..{MAX_STEPS} items",
            code="INVALID_REQUEST")
    normalized = []
    plain = []  # (index, action) for desktop_input validation
    for i, step in enumerate(steps):
        if not isinstance(step, dict) or not isinstance(step.get("type"), str):
            raise FastDesktopError(f"steps[{i}]: step must be a dict "
                                   "with a string 'type'",
                                   code="INVALID_REQUEST")
        if step["type"] in ("element_click", "element_type", "element_focus"):
            normalized.append(_validate_element_step(i, step))
        else:
            normalized.append(None)  # filled from plain validation below
            plain.append((i, step))
    if plain:
        try:
            checked = desktop_input.validate_actions(
                [action for _, action in plain], settings=settings)
        except desktop_input.DesktopInputError as exc:
            raise FastDesktopError(str(exc),
                                   code="INVALID_REQUEST") from None
        for (i, _), action in zip(plain, checked):
            normalized[i] = action
    total_text = sum(len(s["text"]) for s in normalized
                     if s["type"] in ("type", "element_type"))
    if total_text > desktop_input.MAX_TOTAL_TEXT_CHARS:
        raise FastDesktopError(
            f"total typed text exceeds "
            f"{desktop_input.MAX_TOTAL_TEXT_CHARS} characters",
            code="INVALID_REQUEST")
    return normalized


# --------------------------------------------------------------------------
# PowerShell UIA backend (fixed script; request JSON on stdin)
# --------------------------------------------------------------------------

_PS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$req = [Console]::In.ReadToEnd() | ConvertFrom-Json
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms
Add-Type -Namespace MooryFast -Name Native -MemberDefinition @'
[DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
[DllImport("user32.dll")] public static extern bool IsWindow(IntPtr hWnd);
[DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
[DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
'@
[void][MooryFast.Native]::SetProcessDPIAware()
$A = [System.Windows.Automation.AutomationElement]
$walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
$sw = [Diagnostics.Stopwatch]::StartNew()

function Trunc([string]$s, [int]$n) {
    if ($null -eq $s) { return '' }
    $s = ($s -replace '\s+', ' ').Trim()
    if ($s.Length -gt $n) { return $s.Substring(0, $n) }
    return $s
}
function BoundsObj($rect) {
    if ($null -eq $rect -or $rect.IsEmpty -or $rect.Width -le 0 -or $rect.Height -le 0) { return $null }
    return @{ x = [int][Math]::Round($rect.X); y = [int][Math]::Round($rect.Y)
              width = [int][Math]::Round($rect.Width); height = [int][Math]::Round($rect.Height) }
}
function PatternNames($el) {
    $names = @()
    try {
        foreach ($p in $el.GetSupportedPatterns()) {
            $names += ($p.ProgrammaticName -replace 'PatternIdentifiers\.Pattern$', '' -replace '^.*\.', '')
        }
    } catch { }
    return $names
}
function TryPattern($el, $pattern) { try { return $el.GetCurrentPattern($pattern) } catch { return $null } }
function Describe($el, [int]$index, [int]$depth) {
    $c = $el.Current
    $state = @{ enabled = [bool]$c.IsEnabled; offscreen = [bool]$c.IsOffscreen
                focused = [bool]$c.HasKeyboardFocus; password = [bool]$c.IsPassword }
    $toggle = TryPattern $el ([System.Windows.Automation.TogglePattern]::Pattern)
    if ($null -ne $toggle) { $state['toggle'] = [string]$toggle.Current.ToggleState }
    $expand = TryPattern $el ([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
    if ($null -ne $expand) { $state['expand'] = [string]$expand.Current.ExpandCollapseState }
    $sel = TryPattern $el ([System.Windows.Automation.SelectionItemPattern]::Pattern)
    if ($null -ne $sel) { $state['selected'] = [bool]$sel.Current.IsSelected }
    if (-not $c.IsPassword) {
        $val = TryPattern $el ([System.Windows.Automation.ValuePattern]::Pattern)
        if ($null -ne $val -and $null -ne $val.Current.Value) {
            $state['value_length'] = $val.Current.Value.Length
            $state['value_readonly'] = [bool]$val.Current.IsReadOnly
        }
    }
    return @{ index = $index; depth = $depth
              role = ($c.ControlType.ProgrammaticName -replace '^ControlType\.', '')
              name = (Trunc $c.Name 120); automation_id = (Trunc $c.AutomationId 80)
              class_name = (Trunc $c.ClassName 80); bounds = (BoundsObj $c.BoundingRectangle)
              patterns = @(PatternNames $el); state = $state }
}
function Walk($root, [int]$maxElements, [int]$maxDepth, [int]$deadlineMs) {
    $elements = New-Object System.Collections.Generic.List[object]
    $handles = New-Object System.Collections.Generic.List[object]
    $partial = $false; $reason = ''
    $stack = New-Object System.Collections.Stack
    $stack.Push(@($root, 0))
    while ($stack.Count -gt 0) {
        if ($elements.Count -ge $maxElements) { $partial = $true; $reason = 'budget'; break }
        if ($sw.ElapsedMilliseconds -gt $deadlineMs) { $partial = $true; $reason = 'deadline'; break }
        $item = $stack.Pop(); $el = $item[0]; $depth = [int]$item[1]
        try { $desc = Describe $el $elements.Count $depth } catch { continue }
        $elements.Add($desc); $handles.Add($el)
        if ($depth -ge $maxDepth) {
            try { if ($null -ne $walker.GetFirstChild($el)) { $partial = $true; $reason = 'depth' } } catch { }
            continue
        }
        $children = New-Object System.Collections.ArrayList
        try { $child = $walker.GetFirstChild($el) } catch { $child = $null }
        while ($null -ne $child) {
            [void]$children.Add($child)
            try { $child = $walker.GetNextSibling($child) } catch { $child = $null }
        }
        for ($i = $children.Count - 1; $i -ge 0; $i--) { $stack.Push(@($children[$i], ($depth + 1))) }
    }
    return @{ elements = $elements; handles = $handles; partial = $partial; reason = $reason }
}
function WindowInfo($el) {
    $c = $el.Current; $hwnd = [int64]$c.NativeWindowHandle
    return @{ hwnd = $hwnd; title = (Trunc $c.Name 200); class_name = (Trunc $c.ClassName 80)
              pid = [int]$c.ProcessId; bounds = (BoundsObj $c.BoundingRectangle)
              enabled = [bool]$c.IsEnabled; offscreen = [bool]$c.IsOffscreen
              minimized = [bool][MooryFast.Native]::IsIconic([IntPtr]$hwnd)
              visible = [bool][MooryFast.Native]::IsWindowVisible([IntPtr]$hwnd)
              foreground = ($hwnd -eq [int64][MooryFast.Native]::GetForegroundWindow()) }
}
function ScreenObj {
    $s = [System.Windows.Forms.SystemInformation]::VirtualScreen
    return @{ x = $s.X; y = $s.Y; width = $s.Width; height = $s.Height }
}
function Emit($obj) { [Console]::Out.Write(($obj | ConvertTo-Json -Depth 8 -Compress)) }

try {
    switch ([string]$req.op) {
        'list_windows' {
            $windows = @()
            try { $child = $walker.GetFirstChild($A::RootElement) } catch { $child = $null }
            while ($null -ne $child -and $windows.Count -lt [int]$req.limit) {
                try {
                    if ($child.Current.NativeWindowHandle -ne 0) { $windows += WindowInfo $child }
                } catch { }
                try { $child = $walker.GetNextSibling($child) } catch { $child = $null }
            }
            Emit @{ ok = $true; windows = @($windows); screen = (ScreenObj)
                    foreground_hwnd = [int64][MooryFast.Native]::GetForegroundWindow() }
        }
        'window_state' {
            $hwnd = [int64]$req.hwnd
            if ($hwnd -eq 0) { $hwnd = [int64][MooryFast.Native]::GetForegroundWindow() }
            if ($hwnd -eq 0 -or -not [MooryFast.Native]::IsWindow([IntPtr]$hwnd)) {
                Emit @{ ok = $false; error_code = 'NO_WINDOW' }; break
            }
            $root = $A::FromHandle([IntPtr]$hwnd)
            if ($null -eq $root) { Emit @{ ok = $false; error_code = 'NO_WINDOW' }; break }
            $walk = Walk $root ([int]$req.max_elements) ([int]$req.max_depth) ([int]$req.deadline_ms)
            Emit @{ ok = $true; window = (WindowInfo $root); screen = (ScreenObj)
                    elements = @($walk.elements); partial = [bool]$walk.partial
                    partial_reason = [string]$walk.reason }
        }
        'element_action' {
            $hwnd = [int64]$req.hwnd
            if ($hwnd -eq 0 -or -not [MooryFast.Native]::IsWindow([IntPtr]$hwnd)) {
                Emit @{ ok = $false; error_code = 'STALE' }; break
            }
            $root = $A::FromHandle([IntPtr]$hwnd)
            if ($null -eq $root) { Emit @{ ok = $false; error_code = 'STALE' }; break }
            $walk = Walk $root ([int]$req.max_elements) ([int]$req.max_depth) ([int]$req.deadline_ms)
            $index = [int]$req.index
            if ($index -lt 0 -or $index -ge $walk.elements.Count) {
                Emit @{ ok = $false; error_code = 'STALE' }; break
            }
            $before = $walk.elements[$index]; $el = $walk.handles[$index]
            $exp = $req.expected
            $boundsMatch = ($null -eq $exp.bounds -and $null -eq $before.bounds) -or
                ($null -ne $exp.bounds -and $null -ne $before.bounds -and
                 [int]$exp.bounds.x -eq $before.bounds.x -and [int]$exp.bounds.y -eq $before.bounds.y -and
                 [int]$exp.bounds.width -eq $before.bounds.width -and [int]$exp.bounds.height -eq $before.bounds.height)
            if ($before.role -ne [string]$exp.role -or $before.name -ne [string]$exp.name -or
                $before.automation_id -ne [string]$exp.automation_id -or -not $boundsMatch) {
                Emit @{ ok = $false; error_code = 'STALE' }; break
            }
            $center = $null
            if ($null -ne $before.bounds) {
                $center = @{ x = [int]($before.bounds.x + $before.bounds.width / 2)
                             y = [int]($before.bounds.y + $before.bounds.height / 2) }
            }
            $method = ''; $done = $false
            if ($req.action -eq 'click') {
                $invoke = TryPattern $el ([System.Windows.Automation.InvokePattern]::Pattern)
                $toggle = TryPattern $el ([System.Windows.Automation.TogglePattern]::Pattern)
                $sel = TryPattern $el ([System.Windows.Automation.SelectionItemPattern]::Pattern)
                $expand = TryPattern $el ([System.Windows.Automation.ExpandCollapsePattern]::Pattern)
                try {
                    if ($null -ne $invoke) { $invoke.Invoke(); $method = 'invoke'; $done = $true }
                    elseif ($null -ne $toggle) { $toggle.Toggle(); $method = 'toggle'; $done = $true }
                    elseif ($null -ne $sel) { $sel.Select(); $method = 'select'; $done = $true }
                    elseif ($null -ne $expand) {
                        if ($expand.Current.ExpandCollapseState -eq 'Collapsed') { $expand.Expand() } else { $expand.Collapse() }
                        $method = 'expand_collapse'; $done = $true
                    }
                } catch { $done = $false; $method = '' }
                if (-not $done) { $method = 'pointer_needed' }
            } elseif ($req.action -eq 'focus') {
                try { $el.SetFocus(); $method = 'set_focus'; $done = $true }
                catch { $method = 'pointer_needed' }
            } elseif ($req.action -eq 'type') {
                $text = [string]$req.text
                $val = TryPattern $el ([System.Windows.Automation.ValuePattern]::Pattern)
                if ($null -ne $val -and -not $val.Current.IsReadOnly -and
                    -not $el.Current.IsPassword -and $text -notmatch "`n") {
                    try { $val.SetValue($text); $method = 'value'; $done = $true } catch { $done = $false }
                }
                if (-not $done) {
                    try { $el.SetFocus() } catch { }
                    $method = 'keyboard_needed'
                }
            }
            Start-Sleep -Milliseconds 80
            $after = $null
            try { $after = Describe $el $index ([int]$before.depth) } catch { $after = $null }
            Emit @{ ok = $true; method = $method; done = [bool]$done; center = $center
                    focused = [bool]$(try { $el.Current.HasKeyboardFocus } catch { $false })
                    before = $before; after = $after; window = (WindowInfo $root); screen = (ScreenObj) }
        }
        default { Emit @{ ok = $false; error_code = 'INVALID_REQUEST' } }
    }
} catch {
    Emit @{ ok = $false; error_code = 'UIA_ERROR'; error_type = $_.Exception.GetType().Name }
}
"""


def _powershell_path() -> str:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    return os.path.join(root, "System32", "WindowsPowerShell", "v1.0",
                        "powershell.exe")


def _run_ps(request: dict, timeout: float) -> dict:
    """Run the fixed UIA script. Injectable in tests via ``_backend``."""
    if sys.platform != "win32":
        raise FastDesktopError(
            "window state / element actions require Windows; "
            f"this process is running on {sys.platform!r}",
            code="NOT_WINDOWS")
    env = dict(os.environ)
    env["MOORY_UIA_SCRIPT"] = _PS_SCRIPT
    try:
        proc = subprocess.run(
            [_powershell_path(), "-NoProfile", "-NonInteractive",
             "-Command", "Invoke-Expression $env:MOORY_UIA_SCRIPT"],
            input=json.dumps(request, ensure_ascii=False).encode("utf-8"),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=max(1.0, timeout), env=env,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        raise FastDesktopError("UI Automation read timed out",
                               code="UIA_TIMEOUT") from None
    except OSError as exc:
        raise FastDesktopError(
            f"could not start PowerShell UIA helper ({type(exc).__name__})",
            code="UIA_ERROR") from None
    try:
        result = json.loads(proc.stdout.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        detail = proc.stderr.decode("utf-8", "replace").strip()[:300]
        raise FastDesktopError(
            "PowerShell UIA helper returned no JSON"
            + (f": {detail}" if detail else ""), code="UIA_ERROR") from None
    if not isinstance(result, dict):
        raise FastDesktopError("PowerShell UIA helper returned invalid data",
                               code="UIA_ERROR")
    return result


_backend = _run_ps  # tests replace this with a fake UIA backend


def _call(request: dict, deadline: float) -> dict:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise FastDesktopError("deadline exceeded before UIA call",
                               code="DEADLINE")
    result = _backend(request, remaining)
    if result.get("ok") is not True:
        code = result.get("error_code", "UIA_ERROR")
        if code == "STALE":
            raise StaleTokenError()
        if code == "NO_WINDOW":
            raise FastDesktopError(
                "NO_WINDOW: no such window (or no foreground window); "
                "call list_windows first", code="NO_WINDOW")
        raise FastDesktopError(
            f"UI Automation failed ({code}"
            + (f", {result['error_type']}" if result.get("error_type")
               else "") + ")", code=code)
    return result


def _clip_region(bounds, screen):
    if not bounds or not screen:
        return None
    x1 = max(bounds["x"], screen["x"])
    y1 = max(bounds["y"], screen["y"])
    x2 = min(bounds["x"] + bounds["width"], screen["x"] + screen["width"])
    y2 = min(bounds["y"] + bounds["height"],
             screen["y"] + screen["height"])
    if x2 - x1 < 1 or y2 - y1 < 1:
        return None
    return {"x": x1, "y": y1, "width": x2 - x1, "height": y2 - y1}


def _screenshot(region, max_width, hwnd=None, unchanged_since=None,
                settings=None):
    """Best-effort screenshot; returns (shot_or_None, reason_or_None).

    The shot carries frame_id/scale/quality/method; with
    unchanged_since an identical frame returns unchanged=True and no
    image data.  A black frame surfaces as screenshot_error with the
    SCREENSHOT_BLACK code instead of a useless picture.
    """
    try:
        return desktop_input.capture_screenshot(
            region=region, max_width=max_width, hwnd=hwnd,
            unchanged_since=unchanged_since, settings=settings), None
    except Exception as exc:  # screenshot must not sink the observation
        return None, f"{type(exc).__name__}: {str(exc)[:160]}"


# --------------------------------------------------------------------------
# Stage 1: window list + window state
# --------------------------------------------------------------------------

def list_windows(limit: int = 50, timeout: float = 15) -> dict:
    limit = _check_int("limit", limit, 1, MAX_WINDOWS)
    started = time.monotonic()
    result = _call({"op": "list_windows", "limit": limit},
                   started + timeout)
    windows = result.get("windows") or []
    if isinstance(windows, dict):  # PowerShell single-item array collapse
        windows = [windows]
    return {
        "ok": True, "windows": windows, "count": len(windows),
        "foreground_hwnd": result.get("foreground_hwnd"),
        "screen": result.get("screen"),
        "elapsed_ms": round((time.monotonic() - started) * 1000),
    }


def _window_state_raw(hwnd, max_elements, max_depth, deadline):
    return _call({
        "op": "window_state", "hwnd": hwnd or 0,
        "max_elements": max_elements, "max_depth": max_depth,
        "deadline_ms": max(200, int((deadline - time.monotonic()) * 1000)),
    }, deadline)


def window_state(hwnd=None, max_elements: int = DEFAULT_MAX_ELEMENTS,
                 max_depth: int = DEFAULT_MAX_DEPTH, screenshot: bool = True,
                 max_width: int = 0, timeout: float = 20,
                 _mint: bool = True, unchanged_since=None,
                 settings=None) -> dict:
    hwnd = _check_hwnd(hwnd)
    max_elements = _check_int("max_elements", max_elements, 1, MAX_ELEMENTS)
    max_depth = _check_int("max_depth", max_depth, 0, MAX_DEPTH)
    screenshot = _check_bool("screenshot", screenshot)
    max_width = desktop_input._validate_max_width(max_width)
    started = time.monotonic()
    raw = _window_state_raw(hwnd, max_elements, max_depth,
                            started + timeout)
    window = raw["window"]
    elements = raw.get("elements") or []
    if isinstance(elements, dict):
        elements = [elements]
    for element in elements:
        if isinstance(element.get("patterns"), str):
            element["patterns"] = [element["patterns"]]
        elif not isinstance(element.get("patterns"), list):
            element["patterns"] = []
    partial = bool(raw.get("partial"))
    partial_reason = raw.get("partial_reason") or None
    cap = _element_cap(settings)
    if screenshot and len(elements) > cap:
        elements = elements[:cap]
        partial, partial_reason = True, "result_budget"
    snapshot_id = None
    if _mint:
        snapshot_id = _store.mint(window["hwnd"], elements, max_elements,
                                  max_depth)
        for element in elements:
            element["token"] = _token(snapshot_id, element["index"])
    shot, shot_error = None, None
    if screenshot:
        region = _clip_region(window.get("bounds"), raw.get("screen"))
        if region is None or window.get("minimized"):
            shot_error = "window is minimized or outside the screen"
        else:
            shot, shot_error = _screenshot(
                region, max_width, hwnd=window.get("hwnd"),
                unchanged_since=unchanged_since, settings=settings)
    return {
        "ok": True, "window": window, "screen": raw.get("screen"),
        "snapshot_id": (f"s{snapshot_id:08x}" if snapshot_id else None),
        "elements": elements, "element_count": len(elements),
        "partial": partial, "partial_reason": partial_reason,
        "screenshot": shot, "screenshot_error": shot_error,
        "elapsed_ms": round((time.monotonic() - started) * 1000),
    }


# --------------------------------------------------------------------------
# Stage 2: element action by token
# --------------------------------------------------------------------------

def _resolve_token(token):
    snapshot_id, index = _parse_token(token)
    snap = _store.get(snapshot_id)
    if snap is None:
        raise StaleTokenError()
    elements = snap["elements"]
    if index >= len(elements):
        raise StaleTokenError()
    return snapshot_id, index, snap, elements[index]


def _reread_element(snap, index, deadline):
    try:
        raw = _window_state_raw(snap["hwnd"], snap["max_elements"],
                                snap["max_depth"], deadline)
    except FastDesktopError:
        return None
    elements = raw.get("elements") or []
    if isinstance(elements, dict):
        elements = [elements]
    if index >= len(elements):
        return None
    found = elements[index]
    if _fingerprint(found) != _fingerprint(snap["elements"][index]):
        return None  # reshuffled/gone: observable change
    return found


def element_action(token, action: str, text: str = "",
                   screenshot: bool = False, max_width: int = 0,
                   timeout: float = 20, _invalidate: bool = True,
                   unchanged_since=None, settings=None) -> dict:
    if action not in _ELEMENT_ACTIONS:
        raise FastDesktopError(
            f"action must be one of {', '.join(_ELEMENT_ACTIONS)}",
            code="INVALID_REQUEST")
    if action == "type":
        text = _check_text(text)
    elif text:
        raise FastDesktopError("text is only allowed for action 'type'",
                               code="INVALID_REQUEST")
    screenshot = _check_bool("screenshot", screenshot)
    max_width = desktop_input._validate_max_width(max_width)
    try:
        import desktop_freeze
        if desktop_freeze.controller.frozen:
            raise FastDesktopError(
                "FROZEN: owner took control of the VM; "
                "input paused until resume", code="FROZEN")
    except ImportError:
        pass
    snapshot_id, index, snap, element = _resolve_token(token)
    started = time.monotonic()
    deadline = started + timeout
    raw = _call({
        "op": "element_action", "hwnd": snap["hwnd"], "index": index,
        "max_elements": snap["max_elements"],
        "max_depth": snap["max_depth"],
        "deadline_ms": max(200, int(timeout * 1000)),
        "expected": _fingerprint(element), "action": action,
        "text": text if action == "type" else "",
    }, deadline)
    method = raw.get("method", "")
    center = raw.get("center")
    if method in ("pointer_needed", "keyboard_needed"):
        if not center:
            raise FastDesktopError(
                "element has no on-screen position to act on",
                code="NO_POSITION")
        if method == "pointer_needed" and action == "click":
            desktop_input.perform(
                [{"type": "click", "x": center["x"], "y": center["y"]}],
                screenshot=False, settings=settings)
            method = "pointer"
        elif method == "pointer_needed" and action == "focus":
            desktop_input.perform(
                [{"type": "click", "x": center["x"], "y": center["y"]}],
                screenshot=False, settings=settings)
            method = "pointer_focus"
        elif method == "keyboard_needed":
            # Replace semantics, same as the ValuePattern path: select all,
            # then type with the proven Unicode SendInput path. If UIA
            # focus did not land, click the element first so the text
            # cannot go to whatever window happens to be focused.
            actions = []
            if not raw.get("focused"):
                actions.append({"type": "click", "x": center["x"],
                                "y": center["y"]})
            actions += [{"type": "key", "keys": ["ctrl", "a"]},
                        {"type": "type", "text": text}]
            desktop_input.perform(actions, screenshot=False, settings=settings)
            method = "keyboard"
    time.sleep(0.05)
    after = raw.get("after")
    if method in ("pointer", "pointer_focus", "keyboard"):
        # The PowerShell read-back predates the pointer/keyboard fallback;
        # re-walk the window so verification reflects the real end state.
        after = _reread_element(snap, index, deadline)
    before = raw.get("before") or element
    verification = _verify(action, method, before, after, text)
    if _invalidate:
        # Acting on an element may reshape the UI; the snapshot that
        # named it is spent. Call window_state for fresh tokens.
        _store.invalidate(snapshot_id)
    shot, shot_error = None, None
    if screenshot:
        region = _clip_region((raw.get("window") or {}).get("bounds"),
                              raw.get("screen"))
        if region is None:
            shot_error = "window is outside the screen"
        else:
            shot, shot_error = _screenshot(
                region, max_width, hwnd=snap["hwnd"],
                unchanged_since=unchanged_since, settings=settings)
    return {
        "ok": True, "action": action, "method": method,
        "token": token, "element": _public_element(element),
        "verification": verification,
        "screenshot": shot, "screenshot_error": shot_error,
        "elapsed_ms": round((time.monotonic() - started) * 1000),
    }


def _public_element(element):
    return {k: element.get(k) for k in
            ("index", "depth", "role", "name", "automation_id", "bounds",
             "patterns", "state")}


def _verify(action, method, before, after, text):
    """Read-back verification summary; never includes typed text."""
    if after is None:
        # The element itself is gone after acting (dialog closed, page
        # changed): that is observable proof the action landed.
        return {"checked": True, "changed": True,
                "detail": "element no longer present after action"}
    changed = (
        (before.get("state") or {}) != (after.get("state") or {})
        or before.get("name") != after.get("name")
        or before.get("bounds") != after.get("bounds"))
    detail = "state re-read after action"
    if action == "focus":
        focused = bool((after.get("state") or {}).get("focused"))
        return {"checked": True, "changed": changed, "focused": focused,
                "detail": "keyboard focus re-read after action"}
    if action == "type" and method in ("value", "keyboard"):
        length = (after.get("state") or {}).get("value_length")
        return {"checked": True, "changed": changed,
                "value_length_matches": length == len(text),
                "detail": "value length re-read after action"}
    return {"checked": True, "changed": changed, "detail": detail}


# --------------------------------------------------------------------------
# Stage 3: run_steps batch
# --------------------------------------------------------------------------

def _diff_summary(before_elements, after_elements):
    def key(el):
        bounds = el.get("bounds") or {}
        return (el.get("role", ""), el.get("name", ""),
                el.get("automation_id", ""),
                bounds.get("x"), bounds.get("y"),
                bounds.get("width"), bounds.get("height"))

    def label(el):
        name = el.get("name") or el.get("automation_id") or ""
        return f"{el.get('role', '?')} {name}".strip()[:80]

    before = {}
    for el in before_elements or []:
        before.setdefault(key(el), []).append(el)
    added, removed = [], []
    for el in after_elements or []:
        bucket = before.get(key(el))
        if bucket:
            bucket.pop()
        else:
            added.append(label(el))
    for bucket in before.values():
        removed.extend(label(el) for el in bucket)
    return {
        "added_count": len(added), "removed_count": len(removed),
        "added": added[:20], "removed": removed[:20],
        "before_count": len(before_elements or []),
        "after_count": len(after_elements or []),
    }


def run_steps(steps, observe: str = "both", hwnd=None,
              max_elements: int = DEFAULT_MAX_ELEMENTS,
              max_depth: int = DEFAULT_MAX_DEPTH, max_width: int = 0,
              delay_ms: int = 0, timeout: float = 50,
              unchanged_since=None, settings=None,
              cancel_event=None) -> dict:
    """Run at most 256 steps, chunked inside the Worker.

    Consecutive plain steps execute as one chunk of ``chunk_size``
    (0..256, default 32; 0 behaves as 1) via a single
    desktop_input.perform call, with
    ``chunk_pause_ms`` between chunks and a cancellation/deadline check
    before every chunk -- a large batch is split by chunk_size, never
    one uninterruptible block.  Every step gets a numbered result;
    execution stops at the first failure and the partial report says
    exactly how far it got.  A failing final observation/screenshot is
    reported separately and never flips successful steps to failed.
    """
    if observe not in _OBSERVE_MODES:
        raise FastDesktopError(
            f"observe must be one of {', '.join(_OBSERVE_MODES)}",
            code="INVALID_REQUEST")
    cfg = desktop_input._resolve_settings(settings)
    hwnd = _check_hwnd(hwnd)
    max_elements = _check_int("max_elements", max_elements, 1, MAX_ELEMENTS)
    max_depth = _check_int("max_depth", max_depth, 0, MAX_DEPTH)
    delay_ms = _check_int("delay_ms", delay_ms, 0, MAX_DELAY_MS)
    # Request delay and owner step delay: the larger pause wins, so the
    # popup setting always has an effect and a caller can only slow down.
    step_delay = max(delay_ms, cfg["step_delay_ms"])
    max_width = desktop_input._validate_max_width(max_width)
    normalized = validate_steps(steps, settings=cfg)
    token_snapshots = set()
    for step in normalized:
        if step["type"].startswith("element_"):
            snapshot_id, _, snap, _ = _resolve_token(step["token"])
            token_snapshots.add(snapshot_id)
            if hwnd is None:
                hwnd = snap["hwnd"]
    started = time.monotonic()
    deadline = started + timeout
    baseline = None
    if observe in ("window_state", "both"):
        try:
            baseline = window_state(
                hwnd=hwnd, max_elements=max_elements, max_depth=max_depth,
                screenshot=False, timeout=max(1.0, deadline - time.monotonic()),
                _mint=False, settings=cfg)["elements"]
        except FastDesktopError:
            baseline = None
    results = []
    failed_step = None
    chunks_run = 0
    i = 0
    while i < len(normalized) and failed_step is None:
        if cancel_event is not None and cancel_event.is_set():
            failed_step = i
            results.append({"index": i, "type": normalized[i]["type"],
                            "ok": False, "error_code": "CANCELLED",
                            "error": "cancelled before chunk"})
            break
        if time.monotonic() >= deadline:
            failed_step = i
            results.append({"index": i, "type": normalized[i]["type"],
                            "ok": False, "error_code": "DEADLINE",
                            "error": "batch deadline exceeded"})
            break
        if chunks_run and cfg["chunk_pause_ms"]:
            time.sleep(cfg["chunk_pause_ms"] / 1000)
        step = normalized[i]
        if step["type"].startswith("element_"):
            step_started = time.monotonic()
            try:
                outcome = element_action(
                    step["token"], step["type"].removeprefix("element_"),
                    text=step.get("text", ""), screenshot=False,
                    max_width=max_width,
                    timeout=max(1.0, deadline - time.monotonic()),
                    _invalidate=False, settings=cfg)
                results.append({
                    "index": i, "type": step["type"], "ok": True,
                    "elapsed_ms": round((time.monotonic() - step_started) * 1000),
                    "method": outcome["method"],
                    "verification": outcome["verification"]})
                i += 1
            except Exception as exc:
                failed_step = i
                results.append({
                    "index": i, "type": step["type"], "ok": False,
                    "elapsed_ms": round((time.monotonic() - step_started) * 1000),
                    "error_code": getattr(exc, "code", type(exc).__name__),
                    "error": str(exc)[:240]})
            chunks_run += 1
            continue
        # Plain chunk: consecutive non-element steps, one perform call.
        j = i
        chunk_size = max(1, min(MAX_STEPS, cfg["chunk_size"]))
        while (j < len(normalized) and j - i < chunk_size
               and not normalized[j]["type"].startswith("element_")):
            j += 1
        chunk_started = time.monotonic()
        try:
            desktop_input.perform(
                normalized[i:j], screenshot=False, settings=cfg,
                cancel_event=cancel_event, step_delay_ms=step_delay)
            elapsed = round((time.monotonic() - chunk_started) * 1000)
            for k in range(i, j):
                results.append({"index": k, "type": normalized[k]["type"],
                                "ok": True, "chunk": chunks_run,
                                "elapsed_ms": elapsed if k == i else 0})
            i = j
        except Exception as exc:
            done = getattr(exc, "completed", 0) or 0
            done = max(0, min(done, j - i))
            elapsed = round((time.monotonic() - chunk_started) * 1000)
            for k in range(i, i + done):
                results.append({"index": k, "type": normalized[k]["type"],
                                "ok": True, "chunk": chunks_run,
                                "elapsed_ms": elapsed if k == i else 0})
            failed_step = i + done
            if failed_step < len(normalized):
                results.append({
                    "index": failed_step,
                    "type": normalized[failed_step]["type"], "ok": False,
                    "chunk": chunks_run, "elapsed_ms": elapsed,
                    "error_code": getattr(exc, "code", type(exc).__name__),
                    "error": str(exc)[:240]})
            i = failed_step
        chunks_run += 1
    for snapshot_id in token_snapshots:
        _store.invalidate(snapshot_id)
    observation = None
    observation_error = None
    diff = None
    if observe != "none":
        observation = {}
        if observe in ("window_state", "both"):
            try:
                state = window_state(
                    hwnd=hwnd, max_elements=max_elements,
                    max_depth=max_depth,
                    screenshot=(observe == "both"), max_width=max_width,
                    timeout=max(1.0, deadline - time.monotonic()),
                    unchanged_since=unchanged_since, settings=cfg)
                observation["window_state"] = state
                if state.get("screenshot_error"):
                    observation_error = state["screenshot_error"]
                if baseline is not None:
                    diff = _diff_summary(baseline, state["elements"])
            except FastDesktopError as exc:
                observation["window_state_error"] = (
                    f"{exc.code}: {str(exc)[:200]}")
                observation_error = observation["window_state_error"]
        if observe == "screenshot":
            shot, shot_error = _screenshot(
                None, max_width, unchanged_since=unchanged_since,
                settings=cfg)
            observation["screenshot"] = shot
            observation["screenshot_error"] = shot_error
            observation_error = shot_error
    return {
        "ok": failed_step is None,
        "steps_total": len(normalized),
        "steps_completed": sum(1 for r in results if r["ok"]),
        "failed_step": failed_step,
        "partial": failed_step is not None,
        "chunks": chunks_run,
        "chunk_size": cfg["chunk_size"],
        "results": results,
        "observation": observation,
        "observation_ok": observation_error is None,
        "observation_error": observation_error,
        "diff": diff,
        "elapsed_ms": round((time.monotonic() - started) * 1000),
    }


# --------------------------------------------------------------------------
# Signed-payload dispatch (called by desktop_agent's control handler)
# --------------------------------------------------------------------------

def handle(obj: dict, settings=None, cancel_event=None) -> dict:
    """Dispatch one verified signed fast-desktop request.

    ``obj`` is the already signature/recipient/expiry/anti-replay checked
    payload from signed_exec.validate; shape was validated there too.
    """
    kind = obj["kind"]
    timeout = float(obj.get("timeout") or 30)
    if kind == "list_windows":
        return list_windows(limit=obj["limit"], timeout=timeout)
    if kind == "window_state":
        return window_state(
            hwnd=obj["hwnd"], max_elements=obj["max_elements"],
            max_depth=obj["max_depth"], screenshot=obj["screenshot"],
            max_width=obj["max_width"], timeout=timeout,
            unchanged_since=obj.get("unchanged_since"), settings=settings)
    if kind == "element_action":
        return element_action(
            obj["token"], obj["action"], text=obj["text"],
            screenshot=obj["screenshot"], max_width=obj["max_width"],
            timeout=timeout, unchanged_since=obj.get("unchanged_since"),
            settings=settings)
    if kind == "run_steps":
        return run_steps(
            obj["steps"], observe=obj["observe"], hwnd=obj["hwnd"],
            max_elements=obj["max_elements"], max_depth=obj["max_depth"],
            max_width=obj["max_width"], delay_ms=obj["delay_ms"],
            timeout=timeout, unchanged_since=obj.get("unchanged_since"),
            settings=settings, cancel_event=cancel_event)
    raise FastDesktopError(f"unknown fast desktop kind {kind!r}",
                           code="INVALID_REQUEST")
