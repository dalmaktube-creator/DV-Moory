"""Owner take-back (Freeze) for the Moory Desktop worker.

While a mouse/keyboard/UI-control job is running, the owner's first
physical mouse move, click or key press inside the VM freezes agent
input: that first event is
swallowed and any held mouse button is released immediately, so an
in-progress drag stroke ends instead of following the owner's cursor
to wherever it entered the VM window, so it cannot damage whatever
the agent was doing (the incident that
created this feature was a stray rectangle dropped on a painting), the
running batch stops at the next safe point between actions, and later
input jobs fail with a clear ``FROZEN`` error until the owner resumes
from the Worker window or with the physical Ctrl+Alt+F shortcut.
Screenshot / status reads stay available while frozen.

Physical vs synthetic input is distinguished with the Windows injected
flags on low-level hooks: ``LLMHF_INJECTED`` (WH_MOUSE_LL) and
``LLKHF_INJECTED`` (WH_KEYBOARD_LL).  The Worker's own SendInput events
carry the flag; input arriving through the VM console should not.
That last assumption is only proven by live owner input in the VM.

Hook callbacks do the minimum possible work (classify, flip state,
queue a notification) because Windows silently removes low-level hooks
whose callbacks exceed the hook timeout.  All logging/UI work happens
on a notifier thread outside the callback.
"""
from __future__ import annotations

import contextlib
import os
import queue
import threading

__all__ = ["FrozenError", "FreezeController", "controller",
           "is_injected_mouse", "is_injected_key",
           "control_job_needs_freeze", "freeze_scope"]

# Win32 message / flag constants (also used by the pure-logic tests).
WM_KEYDOWN = 0x0100
WM_KEYUP = 0x0101
WM_SYSKEYDOWN = 0x0104
WM_SYSKEYUP = 0x0105
WM_MOUSEMOVE = 0x0200
WM_MOUSEWHEEL = 0x020A
# Physical-move jitter guard: owner moves within this many pixels of
# the Worker's last known cursor position are swallowed (the cursor
# must not jump mid-drag) but do not freeze; real entry movement is
# far larger and freezes on the first such move.
MOVE_THRESHOLD_PX = 4
WM_MOUSEHWHEEL = 0x020E
_MOUSE_DOWN = frozenset({0x0201, 0x0204, 0x0207, 0x020B})  # L/R/M/X down
LLMHF_INJECTED = 0x00000001
LLMHF_LOWER_IL_INJECTED = 0x00000002
LLKHF_INJECTED = 0x00000010
_VK_CONTROL = frozenset({0x11, 0xA2, 0xA3})
_VK_MENU = frozenset({0x12, 0xA4, 0xA5})  # Alt
_VK_F = 0x46


class FrozenError(RuntimeError):
    """Agent input is frozen because the owner took control."""

    code = "FROZEN"

    def __init__(self, message="FROZEN: owner took control of the VM; "
                               "input is paused until resume"):
        super().__init__(message)


def is_injected_mouse(flags: int) -> bool:
    return bool(flags & (LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED))


def is_injected_key(flags: int) -> bool:
    return bool(flags & LLKHF_INJECTED)


def control_job_needs_freeze(obj) -> bool:
    """True only for signed control jobs that drive mouse/keyboard/UI.

    PowerShell, file, CI/test and other normal-lane jobs never reach
    this classifier: the agent only calls it inside the verified
    desktop-control handler.  Read-only control kinds (cancel,
    list_windows, window_state, screenshot/wait-only batches) do not
    arm Freeze either, so the owner's physical input can never pause
    work that is not touching the desktop.
    """
    if not isinstance(obj, dict):
        return False
    kind = obj.get("kind")
    if kind == "element_action":
        return True
    if kind == "desktop":
        steps = obj.get("actions")
    elif kind == "run_steps":
        steps = obj.get("steps")
    else:
        return False
    if not isinstance(steps, list):
        return False
    return any(isinstance(step, dict) and step.get("type") != "wait"
               for step in steps)


@contextlib.contextmanager
def freeze_scope(obj, ctrl=None):
    """Arm Freeze for one control job only when it drives the UI."""
    active = controller if ctrl is None else ctrl
    armed = control_job_needs_freeze(obj)
    if armed:
        active.begin_job()
    try:
        yield armed
    finally:
        if armed:
            active.end_job()


class FreezeController:
    """Thread-safe Freeze state machine (pure logic, hook-agnostic).

    ``handle_mouse`` / ``handle_key`` return True when the event must be
    swallowed (not delivered to applications).  They never block, never
    do I/O, and are safe to call from a low-level hook callback.
    """

    def __init__(self, enabled: bool = True, on_change=None,
                 release_buttons=None):
        self._lock = threading.Lock()
        self._enabled = bool(enabled)
        self._frozen = False
        self._active = 0            # jobs/input batches currently armed
        self._ctrl = False          # physical modifier state
        self._alt = False
        # After a freeze triggered by a modifier press, the resume
        # shortcut only counts once both modifiers were released, so
        # pressing Ctrl+Alt+F to freeze cannot instantly resume.
        self._resume_armed = True
        self._on_change = on_change
        # Called once on every freeze transition to force-release any
        # mouse button the agent is holding (drag stroke ends at once).
        self._release_buttons = release_buttons
        self._worker_pos = None     # last injected cursor position
        self.hook_error = None      # set by the hook thread on failure

    # -- state ---------------------------------------------------------
    @property
    def enabled(self) -> bool:
        with self._lock:
            return self._enabled

    @property
    def frozen(self) -> bool:
        with self._lock:
            return self._frozen

    @property
    def active(self) -> int:
        with self._lock:
            return self._active

    def set_enabled(self, enabled: bool) -> None:
        notify = None
        with self._lock:
            self._enabled = bool(enabled)
            if not self._enabled and self._frozen:
                self._frozen = False
                notify = False
        self._notify(notify)

    def set_on_change(self, on_change) -> None:
        with self._lock:
            self._on_change = on_change

    def begin_job(self) -> None:
        """Arm Freeze for one running job (refcounted, nestable)."""
        with self._lock:
            self._active += 1

    def note_synthetic_move(self, x: int, y: int) -> None:
        """Record where the Worker is about to move the cursor.

        The executor calls this *before* SendInput so the jitter
        anchor is already at the target even if the hook thread has
        not processed the injected move event yet; without it a fast
        batch leaves the anchor far behind and a small physical-
        looking correction event can cross the threshold and freeze
        the Worker's own job.
        """
        with self._lock:
            self._worker_pos = (x, y)

    def end_job(self) -> None:
        with self._lock:
            self._active = max(0, self._active - 1)

    def resume(self, source: str = "button") -> bool:
        """Leave Freeze (Worker button / shortcut). True if it changed."""
        with self._lock:
            if not self._frozen:
                return False
            self._frozen = False
        self._notify(False)
        return True

    def check_input_allowed(self) -> None:
        if self.frozen:
            raise FrozenError()

    def _notify(self, frozen) -> None:
        if frozen is None:
            return
        if frozen and self._release_buttons is not None:
            try:
                self._release_buttons()
            except Exception:
                pass  # release must never break input handling
        callback = self._on_change
        if callback is not None:
            try:
                callback(bool(frozen))
            except Exception:
                pass  # notification must never break input handling

    def _freeze_locked(self) -> bool:
        self._frozen = True
        self._resume_armed = not (self._ctrl or self._alt)
        return True

    # -- event classification (hook callbacks) -------------------------
    def handle_mouse(self, message: int, flags: int,
                     x: int = None, y: int = None) -> bool:
        """True = swallow this mouse event."""
        if is_injected_mouse(flags):
            if message == WM_MOUSEMOVE and x is not None and y is not None:
                with self._lock:
                    self._worker_pos = (x, y)
            return False
        notify = None
        with self._lock:
            if not self._enabled or self._frozen or self._active <= 0:
                if message == WM_MOUSEMOVE and x is not None and y is not None:
                    self._worker_pos = (x, y)
                return False
            if message == WM_MOUSEMOVE:
                # Owner cursor entering/moving in the VM window while a
                # job runs would yank the shared guest cursor away
                # mid-drag.  Swallow every physical move; freeze once
                # it is real movement, not jitter around the Worker's
                # last known cursor position.
                if x is None or y is None or self._worker_pos is None:
                    swallow = self._freeze_locked()
                    notify = True
                else:
                    dx = x - self._worker_pos[0]
                    dy = y - self._worker_pos[1]
                    if dx * dx + dy * dy > MOVE_THRESHOLD_PX ** 2:
                        swallow = self._freeze_locked()
                        notify = True
                    else:
                        return True  # jitter: swallow, do not freeze
            elif (message in _MOUSE_DOWN
                    or message in (WM_MOUSEWHEEL, WM_MOUSEHWHEEL)):
                swallow = self._freeze_locked()
                notify = True
            else:
                return False
        self._notify(notify)
        return swallow

    def handle_key(self, message: int, vk: int, flags: int) -> bool:
        """True = swallow this keyboard event."""
        if is_injected_key(flags):
            return False
        down = message in (WM_KEYDOWN, WM_SYSKEYDOWN)
        up = message in (WM_KEYUP, WM_SYSKEYUP)
        if not (down or up):
            return False
        notify = None
        swallow = False
        with self._lock:
            if vk in _VK_CONTROL:
                self._ctrl = down
            elif vk in _VK_MENU:
                self._alt = down
            if not self._ctrl and not self._alt:
                self._resume_armed = True
            if not self._enabled:
                return False
            if self._frozen:
                if (down and vk == _VK_F and self._ctrl and self._alt
                        and self._resume_armed):
                    self._frozen = False
                    notify = False
                    swallow = True
                # Every other owner key passes through untouched.
            elif self._active > 0 and down:
                swallow = self._freeze_locked()
                notify = True
        self._notify(notify)
        return swallow


# Process-wide controller shared by the agent, input and fast modules.
controller = FreezeController()


# ----------------------------------------------------------------------
# Windows low-level hooks (message-loop thread, fast callbacks)
# ----------------------------------------------------------------------

class _HookThread(threading.Thread):
    def __init__(self, ctrl: FreezeController):
        super().__init__(name="moory-freeze-hooks", daemon=True)
        self._ctrl = ctrl
        self._thread_id = None
        self._ready = threading.Event()

    def run(self):  # pragma: no cover - Windows only
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._thread_id = kernel32.GetCurrentThreadId()

        class MSLLHOOKSTRUCT(ctypes.Structure):
            _fields_ = [("pt", wintypes.POINT), ("mouseData", wintypes.DWORD),
                        ("flags", wintypes.DWORD), ("time", wintypes.DWORD),
                        ("dwExtraInfo", ctypes.c_size_t)]

        class KBDLLHOOKSTRUCT(ctypes.Structure):
            _fields_ = [("vkCode", wintypes.DWORD),
                        ("scanCode", wintypes.DWORD),
                        ("flags", wintypes.DWORD), ("time", wintypes.DWORD),
                        ("dwExtraInfo", ctypes.c_size_t)]

        hook_proc = ctypes.WINFUNCTYPE(
            ctypes.c_ssize_t, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)
        user32.SetWindowsHookExW.restype = wintypes.HHOOK
        user32.SetWindowsHookExW.argtypes = [
            ctypes.c_int, hook_proc, wintypes.HINSTANCE, wintypes.DWORD]
        user32.CallNextHookEx.restype = ctypes.c_ssize_t
        user32.CallNextHookEx.argtypes = [
            wintypes.HHOOK, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM]
        user32.UnhookWindowsHookEx.argtypes = [wintypes.HHOOK]
        user32.GetMessageW.argtypes = [
            ctypes.POINTER(wintypes.MSG), wintypes.HWND,
            wintypes.UINT, wintypes.UINT]

        ctrl = self._ctrl

        @hook_proc
        def mouse_proc(n_code, w_param, l_param):
            if n_code >= 0:
                info = ctypes.cast(
                    l_param, ctypes.POINTER(MSLLHOOKSTRUCT)).contents
                if ctrl.handle_mouse(int(w_param), int(info.flags),
                                     int(info.pt.x), int(info.pt.y)):
                    return 1  # swallow: never reaches applications
            return user32.CallNextHookEx(None, n_code, w_param, l_param)

        @hook_proc
        def key_proc(n_code, w_param, l_param):
            if n_code >= 0:
                info = ctypes.cast(
                    l_param, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
                if ctrl.handle_key(int(w_param), int(info.vkCode),
                                   int(info.flags)):
                    return 1
            return user32.CallNextHookEx(None, n_code, w_param, l_param)

        # Keep callback references alive for the life of the hooks.
        self._procs = (mouse_proc, key_proc)
        mouse_hook = user32.SetWindowsHookExW(14, mouse_proc, None, 0)
        key_hook = user32.SetWindowsHookExW(13, key_proc, None, 0)
        if not mouse_hook or not key_hook:
            ctrl.hook_error = "SetWindowsHookEx failed"
            self._ready.set()
            for hook in (mouse_hook, key_hook):
                if hook:
                    user32.UnhookWindowsHookEx(hook)
            return
        self._ready.set()
        msg = wintypes.MSG()
        try:
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                pass  # hooks fire on this thread; nothing else to do
        finally:
            user32.UnhookWindowsHookEx(mouse_hook)
            user32.UnhookWindowsHookEx(key_hook)

    def stop(self):  # pragma: no cover - Windows only
        if self._thread_id:
            import ctypes
            ctypes.WinDLL("user32").PostThreadMessageW(
                self._thread_id, 0x0012, 0, 0)  # WM_QUIT


def _release_all_buttons():  # pragma: no cover - Windows only
    """Force-release every mouse button via injected button-up events.

    Runs on the freeze transition so a drag stroke the agent was
    holding ends immediately instead of following the owner's cursor.
    The events are injected, so the hook never treats them as owner
    input.  Four tiny SendInput events stay far inside the hook
    callback timeout.
    """
    import ctypes
    from ctypes import wintypes

    class MOUSEINPUT(ctypes.Structure):
        _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG),
                    ("mouseData", wintypes.DWORD),
                    ("dwFlags", wintypes.DWORD),
                    ("time", wintypes.DWORD),
                    ("dwExtraInfo", ctypes.c_size_t)]

    class INPUT(ctypes.Structure):
        _fields_ = [("type", wintypes.DWORD), ("mi", MOUSEINPUT)]

    # LEFTUP, RIGHTUP, MIDDLEUP, XUP (X buttons 1 and 2).
    ups = [(0x0004, 0), (0x0010, 0), (0x0040, 0),
           (0x0100, 0x0001), (0x0100, 0x0002)]
    events = (INPUT * len(ups))(*[
        INPUT(0, MOUSEINPUT(0, 0, data, flags, 0, 0))
        for flags, data in ups])
    ctypes.WinDLL("user32").SendInput(
        len(ups), ctypes.byref(events), ctypes.sizeof(INPUT))


_hook_thread = None
_notify_queue: "queue.Queue[bool]" = queue.Queue()


def _notifier_loop():  # pragma: no cover - thin queue drain
    while True:
        frozen = _notify_queue.get()
        callback = _external_on_change
        if callback is not None:
            try:
                callback(frozen)
            except Exception:
                pass


_external_on_change = None
_notifier_started = False


def configure(enabled: bool = True, on_change=None) -> FreezeController:
    """Set enabled state + change callback; start hooks on Windows.

    The controller's own callback only enqueues; ``on_change`` runs on a
    dedicated notifier thread so hook callbacks stay within the Windows
    low-level hook timeout.
    """
    global _external_on_change, _notifier_started, _hook_thread
    _external_on_change = on_change
    controller.set_on_change(_notify_queue.put)
    controller.set_enabled(enabled)
    if not _notifier_started:
        _notifier_started = True
        threading.Thread(target=_notifier_loop, name="moory-freeze-notify",
                         daemon=True).start()
    if os.name == "nt":
        controller._release_buttons = _release_all_buttons
    if os.name == "nt" and (_hook_thread is None
                            or not _hook_thread.is_alive()):
        _hook_thread = _HookThread(controller)
        _hook_thread.start()
        _hook_thread._ready.wait(timeout=5)
    return controller


def shutdown() -> None:
    global _hook_thread
    if _hook_thread is not None:
        _hook_thread.stop()
        _hook_thread = None
