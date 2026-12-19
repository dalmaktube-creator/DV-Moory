# Fast desktop contract (stages 1-3)

Signed control-lane payloads (`version: 3`, same signature / recipient /
expiry / anti-replay checks as `desktop` and `cancel`; `timeout` at most
55). Every request should carry a short Persian `title` for the worker log.
Typed text is never logged or echoed; element values are never returned.

## Stage 1: windows and window state

- `{"kind": "list_windows", "limit": 50}` -> window list (hwnd, title,
  class, pid, bounds, minimized/visible/foreground), foreground hwnd,
  virtual screen.
- `{"kind": "window_state", "hwnd": null, "max_elements": 250,
  "max_depth": 12, "screenshot": true, "max_width": 1600}` -> one window
  (foreground when `hwnd` is null): UIA tree elements with `token`
  (`s<snapshot>:<index>`), role, name, automation id, bounds, patterns and
  state; `partial` + `partial_reason` (`budget`/`depth`/`deadline`/
  `result_budget`) when the walk was cut; a screenshot clipped to the
  window. A new snapshot of a window supersedes the previous one;
  snapshots expire after 120 seconds.

## Stage 2: element action by token

- `{"kind": "element_action", "token": "s00000001:2", "action": "click",
  "text": "", "screenshot": false, "max_width": 1600}` with `action` one
  of `click`, `type` (replace semantics; `text` 1..2000 chars), `focus`.
- The element fingerprint (role, name, automation id, bounds) is
  re-verified against a fresh walk before acting. A spent, superseded,
  expired or reshuffled token fails with error code `STALE` and never
  acts on a different element; call `window_state` again for fresh tokens.
- The result names the `method` used (invoke/toggle/select/
  expand_collapse/pointer, value/keyboard, set_focus/pointer_focus) and a
  read-back `verification`. Acting spends the snapshot.

## Stage 3: run_steps batch

- `{"kind": "run_steps", "steps": [...], "observe": "both", "hwnd": null,
  "max_elements": 250, "max_depth": 12, "max_width": 1600,
  "delay_ms": 0}` with 1..64 steps. Steps are the existing desktop
  actions (move/click/double_click/drag/scroll/type/key/wait) plus
  `element_click` / `element_type` / `element_focus` with a `token`.
- Every step (and every token's liveness) is validated before anything
  runs. Execution stops at the first failure; per-step results are
  returned with `failed_step`. `observe` is `none`, `screenshot`,
  `window_state` or `both` (window state + window screenshot); the final
  observation carries fresh tokens, and `diff` summarizes added/removed
  elements versus the pre-batch state.

Stage 4 (live WebSocket channel) is not part of this contract yet; the
signed queue/control lane remains the transport and fallback.
