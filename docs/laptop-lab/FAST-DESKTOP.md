# Fast desktop contract (stages 1-5)

Signed control-lane payloads (`version: 3`, same signature / recipient /
expiry / anti-replay checks as `desktop` and `cancel`; `timeout` at most
55). Every request should carry a short Persian `title` for the worker log.
Typed text is never logged or echoed; element values are never returned.

## Stage 1: windows and window state

- `{"kind": "list_windows", "limit": 50}` -> window list (hwnd, title,
  class, pid, bounds, minimized/visible/foreground), foreground hwnd,
  virtual screen.
- `{"kind": "window_state", "hwnd": null, "max_elements": 250,
  "max_depth": 12, "screenshot": true, "max_width": 0}` -> one window
  (foreground when `hwnd` is null): UIA tree elements with `token`
  (`s<snapshot>:<index>`), role, name, automation id, bounds, patterns and
  state; `partial` + `partial_reason` (`budget`/`depth`/`deadline`/
  `result_budget`) when the walk was cut; a screenshot clipped to the
  window. A new snapshot of a window supersedes the previous one;
  snapshots expire after 120 seconds.

## Stage 2: element action by token

- `{"kind": "element_action", "token": "s00000001:2", "action": "click",
  "text": "", "screenshot": false, "max_width": 0}` with `action` one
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
  "max_elements": 250, "max_depth": 12, "max_width": 0,
  "delay_ms": 0}` with 1..64 steps. Steps are the existing desktop
  actions (move/click/double_click/drag/scroll/type/key/wait) plus
  `element_click` / `element_type` / `element_focus` with a `token`.
- Every step (and every token's liveness) is validated before anything
  runs. Execution stops at the first failure; per-step results are
  returned with `failed_step`. `observe` is `none`, `screenshot`,
  `window_state` or `both` (window state + window screenshot); the final
  observation carries fresh tokens, and `diff` summarizes added/removed
  elements versus the pre-batch state.

## Stage 4: live WebSocket channel

- The worker dials out to `wss://<lab domain>/lab/v1/live` (port 443,
  routed by Caddy to the gateway). The upgrade is HMAC-signed like
  poll/result; the worker key never appears in the URL. First message
  is `hello` (protocol version, worker instance id, worker version,
  capabilities, busy lanes); the gateway answers `welcome` with the
  heartbeat interval (15 s), chunk size and transfer cap.
- One active connection per worker instance: a fresh hello closes the
  stale connection (code 4001). Heartbeat: server WebSocket ping plus
  worker app heartbeat every 15 s; 45 s of silence closes the channel.
  Reconnect is exponential backoff with jitter (1 s doubling to 60 s).
- Jobs keep their queue id, lease, signed payload, recipient and
  expiry. The gateway claims from the durable queue (control lane
  first, one in-flight job per lane) and pushes `job_begin` plus binary
  chunks; the worker replies `ack` (receipt), `started`, then
  `result_begin` plus binary result/screenshot chunks. Screenshots
  cross as raw JPEG bytes, never base64-in-JSON, chunked at 16 KB with
  control messages at higher priority, so cancel never waits behind a
  picture. Caps: 16 KB text, 256 KB per transfer, 32 chunks, rate and
  assembly/ack/lease deadlines.
- If the connection drops after a job was sent, the queue moves it to
  state `unknown` (`result.unknown == true`) and never hands it out
  again automatically -- the signed anti-replay receipt is the second
  line of defence. A late result with the original lease (HTTP
  fallback or the fresh connection) resolves `unknown` to `done`;
  reading an unknown result does not delete it. Duplicate delivery of
  a done result with its lease is a harmless no-op.
- The queue remains the fallback: offline jobs wait pending, polling
  resumes while the channel is down, and screenshots re-encoded into
  the queue result keep the delete-after-read + one-hour sweep rules.
- Revert switches: server `MOORY_LAB_LIVE=0` (or gateway `--no-live`)
  rejects upgrades with 503; worker settings `liveEnabled=false`
  (Security dialog checkbox) stops dialing. Either side alone returns
  the system to polling.

## Stage 5: faster screenshots

- Every screenshot dict now carries `frame_id`, `unchanged`, `quality`,
  `method`, `capture_ms`, `encode_ms` and `scale` (output width /
  region width) beside the existing size/region/bytes.
- Pass the previous `frame_id` as optional `unchanged_since` on
  `desktop`, `window_state`, `element_action` or `run_steps`: an
  identical frame (same region and max_width) returns
  `unchanged: true`, `data: null`, `bytes: 0` with the previous
  size/scale, and no JPEG is encoded or transferred.
- The capture path stays ready (GDI+ and the JPEG encoder are cached
  for the process), quality adapts from the last size that fit
  (full 1600 px frames stay readable at ~80 KB; small region crops
  start at quality 88), and region crops keep their exact region.
- Capture ladder: BitBlt+CAPTUREBLT, then plain BitBlt, then
  PrintWindow for a window-sized region with a known hwnd. A frame
  black through the whole ladder fails clearly with code
  `SCREENSHOT_BLACK` (locked/secure desktop or protected content)
  instead of returning a black picture. Desktop Duplication is
  deliberately not used; the optimized BitBlt path is the contract.

## Worker settings, chunked batches, ping (owner popup)

- The Worker **⚙ تنظیمات** popup owns screenshot and speed settings,
  stored versioned in `desktop-settings.json` in the Worker state
  folder and reloaded live on save. Presets: fast / balanced (the
  previous defaults) / precise / custom; reset returns to balanced.
  Fields: screenshot longest edge (px), JPEG quality (%), hard
  screenshot budget (KB, enforced inside the Worker), fit vs
  fixed-quality mode, click hold / double-click gap / step delay /
  type interval (ms), drag speed (ms per 100 px; 0 = fixed default
  duration), chunk size (8..64, default 32) and chunk pause (ms).
  Values are clamped on both sides; a corrupt file falls back to
  balanced defaults. The popup's live test captures once with the
  candidate settings and shows dimensions/KB/quality/encode ms; the
  JPEG is discarded in Python and never written to disk.
- `max_width: 0` means the popup settings decide the screenshot edge;
  a positive value is only an extra caller cap. Every screenshot
  carries `width`, `height`, `source_width`, `source_height`,
  `max_edge`, `quality`, `bytes`, `kb`, `max_kb`, `mode`, `preset`,
  `scale`, `encode_attempts` (at most 3 normally, starting from the
  last quality that fit) and `capped`. The server result cap stays as
  a backstop; results are still deleted after being read.
- Batches (desktop actions and `run_steps`, outer cap 64) execute
  chunked inside the Worker: chunk pause and a cancellation check
  between chunks, numbered per-step results, `partial` +
  `failed_step` on failure. A failing final screenshot/observation
  is reported in `screenshot_error` / `observation_error` and never
  flips successful steps to failed. (The old 50-action cap in
  signed validation is why 64-click batches failed while 32 worked.)
- The Worker sends a WebSocket ping every 5 s on the live channel;
  the GUI shows the EWMA round-trip beside the connection status,
  and the settings popup health line separates network ping, job
  execution time and screenshot encode time/size.
