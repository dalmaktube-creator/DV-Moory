# Changelog

## 3.0.0 — 2026-12-17

- **Final-review hardening batch.** Maintenance lock now also covers
  uninstall and transfer freeze/rollback, and the test broker joins
  the transfer fence; update-journal cleanup removes the journal
  before its backup so a power loss cannot strand recovery; PKCE
  challenge/verifier formats are validated; a corrupt token expiry
  fails closed; queued writes stop on client disconnect instead of
  running later; test-job status/cancel respect project restrictions;
  the audit log rotates at 5 MB; `test_job_status` is annotated
  read-only; GitHub list results add honest `may_have_more`; OAuth
  pages gain nosniff/frame headers; Windows workflow actions are
  SHA-pinned; security docs cover PAT mode and the scanner removal.

- **Secret scanner/mask removed; saturation backpressure.** By
  explicit operator decision the secret scanner and output masking
  were removed entirely (tool output, reads, search, logs, patches,
  commits and GitHub titles are no longer scanned or masked), after
  masking on the event loop saturated the server under parallel
  load. Overload now sheds fast with retryable `tool_busy`, light
  tools bypass the in-flight cap, cancelled calls stop their worker
  before slots are released, and uvicorn shutdown is bounded.

## 2.2.0 — 2026-12-16

- **CI perf bench and coverage report.** The test job now runs a
  stdlib-only performance-regression bench over the hot paths
  (masking, search parsing, symbol indexing, repo_map rendering,
  admission park/resume) with budgets calibrated from measured CI
  baselines at several-x margin, plus an in-process line-coverage
  report for `src/moory` via `sys.monitoring` (summary in the log
  and job summary). No new dependency; platform jobs unchanged.
- **Interrupted updates recover at boot.** The fsynced update
  journal is now acted on automatically when Moory starts, not
  only on the next update run: `moory.service` pulls in two
  journal-gated oneshot units that restore the previous version
  before Moory starts (so a mixed half-updated runtime never
  serves after a power loss) and prove the restored service
  healthy afterwards, dropping the journal and backup only once
  that proof passes. With no journal both units are skipped and
  a healthy service is never touched; a committed journal is
  only cleaned up; a failed restore or health proof fails the
  unit loudly and keeps journal and backup for the next boot or
  update. Recovery holds the maintenance lock and leaves the
  journal to a running install/update, and install, update
  (including rollback), uninstall and transfer all manage the
  new units. No server was updated.
- **Refresh-token grace hardened without disconnects.** Rotation is
  now one atomic store mutation (concurrent refreshes cannot fork a
  family), the 30-second grace recovery only works for the same
  client and is capped at five recoveries -- exceeding the cap
  rejects only the stale token while the live connection keeps
  working -- and a wrong client can neither recover nor force a
  family revocation. Aged reuse still revokes the family. Refresh
  families now have a 180-day absolute lifetime; existing families
  migrate on their next refresh instead of being cut off.
- **Package 3: install/update hardening.** One maintenance lock
  serializes bootstrap, install, update and lab update (children of
  the holder do not deadlock). Update rollback now covers every
  managed path including fetch units, operator/policy files and the
  venv stamp, restores recorded absence, puts a clean source checkout
  back to the previous commit, and proves the restored runtime
  healthy. Fresh installs preflight source, disk, memory, systemd
  and ports before apt, and the manifest is recorded only after the
  installed health check passes. `requirements.lock` is now the full
  transitive closure with hashes (40 pinned requirements), installed
  with `--require-hashes` and `pip check`; pip itself no longer
  floats via an unpinned self-upgrade.
- **Every test runs in CI.** `scripts/test.sh` auto-discovers all test
  files; a hand-maintained list had silently orphaned 8 files (95
  tests: update, healthcheck, lab-queue and transfer gates). The
  orphaned tests were fixed at the root: stale bootstrap/healthcheck
  expectations, idempotent lab-health repair, and explicit
  `MOORY_PUBLIC_IP` documentation ranges no longer falling through
  to an echo service.
- **Secret scanner knows Moory's own tokens.** Per-agent
  (`moory_…`), OAuth access/refresh tokens and JWTs are now caught
  in patches, commits and read masking.
- **Encoded secrets are caught too.** The scanner now also
  recognises escaped, concatenated, URL-encoded, base64/hex
  and space-split token spellings and unquoted multi-word
  passphrases in patches, commits, read masking and logs,
  with bounded normalisation so ordinary code is not
  flagged. No server was updated.
- **Explicit tool-scope table.** All 138 tools carry an explicit
  read/write/admin/execute scope instead of inheriting one from
  their name; behaviour is unchanged and unknown tools fail closed.
- **Admission control.** Heavy tools share a small gate and all
  tools a global concurrency cap; excess load gets a retryable
  `tool_busy` instead of piling up on a quarter-core server.
- **Fair admission queue.** A call waiting on a project or symbol
  lock now parks its admission slots instead of holding them, so
  one writer plus its waiters no longer shed light tools or other
  projects. Parked waiters resume through strict FIFO gates (no
  barging, no starvation), project/symbol locks themselves are
  FIFO, and total in-flight calls stay capped for the systemd
  task budget. No server was updated.
- **Faster reads and search.** Secret masking is cached by content
  hash, the worktree fingerprint uses one porcelain-v2 status call,
  and search previews verify candidate paths in one git call.
- **Symbol index single-flight.** Concurrent cold builds for one
  project no longer parse the tree twice; builds have a deadline
  and assembly no longer holds the shared cache lock.
- **Fourth-check hardening.** Commit messages and GitHub titles are
  secret-scanned; the scanner covers all GitHub token prefixes,
  generic URL/Bearer credentials and every private-key header, and
  patch scans only added lines so removing a secret stays possible.
  Search/list/read handle Unicode, tab and colon filenames (NUL-safe
  git output), pagination fingerprints ignore branch-name-only
  changes, and multiline search text is rejected. The admission cap
  fits the systemd task budget with test staging active, dirty-file
  indexing is byte-capped, fast update evaluates the lock's
  environment marker, lab update survives interrupts, and invalid
  `MOORY_PUBLIC_IP` fails loudly instead of falling through.

## 2.1.0 — 2026-12-15

- **Moory Desktop rename (display only).** The optional isolated VM worker
  formerly shown as "Laptop Lab" / "Moory Lab" is now **Moory Desktop** in
  the menu, README, docs and worker window, so it is not confused with the
  separate DV-Lab project. Internal names (services, paths, protocol,
  `lab-install`/`lab-enable` commands) are unchanged.

- **Moory Desktop token boundary documented and regression-tested.** The
  Desktop token/worker key are separate from main Moory and grant no
  main-Moory, repository or GitHub access; a foreign (main-Moory-style)
  token is rejected by the Desktop endpoint without touching its queue.

- **Debian and Ubuntu 22.04 support.** Moory now installs on Ubuntu 22.04,
  Ubuntu 24.04, Debian 12 and Debian 13, using each distribution's own
  Python. The real minimum is Python 3.10 (`mcp` needs 3.10+, PyJWT 3.9+);
  the only newer-stdlib use was `tomllib`, which now falls back to the
  pinned `tomli` on Python 3.10. Ubuntu 22.04 has no Caddy package, so
  there the installer adds Caddy's official signed APT repository; on the
  other platforms Caddy comes from the distribution archive. Transfer
  destination preflight accepts the same four platforms. CI runs the full
  test suite plus installer/package smoke checks in containers for all
  four platforms.

## 2.0.0 — 2026-12-15

Moory 2.0 is the multi-agent release: one self-hosted MCP endpoint that any
major AI client can connect to, with owner-approved identity, guarded writes,
on-server sandboxed tests and built-in server transfer. It supersedes the
unreleased 1.5.0 line; the last published release was 1.3.1.

### Highlights

- **Connect any AI from one address.** Muse, ChatGPT, Claude, Claude Code,
  Codex, Cursor, VS Code, Gemini CLI and Notion AI all use the same `/mcp`
  endpoint. The built-in `/connect` page gives ready-made instructions per
  client, and connections are managed in the menu under
  **16 Connection info**.
- **Owner-approved identity.** OAuth 2.1 inside Moory (CIMD/DCR allowlists,
  PKCE S256, rotating refresh tokens) with approval by one-time menu code or
  passkey; read-only by default, write only with an explicit owner tick, test
  execution never granted through OAuth. Developer clients get separate
  scoped, revocable per-agent tokens; every identity is audited.
- **Guarded, transactional changes.** SHA-guarded patch application with
  preflight, static validation and rollback; per-project write serialization;
  exact-evidence reads with cursors; symbol/reference navigation; diff review;
  preview-bound discard for dirty clones. No arbitrary shell, no force-push,
  no repository deletion.
- **Affected tests + sandboxed execution.** Static test selection with reasons
  and confidence, then optional offline execution on the server in a systemd
  sandbox (operator CPU/RAM caps, one job at a time, escape self-test before
  activation). Local-first, batched CI guidance is built into agent
  instructions; full CI remains the final gate.
- **Transfer to a new server.** One-time encrypted bundle and short link,
  destination preflight (ports, DNS, ownership, Git health) before the old
  server freezes, automatic certificate deferral until DNS is correct, and
  proven rollback. The operator's share is one command and the DNS change.
- **Mature operations.** Single-column management menu (English only),
  fast updates with honest progress and health-gated rollback, complete
  uninstall inventory, capped rotating logs, self-repairing ownership and
  health checks that prove the real service as the real user.
- **Repository cleanup.** README rewritten for the multi-agent reality,
  documentation index added, stale Notion-only descriptions removed, and the
  version unified at 2.0.0 across package, server and user agent.

### Details

- Full uninstall completeness: the old uninstaller removed only the main service/fetch timer, the Moory Caddy site, /etc/moory, the data root, /opt/moory, the moory user and the CLI binaries -- it left the lab services/users/state/tokens, the test broker/slice/jobs, the transfer cert-watch timer, /var/log/moory, Moory backups in /root, the lab Caddy block and Moory-domain certificates behind, yet claimed "fully removed". It now inventories everything Moory owns before asking (typed YES still required; unsynced clones still named), stops/disables all units and transient test units, removes the lab block from the shared Caddyfile only with validation (restoring on failure), deletes certificates for exactly the Moory/lab domains, removes users/groups last, never follows symlinks, is idempotent, and ends with a Removed / Kept-on-purpose (Caddy, packages, firewall, journal, Xray, /srv/dv-dev) / Could-not-remove report, exiting non-zero if anything owned remains. A sandbox-prefix simulation test builds a full fake install beside other tenants and proves only Moory is removed. No server was updated and no uninstall was run.

- Test-execution activation maturity: the first real activation passed all 13 escape checks, then failed health instantly (MCP/broker still starting) and its rollback rewrote `projects.json` as `root:root` 640, crash-looping Moory on PermissionError until a manual chown. Root atomic rewrites of registry/policy/resources now land `root:moory` 640 (config/ `root:moory` 750) before the replace; `ensure_layout` keeps traversal-only 711 on the root and always repairs the registry; activation/disable/set-resources are flock-serialized, poll the full health gate for 60s (same deadline/poll as the updater, fail-fast on failed units or a crash loop), and every rollback/disable repairs ownership, restarts Moory and proves health or reports the exact journal command. Healthcheck self-heals registry/policy ownership and proves readability as the `moory` user, and rejects invalid policy JSON; install/update repair existing operator files and daemon-reload before restarting an enabled broker; registry restore polls health and proves its rollback healthy. Scenario tests simulate delayed-start success, crash-loop fail-fast, healthy/unhealthy rollback and root-rewrite ownership. No server was updated.

- Sandbox venv path: the escape self-test failed on the real server with `Failed to find executable /opt/moory-venv/bin/python` because the sandbox executed an invented bind destination instead of the real install venv (`/srv/moory/venv/bin/python`). The broker now resolves the interpreter from the policy's real root/venv path, binds the venv read-only at that same path, and preflight (self-test and every broker job) checks that exact path exists/is executable and provisions traversal-only 711 on the install root (750 blocked the DynamicUser; sensitive subdirectories stay 750/700; install/update set the same mode). No `/opt/moory-venv` assumption remains. No server was updated.

- Progress-bar spacing: the owner liked the update display but it stuck to the left/bottom window edges. Every progress bar (update, install, transfer bootstrap) now has a two-space left indent, one blank line before the bar block and one blank line after it; the width budget counts the indent, so the whole line still fits width-1 on narrow phone terminals (regression-tested at 40-80 columns), and plain pipe output is unchanged. No server was updated.

- Lab queue ownership + health gate: after the real transfer the restored `/var/lib/moory-lab/queue.sqlite` stayed `root:root` mode 660 (the lab group did not exist when the bundle was applied), so `moory-lab-mcp` could not open it and crash-looped, burning CPU, while momentary `is-active` checks still passed. `scripts/lab-health.sh` now repairs the state directory (`root:moory-lab` 2770) and queue/`-wal`/`-shm` (`root:moory-lab` 660, symlinks refused) in install-lab preserve mode, update-lab and the main healthcheck self-heal, and health means the database really opens as both lab service users/groups plus both units staying up with unchanged MainPID/NRestarts over a 12-second stability window. Install-lab stops the units on failure instead of leaving a crash loop, update-lab gates/rolls back on the same proof, `transfer finish` includes a `lab_health` check, and a failed lab update is reported as NOT healthy with the exact journal command. No server was updated.

- Escape self-test diagnostics: the first real-server activation attempt failed with only `checks: {}` and an empty error, because a sandbox unit that dies before the probe runs produces no JSON and nothing named the cause. The self-test now always reports the real reason: missing `moory-tests.slice`/policy file/`moory` user or a non-executable venv python are named before anything runs (with the menu-option-5 remedy), a probe that produced no output names its unit and the exact `journalctl` command, garbage output shows its tail, and failing checks are listed by name. It also provisions DynamicUser traversal (`0o711`, no listing) on the jobs/probe directories itself, since a strict root umask after a transfer could strip other-x from the parents and kill the unit in CHDIR before the probe. Sandbox properties and fail-closed behaviour are unchanged; no server was updated.

- Transfer certificate deferral: cutover no longer starts ACME issuance while DNS still points at the old server (that burned Let's Encrypt's failed-auth limit and delayed the real certificate ~10 minutes after the DNS change). Caddy first serves an internal placeholder certificate (`MOORY_CADDY_DEFER_CERT=1`, zero ACME attempts); only when DNS verifiably points solely at the new server does Moory re-run `moory-configure-caddy` to request the real certificate -- driven by a per-minute systemd cert-watch timer (7 days), the attended DNS wait, `resume-activation` and `transfer finish`, so closing the terminal cannot strand the placeholder. Mixed DNS (new IP plus stale A/AAAA) and unresolvable DNS never trigger an attempt and are reported with the exact next step in English; the lab site/certificate is deferred the same way. `transfer finish` now includes a certificate check. No server was updated.

- Transfer port/activation hardening: destination port checks are now fail-closed and name the blocking program everywhere (bootstrap preflight, the pre-freeze activation check, and `moory-configure-caddy`, which now also checks TCP 80 before rewriting anything). The pre-freeze check covers TCP 80, TCP+UDP on the HTTPS port and 443 when the lab is enabled, treats an unverifiable port (`ss` missing/failed) or an unnamed listener as a blocker instead of "free", and also runs right after bundle verification so a busy port fails fast before staging instead of after it. If a port is grabbed between that check and cutover, activation now retries automatically for about two minutes, naming the holder on every attempt so it can be freed live, instead of failing after the old server froze and demanding a manual `resume-activation` (which still exists and uses the same retry). The external port probe and preflight bind test use `SO_REUSEADDR` so our own probe's TIME_WAIT cannot look like a busy port, and bootstrap/installer now install `iproute2` (`ss`) explicitly. Terminal output stays English-only; no server was updated.

- Clean install/transfer terminal output: a transfer now shows one single Download bar from bootstrap through the encrypted bundle (no second duplicate Download bar), the `useradd` home-directory warning goes to the install log instead of breaking into the middle of the Install bar, intermediate Install steps reuse the same bar line instead of printing duplicate step bars, and failure messages show the tail of a long error line (where the cause is) instead of cutting it from the start, in install, transfer and update alike. Terminal output stays English-only.

- Repository ownership repair + Git health gate: transfer now repairs ownership of the whole `/srv/moory/repos` tree to `moory:moory` after cloning/restoring (clones ran as root, leaving every repo root-owned and Git unusable as moory) and proves Git works as moory for every registered project before asking the old server to freeze and again after the final delta, before activation; any failure is a loud error, never a false success, and `transfer finish` includes the same check. An update also repairs already-mis-owned repositories by itself (plus a healthcheck self-heal so the first fixed update repairs them even though the running updater is still the old copy); the operator never has to `chown` by hand.

- Transfer report colors + short command: the English transfer menu/report now colorizes headings and option numbers (cyan), OK lines (green), warnings (amber) and the command (bold) on a terminal only -- pipes and NO_COLOR stay plain, and no Persian appears in menu/CLI output. The output text is shorter, and the one-liner is much shorter: short `/t/<token>` path instead of `/moory-transfer/bootstrap/<token>`, a 144-bit token (24 chars), no needless quotes, and a `$d` variable when the domain is long. Security is unchanged: one-time, 30-minute expiry, direct source IP via `--resolve` (DNS bypassed) and the SPKI certificate pin stay in the command; the daemon still accepts the legacy long path and the Caddy route migrates/removes both shapes.

- Menu model D compact single column: boxes are capped at 52 columns (sized to the longest title instead of the terminal width), each section title sits in the top border and blank lines are removed, so the whole menu is 33 lines and fits one window without scrolling. Numbers and options are unchanged (1-21, test execution 11-14).

- Menu model D (vertical boxed sections): the control-center menu is renumbered from scratch into boxed SYSTEM (1-6), REPOSITORIES (7-10), TEST EXECUTION (11-14), CONNECTION & SECURITY (15-18) and LAPTOP LAB (19-21, 0 Exit) tables. The TEST EXECUTION header shows the real on/off state and current CPU/RAM allocation; option 11 toggles execution through the existing safe enable flow (escape self-test, broker, healthcheck, rollback to off on failure; it never grants the `moory:execute` scope), 12 allocates CPU/RAM, 13 shows execution status and 14 lists recent test jobs without their output. Guides updated to the new numbers (transfer is option 6, resources option 12).

- Transfer DNS-order UX + IP-pinned bootstrap: menu option 17 / `transfer create-link` now checks the domain's current DNS TTL itself before creating a link; a high TTL (>300s) stops with simple Persian guidance (set TTL to 60s only, do not change the IP yet) unless consciously confirmed interactively or with `--accept-high-ttl`, and an unknown TTL only warns. The one-time bootstrap command now connects directly to the source server's public IP (`curl --resolve` with SNI/hostname verification for the domain plus `--pinnedpubkey` SPKI pin; the embedded destination preflight and the receiver likewise connect to the IP and verify the certificate fingerprint before sending the token), so moving DNS early only drops MCP/AI access and never breaks the transfer itself; the domain is only needed for the final step and the fresh certificate. Source IP detection never consults the domain record (`MOORY_PUBLIC_IP` override, external echo, then local global addresses) and falls back honestly to the domain command with a warning when no public IP or pin can be determined. When the new server is ready it prints «حالا IP دامنه را عوض کن» with the exact new IP and polls until DNS lands. Guide `docs/TRANSFER-FA.md` updated; no server was updated and no real transfer was performed.

- Transfer destination preflight: the one-time bootstrap command now checks the new server automatically before installing prerequisites, checking out the pinned commit or requesting the bundle, and stops with simple Persian messages if anything is wrong (the link is not consumed; fix and rerun). Checks: root, Ubuntu 24.04 and supported architecture, systemd, at least 5 GiB free disk and 1 GiB RAM, ports 80/443 (and the Moory HTTPS port) free locally, local ufw/iptables firewall, internet reachability of the source server, GitHub and the Ubuntu archive, and clock skew. External port reachability is proven for real: the destination briefly listens and the source server connects back to its public IP (last X-Forwarded-For entry, global/loopback only, token-authenticated, port allowlist) and verifies a one-time nonce, so a closed provider firewall/security group is caught before transfer instead of after the DNS change. DNS correctness and certificate issuance remain provable only after the DNS step, as the guide now states.

- Test-execution resource menu (owner allocation): menu option 18 and `moory test-execution resources|set-resources CPU_CORES RAM_MB|apply-resources` show server capacity, current/default/minimum/maximum allocation and let the operator set fractional CPU (e.g. 0.5 core) and RAM for sandboxed test jobs. Default stays 1 core / 1024 MB, minimum 0.25 core / 256 MB, maximum the server capacity; below-minimum and above-capacity values are rejected. The allocation persists in `/etc/moory/test-resources.json`, rewrites the `python-unit` profiles and the `moory-tests.slice` aggregate caps, restarts an active broker, and travels with a Moory transfer (the enabled policy still does not). The broker applies the lowest of profile, allocation and server capacity per job.

- Phase 2b PR-2B4 (limited activation, not performed on any server): `moory test-execution status|self-test|enable|disable` operator flow. Enable re-runs the sandbox escape self-test on the same server, requires a fresh passing marker, enables `python-unit` only for dv-moory and dv-lab with the hard caps (1GB, 1 core, 5 minutes, offline, one job server-wide), starts the broker and gates on healthcheck with rollback to disabled on any failure; disable turns policy/profiles/broker off. Persian operator guide in `docs/TEST-EXECUTION-FA.md` including the observation period and honest limitations. Defaults remain off; no server was updated or enabled.

- Phase 2b PR-2B3 (job tools): `run_tests`/`test_job_status`/`cancel_test_job` behind `moory:execute`, in core tools/catalog/capabilities/instructions. Moory stages a working-tree snapshot (tracked + untracked non-ignored, no `.git`/symlinks/secrets, tree-change detection, per-project lock) and submits only project/profile/selectors/identity to the broker; results parse unittest output (counts, up to 3 root causes, summary/evidence/full budgets, secret masking), queue/cancel go through the broker, and run/cancel are audit-logged with the caller identity. Still disabled until operator activation.

- Phase 2b PR-2B2 (broker and sandbox, installed disabled): root-owned test broker (`/usr/local/lib/moory/test-broker.py`, Unix socket, peer-uid check) that re-reads the operator registry/policy, copies a staged snapshot without `.git`/symlinks/sensitive files, and runs only the fixed profile argv as a transient systemd service (DynamicUser, PrivateNetwork with loopback only, secrets/broker socket inaccessible, read-only snapshot, capped tmpfs, 1GB/1-core/5-minute cgroup caps in `moory-tests.slice`, low priority, whole-cgroup cancel, bounded output, one job at a time server-wide). Fail-closed when policy/profile/systemd/cgroup is unavailable; no unsandboxed fallback. Install/update now copy every `src/moory/*.py` generically with whole-app backup/rollback, install the broker/slice units without enabling them, and create a disabled-by-default execution policy that updates never overwrite. Escape self-test (`--self-test`) must pass on the real server before enabling; synthetic tests pin properties, queue/cancel and snapshot rules.

- Phase 2b PR-2B1 (schema and scope only, no execution): operator-defined `test_profiles` allowlist in the server-side project registry with strict validation and hard caps for the 2-core server (1GB RAM, 1 CPU core, 5-minute timeout, no network, fixed argv, allowlisted env, bounded Python test-file selectors; profiles default to disabled and repository content cannot define them), preserved across project re-registration and copied by install/update. New separate `moory:execute` scope: never implied by write or admin, never held by the legacy shared token, and never issued or carried by OAuth (read-only clients cannot run code); the future `run_tests`/`test_job_status`/`cancel_test_job` tools already map to it. Nothing executes yet and no profile is enabled.

- Add `affected_tests_shadow` (phase 2a shadow): compares an `affected_tests` selection with a completed full-CI run's failed tests and reports escapes (failed but not selected), caught failures, selection ratio, a suggested rule per escape, and an aggregate escape rate over prior reports. Unknown CI outcomes, failures without named tests and truncated selections are inconclusive, never a pass. The comparison is recorded in the audit log (counts only) and changes nothing: selection, CI and merge behavior are unaffected and full CI remains the final gate.

- Add `affected_tests` (phase 2a): read-only Python test selection for a base..head diff, explicit changed paths, or the working tree vs HEAD (deletes/renames included). Static AST import graph over the union of base and head on the phase-1 index, plus name mapping (`foo.py` <-> `test_foo.py`), string/path references (`mock.patch` targets, loaded file paths) and conftest subtrees. Uncertainty expands: conftest, config/lockfile/workflow, unknown data files, dynamic loaders and parse errors widen the selection, and over 70% becomes all tests. Every selected test carries a reason path and confidence; `maximum_chars` budgets output. No code is executed and full CI remains the final gate; Android/Go are out of scope.

- Add `discard_local_changes`: a preview-first (`check_only` by default) way to abandon local working-tree changes without a reset. Tracked staged/unstaged changes are restored from HEAD for all paths or an explicit subset (staged renames expand to both sides, literal pathspecs); untracked files are kept unless `include_untracked=true`, sensitive untracked and ignored files are never deleted, and restoring never silently overwrites unselected untracked work. Execution requires the preview-bound `required_confirmation` (project, branch, HEAD and content fingerprint), a writable branch and `moory:write` scope, and is audit-logged with the caller identity; branches and commits are never touched.

- Fix Caddy auth migration never running on pre-auth upgrades: the unit's `ExecStartPre` loop used a shell variable, which systemd expands itself (unknown variables become empty) before `/bin/sh` runs, so the migration silently no-opped and per-agent/OAuth requests kept getting 401 from the legacy Caddy rule after a "successful" upgrade. The command now uses literal paths with an ownership check, and the healthcheck (which the old updater installs from the pulled source) additionally requires the unauthenticated OAuth protected-resource metadata endpoint, so an upgrade that leaves the legacy rule in place fails health and rolls back instead of reporting success.

- Transfer PR 6 (Persian transfer guide): `docs/TRANSFER-FA.md` documents the owner flow end to end -- lower TTL, menu option 17 one-time link, the single command on the new server, automatic pinned install/bundle/freeze/fence, the one manual DNS step, `transfer finish` proof checklist, 7-day rollback window and its rules, new-domain warnings, helper commands, and a rehearsal on a test server before first real use. Linked from README. Transfer implementation complete on main; no server was updated and no real transfer was performed.

- Transfer PR 5 (lab and new domain): when the lab is active its tokens and queue snapshot travel in the bundle and activation runs the lab installer in preserve mode (`MOORY_LAB_PRESERVE=1`: restored tokens required, no token regeneration, existing users/queue tolerated, /opt/moory-lab still refused) plus lab Caddy site, so worker/API connections survive; DNS instructions include the lab domain. Same domain remains the default and keeps passkey/OAuth/tokens untouched; `--new-domain` rewrites endpoint config on apply and prints explicit warnings/checklist (passkey re-enrollment, OAuth client reconnect, client URL updates) in DNS instructions and `transfer finish`, since RP ID and token resource are the hostname.

- Transfer PR 4 (freeze, fence, cutover): only after the new server is staged and verified does it ask the old server to freeze; the old server disables and masks Moory/fetch/lab units (fenced across reboot), records epoch + 7-day rollback window, builds the final delta bundle after writers stop (no write slips between staged bundle and cutover), and replaces its Caddy site with a 503 maintenance page so DNS-overlap traffic never reaches stale state. The new server applies the final delta, then activates (service, Caddy with fresh certificate after DNS, fetch timer), prints the single manual DNS step (A and AAAA, lab domain too) and polls the public OAuth metadata endpoint until DNS lands. `moory transfer finish` runs the proof checklist and deletes the one-time key/bundle; `rollback` unfences only with explicit --force confirmation that the new server took no writes (after writes, rollback is a reverse transfer). Two live primaries are impossible by construction: activation is strictly after the fence.

- Transfer PR 3 (one-time link, staged receive): menu option 17 / `moory transfer create-link` runs preflight (dirty projects stop it, with a conscious allow-dirty choice in the menu), then prints one short one-time bootstrap link served through the existing Caddy site via a temporary loopback-only daemon route (no new firewall port; token hashed at rest, 30-minute expiry, bound to the first new-server age recipient, failed-attempt cap). The single command on the new server installs prerequisites, checks out the pinned commit, generates its one-time age key, downloads the encrypted bundle, trial-decrypts and verifies it, installs the pinned version unattended with Caddy deferred, restores state/registry/credentials exactly, and reclones clean projects (dirty clones arrive in the bundle) -- all while the old server stays live primary and nothing on the new server is externally reachable.

- Transfer PR 2 (bundle and manifest): `scripts/transfer.py` builds an `age`-encrypted transfer bundle (recipient = the new server's one-time key; the private key never leaves it) containing install.env with every flag, the project registry, GitHub credential, per-agent identity and OAuth/passkey state (short-lived codes/challenges/access tokens pruned, refresh kept), the legacy token, audit log, deploy keys, fetch-timer state and, when active, the lab tokens/queue snapshot. The versioned manifest pins the source commit and lists every file with size, mode and SHA-256 plus an explicit excludes list; import trial-decrypts and verifies all checksums before writing anything, rejects tampered/incompatible bundles and older epochs, and restores modes/ownership. Dirty or unpushed clones stop the export with a named list by default; `--allow-dirty` transfers the full clone inside the bundle, while clean clones are recloned at the recorded HEAD. No network or freeze yet.

- Transfer PR 1 (unattended install and version pinning): the bootstrap and installer accept `--ref` to install an exact branch/tag/commit and record the resolved commit in `/etc/moory/install-manifest.json` plus `MOORY_SOURCE_REF`/`MOORY_SOURCE_COMMIT` (refreshed by updates); `--unattended --config FILE` installs with no prompts from a root-only (mode 600) allowlisted answer file or the environment, accepting secrets only as paths to root-only secret files, never as values in argv, environment or logs, and validating everything before touching the system. Reinstalls and Caddy reconfiguration now preserve every extra `install.env` key verbatim, so `MOORY_LEGACY_TOKEN_DISABLED` and the tool profile can no longer be silently dropped. `healthcheck.sh` is local by default (service, loopback listener and OAuth metadata, registry, audit) with no legacy-token or public-endpoint dependency; `--public` adds the public checks and skips authenticated MCP checks once the legacy token is disabled. Updates gate on local health always and public health when an endpoint is configured (`MOORY_HEALTHCHECK_PUBLIC=0` for staged servers). Interactive install behaviour is unchanged.

- Fix upgrade from pre-auth installs driven by the old updater (which copies only `server.py`): the server loads `identity.py`/`oauth.py` from the pulled source checkout when they are missing beside it, the unit loads the legacy token from `caddy.env` and migrates the pre-auth Caddy Bearer-only rule before start, `public_base` is derived from the recorded domain, and the CLI gains `moory update` plus working `token`/`oauth` fallbacks.

- OAuth hardening from design review: PRM at root and /mcp paths, no OIDC discovery, offline_access advertised, ChatGPT per-connection redirects, loopback port-insensitive matching, pinned CIMD fallback for known ChatGPT/Claude metadata URLs, Origin checks on browser POSTs, passkey user-verification required, and a 30-second refresh-rotation grace for client races.

- Auth phase C preparation (not executed): migration runbook in `docs/AUTH-MIGRATION-FA.md`, `moory oauth report` for legacy-token usage and failed-auth counts, and preservation of `MOORY_LEGACY_TOKEN_DISABLED` across Caddy reconfiguration. The legacy token stays enabled until the owner updates the server, enrolls a passkey and proves the new connections live.

- Auth phase B: small OAuth 2.1 authorization server inside Moory on the same domain/port for ChatGPT and Claude connectors — Protected Resource and Authorization Server metadata, CIMD and DCR with domain/redirect allowlists, passkey owner login and consent (ChatGPT read-only by default), PKCE S256, resource/audience binding, iss, opaque hashed access tokens, rotating refresh with reuse detection, and revocation. Enrollment via `moory oauth enroll-passkey`.

- Auth phase A: unified in-app agent identity with per-agent hashed tokens (scopes, allowed projects, tool profile, expiry/revoke/rotate), Bearer and x-api-key acceptance, legacy shared token mapped to a temporary legacy identity, identity-aware tool listing/call authorization and audit, failed-auth rate limiting, and a local token CLI. Caddy no longer checks the token; Moory enforces auth so identity reaches audit.

- Complete discoverability: catalog core matches the core profile exactly, catalog all lists every registered tool once (core/git/github/other derived from registration), and capabilities/instructions document cursors, budgets, structured errors, symbol confidence, diff review, CI root causes and commit guards.

- Incremental validation: parse results cached by content hash, `validate_project` gains `scope=changed`, and `apply_change_set` rolls back only for the patch's own findings while reporting pre-existing unrelated breakage separately.

- `inspect_ci_failure` summary now includes up to 3 parsed root causes (pytest, Kotlin/Java compile, Gradle task) with parser/confidence labels, a 3000-character budget and exact evidence offsets into the full log; unknown logs fall back to generic grouping.

- Add deterministic `review_diff` (block: sensitive path, secret in added lines, unsafe path, symlink; warn: deleted/shrunk tests, workflow/lockfile/config, large/binary/executable, new TODO/FIXME, code without test change) and make `apply_change_set` check_only syntax-check the patched post-image in a temp dir without applying or executing repo code.

- Add `find_symbol`, `find_references` and `repo_map`: Python AST definitions/references with exact/name-only/ambiguous confidence, an incremental blob-SHA index, approximate Kotlin/Java outlines (also in `code_outline`), and a character-budgeted repository map. Repository code is parsed, never executed.

- Phase 1a infrastructure: per-project write locks (different projects write in parallel, same project stays serial) with a dedicated audit lock; streaming Git output that keeps the head of stdout, exact byte/character/line counts and process-group timeouts; exact totals with fingerprint cursor pagination and character budgets for search, worker context, tracked-file listing and diff; structured errors (`error_code`/`retryable`/`stage`, GitHub 429 retry hints); `commit_changes` gains optional `expected_head` and subset `paths` guards and returns before/after heads.

- Harden defaults: projects without explicit `write_branches` may write only their registered branch (existing explicit patterns are unchanged); Git hooks/fsmonitor/external diff are disabled and commits use `--no-verify`; sensitive paths are omitted from `git_diff`/`list_tracked_files`; rename/copy/binary/symlink/gitlink patches are rejected by `apply_unified_patch`; GitHub credentials are materialized only for fetch/push; the previously omitted worker-key disclosure test now runs in CI.

- Add extended-regex search (`regex=true`), `ignore_case`, and `path_contains` to `worker_context` search and `search_tracked_code`; describe the summary/evidence/full context levels and search options in tool descriptions, server instructions, and `moory_capabilities` so connected agents can discover them.

- Refresh the Moory terminal menu with grouped, adaptive color styling while preserving option numbers. Show the separate laptop lab connection URL and optionally reveal its token locally in option 6.

- Add an opt-in experimental isolated laptop lab: independently authenticated MCP and relay, restricted VM worker, guarded file operations and optional Python test execution. This is not host isolation and has not yet been validated on a Windows VM or production Ubuntu; the relay sees task data. Existing services are not automatically configured.

- Remove repetitive user-facing magic-phrase challenges: for an explicitly requested operation the agent supplies the technical marker itself. Clarify this in served MCP instructions, capabilities, tool descriptions and repository guidance; retain every operation-marker check, permission, read-only restriction, validator and audit boundary.

- Mask detected credentials in ordinary file reads before pagination and in outbound text/structured data, disclose redaction, retain original-byte SHA guards, and sanitize audit details.
- Fix stale overview maps after staged additions/deletions by fingerprinting tracked-file inventories; reject incomplete inventories and failed clean-status checks.
- Add operator-controlled registration profiles and strict read-only enforcement, with conservative MCP behavior annotations; preserve the full legacy default.
- Add paginated, read-only Python AST outlines and aggregate source/schema/SDK/HTTP/tool diagnostics without payload logging.
- Cache completed-run redacted CI snapshots within bounded memory/TTL, with live authorization and backend-identity/run-revision isolation.
- Add regression and real HTTP coverage for research-derived security, correctness and context improvements; leave deployment/rollback machinery unchanged.

- Compact generated MCP JSON without dropping keys, output schemas or structured content; retain granular tools.
- Add exact UTF-8 multi-file reads, byte-content SHA-256 identities and resumable line/column cursors, including very long lines and CRLF files.
- Hold the reentrant write lock across change-set identity checks, apply, static validation and rollback; validate new text files and remove additions when rollback is required.
- Scan complete bounded CI archives for failures, cap repeated source/assertion context, and expose SHA-guarded full-log pagination rather than silently losing long lines or archive members.
- Disclose Git output truncation and fail static validation closed when its inventory is incomplete.
- Add real-Git concurrency/rollback tests, a 240,000-character CI regression and pinned-SDK Streamable HTTP round-trip coverage.

- New installs default to public HTTPS 8443 (9443 alternative), separately from the local MCP listener; existing endpoints retain 443 unless changed.
- Persist the public port across setup, Caddy, connection display and health checks; preflight both protocols, preserve shared Caddy options, and keep automatic certificates using HTTP-01 on TCP 80.
- Fail closed on endpoint backup errors and roll back newly added UFW rules when endpoint configuration fails.

- Removed the optional ChatGPT MCP OAuth implementation, setup prompts, routes, and documentation. Public MCP access continues to use HTTPS Bearer authentication through Caddy.
- Preserved runtime health-check rollback during updates and both GitHub authentication modes.

## 1.5.0 — 2026-09-07

- Added `github_mark_pull_request_ready` to convert a draft pull request to ready-for-review through GitHub GraphQL.
- The mutation is serialized and audited, requires exact `READY PR #number` confirmation, and is idempotent for pull requests that are already ready.

## 1.4.0 — 2026-08-31

- Projects now default to writing every branch, so a project registered without explicit patterns is no longer locked to its default branch.
- Added `delete_branch` for local and remote branch deletion behind a `DELETE BRANCH <project> <branch>` confirmation; the registered default branch and the checked-out branch stay protected.
- `github_update_repository_settings` can now rename a repository through a validated `name` argument.

## 1.3.1 — 2026-08-31

- Fixed background fetch stopping at an interactive GitHub credential prompt; `scripts/fetch.sh` now authenticates the same way the server does, with a temporary askpass helper, a short-lived token file, and `GIT_TERMINAL_PROMPT=0`.
- Background fetch mints a GitHub App installation token when the install uses App authentication, and otherwise reads the allowlisted fine-grained token path.

## 1.3.0 — 2026-08-31

- Fixed the public endpoint not surviving a reboot: the Caddy service is now enabled during setup.
- The health check now fails when the Moory or Caddy services are not enabled for autostart.
- Added `list_branches` for local and remote branch inventory with commit metadata.
- Added read-only `ref` support to `read_tracked_file`, `list_tracked_files`, `search_tracked_code`, and `recent_commits`, plus `ref` and `compare_to` on `git_diff`.
- Reads from another ref never check out, so the working tree stays untouched and sensitive-path filtering still applies.
- Projects may declare `write_branches` patterns, so writes are no longer limited to a single branch.
- Added `checkout_branch` and `create_branch` behind exact confirmation gates and a clean-tree requirement.
- `sync_project` and `push_project` now act on the checked-out writable branch instead of the registered default.
- The background fetch now retrieves every branch and tag instead of a single branch.
- The setup menu can register extra writable branch patterns for a project.

## 1.2.0 — 2026-08-31

- Expanded curated GitHub coverage across deployments, CI, security, supply chain, collaboration, and administration.
- Kept exact confirmation gates, write locking, audit logging, and the no-delete policy on every new write tool.
- Documented that repository custom property values require organization-owned repositories.
- Documented that GitHub Packages endpoints reject GitHub App installation tokens.
- Documented that classic Projects endpoints are retired and intentionally unsupported.

- Added bounded repository settings inventory and guarded non-destructive updates.
- Added collaborator inventory, pending invitations, and guarded role grants.
- Added repository ruleset inventory and guarded create/update controls.
- Added repository custom property reads and guarded value updates.
- Fixed package inventory for repositories owned by user accounts.
- Added guarded label and milestone management.
- Added pull request reviewer requests and issue assignee workflows.
- Added GitHub Discussions reads, creation, comments, and updates through GraphQL.
- Added merge queue inspection plus guarded enqueue and dequeue controls.
- Preserved the no-delete policy across collaboration tooling.
- Added SPDX SBOM export and organization package inventory reads.
- Added repository attestation reads and guarded Sigstore bundle creation.
- Added guarded dependency snapshot submission with bounded sensitive-content checks.
- Added linked-artifact storage and deployment reads plus guarded writes.
- Added strict SHA-256 digest validation and organization-scoped API routing.
- Added redacted secret-scanning reads, locations, and guarded resolution controls.
- Added code-scanning reads plus guarded dismissal and reopen controls.
- Added Dependabot, code-quality, and delegated bypass-request reads.
- Added repository security advisory reads and guarded draft/update/publish tools.
- Preserved the no-delete policy across all security tooling.
- Added workflow discovery plus guarded enable and disable controls.
- Added guarded GitHub Check Run creation and lifecycle updates.
- Added commit-status reads and guarded status creation.
- Added repository-wide artifact discovery and artifact metadata reads.
- Added guarded deployment reads, creation, and status updates.
- Added deployment-environment inspection and protected configuration updates.
- Added repository and environment Actions variable management with value redaction.
- Added GitHub Pages inspection, configuration, and build requests.

## 1.1.0 — 2026-08-30

- Added authenticated private Git fetch and push support for Quick Mode without storing tokens in remote URLs.
- Preserved available pull request data when optional Checks or status permissions are unavailable.
- Added the bounded `worker_context` tool with `summary`, `evidence`, and `full` escape-hatch levels.
- Added agent-facing capability discovery and explicit context-escalation instructions.
- Added anti-blindness metadata and commit-SHA repository-map caching.
- Added measurable worker benchmarking and safe GitHub permission diagnostics.
- Added a composite CI failure inspector with bounded redacted logs.
- Added patch input normalization and actionable preflight diagnostics.
- Made failed commit staging transactional and recoverable.
- Added transactional tracked-file change sets with validation rollback.
- Added non-mutating release-readiness checks.
- Added repository-map hints for tests, workflows, and configuration files.
- Grouped and deduplicated CI failure evidence with bounded context.
- Added non-executing static validation for Python, JSON, and TOML files.
- Made static validation the default transactional change-set profile.
- Added task-oriented tool discovery profiles without claiming dynamic tool hiding.
- Benchmarked actual serialized baseline and Worker tool payloads with deterministic byte counts.
- Moved the public Quick Setup command to the top of the README.
- Added explicit Ubuntu 24.04 and Python 3.12 installer compatibility gates.

## 1.0.0

- Security audit hardening for bootstrap paths, backups, symlink reads and patch rename/copy metadata.

- Added guarded GitHub write operations for issues, PRs, reviews, workflow runs, and releases.
- Added exact confirmation gates, duplicate prevention, and write secret scanning.
- Verified real GitHub App read/write access by safely closing a stale completed issue.

## 0.3.0

- Added read-only GitHub App adapter for issues, PRs, reviews, Actions logs, artifacts, releases, and assets.

## 0.2.0

- Added restricted Git write workflow: patch check/apply, validation, commit, sync, and push.

## 0.1.0

- Initial read-only Git bridge.
