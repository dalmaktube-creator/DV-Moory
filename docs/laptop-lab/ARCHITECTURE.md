# Moory Desktop — design baseline (not production-ready)

## Goal and boundaries
Allow Notion to submit development and test jobs to an explicitly provisioned isolated guest on a Windows laptop through a relay. The existing Moory installation, GitHub credentials, host filesystem and original project remain outside the job environment. No implementation is authorized to expose a general host shell.

## Trust zones
1. Notion client and Moory-facing MCP service: request bounded tasks and retrieve bounded results.
2. Internet-facing relay: broker only, dedicated unprivileged service and isolated credentials. Relay compromise must not grant access to the Windows host or GitHub credentials. TLS ends at the relay unless a separately implemented and validated end-to-end scheme is used; it can observe job content.
3. Laptop guest: dedicated virtual machine with no shared folders, host drives, clipboard or host credentials; explicit transfer of a sanitized project copy, limited resources, auditable actions. Network access limited to explicitly required destinations. Agent initiates outbound authenticated connection; no inbound laptop port or static laptop IP.

## Required security properties
- Independent Notion-side and worker credentials, least privilege, revocation and expiration, secrets never logged. TLS certificate validation. Protect registration against impersonation and replay.
- No arbitrary host command execution; guest workloads may run code only inside the guest, using explicit operations and path confinement. Treat source, build dependencies, outputs and messages as untrusted. Prompt injection is not authority.
- Human-controlled onboarding, start/stop and explicit file transfer; provide clean rollback. Preserve the existing Moory service and unrelated server state.
- Bound job execution time, resource usage, queue size, output, paths and retention; enforce timeouts, cancellation and cleanup. Avoid logging project data and secrets.
- No production exposure until threat review, automated negative tests, authentication and isolation tests succeed. Test client, server, and failure cases before deployment; confirm update and rollback behavior.

## Implemented in the initial experimental preview

Separate MCP and HMAC worker gateway use loopback services and a bounded SQLite job queue. A worker initiates HTTPS polling from a dedicated Windows VM. Restricted file operations, optional fixed unittest execution, a guest GUI, and opt-in installation and Caddy configuration are present. The private relay sees plaintext job data. The VM and network boundaries are operator-provisioned and not automatically verified. See README-FA.md.

## Remaining engineering decisions and validation
- Review the HMAC protocol, key rotation and relay compromise scenarios independently before use with sensitive workloads.
- Select Windows virtualization solution with tested isolation. GPU passthrough on this particular Windows laptop is unverified; begin CPU-only, then test GPU support separately. Windows Sandbox GPU availability does not establish CUDA support.
- Define safe project import/export, artifact size limits, persistence and backup. No drive mounts or automatic access to personal files.
- Independently validate separation and permissions of the separate MCP instance and credentials on a real server.
- Validate systemd/Caddy installation, updates and recovery on a representative non-production server before deployment.

## Credential separation (current preview)

The Desktop API token (`/etc/moory-lab/api.token`) and worker key
(`/etc/moory-lab/worker.key`) are generated independently of main Moory,
loaded only into the two dedicated `moory-lab-*` services, and accepted
nowhere in main Moory; main-Moory/OAuth/GitHub credentials are likewise not
accepted by the Desktop endpoint, whose only tools are the bounded
`lab_submit` / `lab_result` / `lab_execute_signed` queue operations. The
preview is nevertheless **single-user, single-worker, single-queue**: anyone
holding the Desktop token controls that one worker and can read its job
results, so the token must not be shared with another person today.

## Roadmap: Ubuntu Desktop worker (not implemented)

Ubuntu Desktop is not supported yet. Planned, in order:

1. **Linux worker, no screen control:** files, tests and commands inside an
   explicitly shared workspace only, outbound-only connection, same
   isolation rules as the Windows VM worker.
2. **Screen viewing and input:** view/click/type only with the user's
   explicit per-session permission and a visible stop control — through the
   Wayland remote-desktop portal on Wayland, or an explicitly enabled X11
   session; never silently and never outside the approved session.

Multi-user relaying is a prerequisite for sharing, not an add-on: each
person gets a separate identity and token bound to only their own worker
and queue, with independent revocation/expiry and audit. A Desktop token
must never reach main Moory, the owner's repositories or GitHub credentials,
and one user's jobs/results must never be visible to or runnable by
another user. Until that is implemented and tested, the relay stays
single-user.
