# Moory

**Your repositories, on your server, open to the AI you choose — and nothing else.**

Moory is a self-hosted [MCP](https://modelcontextprotocol.io) server that lets AI agents work with explicitly registered Git repositories and a curated set of GitHub APIs. The agent reasons and decides; Moory executes deterministic repository work on your own server, inside allowlists, with guarded writes and a full audit log.

[![CI](https://github.com/dalmaktube-creator/DV-Moory/actions/workflows/ci.yml/badge.svg)](https://github.com/dalmaktube-creator/DV-Moory/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![Ubuntu 22.04/24.04 · Debian 12/13](https://img.shields.io/badge/platform-Ubuntu%2022.04%2F24.04%20%C2%B7%20Debian%2012%2F13-orange.svg)](#quick-start)

## Why Moory

- **One address for every agent.** Muse, ChatGPT, Claude, Claude Code, Codex, Cursor, VS Code, Gemini CLI and Notion AI all connect to the same `https://YOUR_DOMAIN/mcp` endpoint. The built-in `/connect` page shows ready-made instructions for each client.
- **Owner-approved connections.** OAuth clients (ChatGPT, Claude) are approved by you with a one-time code from the management menu or a passkey — read-only by default, write only if you tick it, test execution never granted through OAuth. Developer clients use separate, scoped, revocable per-agent tokens.
- **Guarded writes.** Changes are preflighted, SHA-guarded, statically validated and rolled back on failure. No arbitrary shell, no raw GitHub API paths, no force-push, no history rewrite, no repository deletion.
- **Context that respects your token budget.** Repository overviews and search come in `summary`, `evidence` and `full` levels with exact totals and explicit truncation — never silently hidden matches.
- **Tests before CI.** Moory selects the Python tests affected by a change and can run them in an offline, resource-capped sandbox on the server, so small changes get fast local feedback and full CI stays the final gate.
- **Operated from one menu.** Install, update, transfer to a new server, backups, connection management and health checks live in a single terminal control center: `sudo moory`.

## Quick start

On a fresh Ubuntu 22.04, Ubuntu 24.04, Debian 12 or Debian 13 server:

```bash
curl -fsSL https://raw.githubusercontent.com/dalmaktube-creator/DV-Moory/main/install.sh | sudo bash
```

The installer asks for the data path, public domain, GitHub authentication mode and first repository, then sets up the restricted service user, Python environment, systemd units and Caddy HTTPS. For personal use choose **Quick Mode** (fine-grained GitHub token limited to the repositories Moory may access); **Hardened Mode** uses a GitHub App with short-lived installation tokens.

After installation, everything is managed from the control center:

```bash
sudo moory
```

New installations default to public HTTPS port **8443** (the MCP listener itself stays local on `127.0.0.1:8787`); keep TCP 80 reachable for automatic Let's Encrypt issuance and renewal. Existing installations keep their configured port. Details: [installation guide](docs/INSTALL-FA.md) (Persian).

## Connect an AI

1. In the menu, open **16 Connection info** — it shows your MCP address and the `/connect` page with per-client instructions.
2. Paste the address into your AI client (for ChatGPT: *Plugins → Add custom MCP server*, authentication **OAuth**; for Claude: *Customize → Connectors → Add custom connector*).
3. Approve the connection with the one-time code from **16 → 1 Connect an AI**, or with your passkey. Read-only is the default.
4. Manage or revoke connections any time under **16 Connection info**.

Clients that accept a static token (for example Notion AI or Muse custom connectors) get their own scoped token from the same menu; every agent has a separate identity, scope set and audit trail.

## What agents can do

- **Read with evidence:** tracked-file listing and exact ranged reads with SHA-256 identities and resumable cursors, fixed-text or regex search, symbol/reference lookup, repository maps and code outlines — all bounded, with truncation disclosed.
- **Change safely:** transactional patch application with expected-head/SHA guards, diff review, static validation, per-project write serialization, commits and non-force pushes on allowlisted branches, and a preview-bound discard for recovering a dirty clone.
- **Use GitHub through curated tools:** issues, pull requests and reviews, Actions runs and parsed CI failures, checks, artifacts, releases, deployments, environments, security alerts and more — no arbitrary endpoints, and destructive operations (delete, archive, visibility changes) are intentionally absent.
- **Test locally:** affected-test selection from a static import graph, plus optional sandboxed execution (offline, read-only snapshot, operator-set CPU/RAM caps, one job at a time; disabled until the operator enables it).

## Architecture

```text
AI agents (Muse · ChatGPT · Claude · Codex · Cursor · …)
  -> HTTPS (Caddy) -> Moory MCP server on 127.0.0.1:8787
       -> identity: OAuth 2.1 / per-agent tokens / owner approval
       -> restricted Git adapter      -> registered repositories only
       -> curated GitHub API adapter  -> allowlisted endpoints only
       -> sandboxed test broker       -> offline, capped, opt-in
```

Authentication is enforced inside Moory, not just at the proxy: each connection carries an identity with scopes (`moory:read`, `moory:write`, `moory:execute`), project allowlists and revocation. Secrets are masked in tool output, scanned before writes, and never logged. The service runs as a restricted user under a hardened systemd sandbox.

Moving to a new server is built in: the menu creates a one-time encrypted transfer link, the destination pulls everything itself, checks ports and DNS before freezing the old server, and rolls back cleanly if activation fails. See [transfer guide](docs/TRANSFER-FA.md) (Persian).

## Documentation

Most operator guides are in Persian; the code, menu and this README are in English.

| Guide | What it covers |
|---|---|
| [docs/README.md](docs/README.md) | Documentation index |
| [docs/INSTALL-FA.md](docs/INSTALL-FA.md) | Installation and the management menu |
| [docs/AUTH-MIGRATION-FA.md](docs/AUTH-MIGRATION-FA.md) | Connecting AIs, owner approval, tokens |
| [docs/TRANSFER-FA.md](docs/TRANSFER-FA.md) | Moving Moory to a new server |
| [docs/TEST-EXECUTION-FA.md](docs/TEST-EXECUTION-FA.md) | Sandboxed test execution |
| [docs/SECURITY-FA.md](docs/SECURITY-FA.md) · [SECURITY.md](SECURITY.md) | Security model and reporting |
| [docs/ARCHITECTURE-FA.md](docs/ARCHITECTURE-FA.md) | Architecture |
| [CHANGELOG.md](CHANGELOG.md) | Release history |

An optional, experimental **Moory Desktop** (isolated VM worker behind a relay) is documented separately in [docs/laptop-lab/README-FA.md](docs/laptop-lab/README-FA.md); it is off by default and not required for normal use. Its token and worker key are generated separately from main Moory and grant no access to main Moory, its repositories or its GitHub credentials. The current preview is single-user/single-worker: do not share its token expecting per-person isolation.

**Moory Desktop roadmap (not supported yet):** a Linux worker for Ubuntu Desktop — phase 1, files/tests/commands inside an explicitly shared workspace; phase 2, screen viewing and click/type only with the user's per-session permission (Wayland portal or X11). Before any multi-user use, each person must get a separate identity/token bound to only their own worker and queue, revocable independently, with no cross-user and no main-Moory access.

## Limits, honestly

- Supported platforms: Ubuntu 22.04, Ubuntu 24.04, Debian 12 and Debian 13 (systemd, distribution Python 3.10+). On Ubuntu 22.04, which has no Caddy package, the installer adds Caddy's official signed APT repository; elsewhere Caddy comes from the distribution archive.
- One writing agent per project at a time; parallel reads on separate projects are fine.
- Static validation parses code — it is not a test run. Sandboxed execution covers the Python `python-unit` profile; heavy builds belong in GitHub Actions.
- A few GitHub surfaces are intentionally unsupported (repository deletion/archive/visibility, retired Classic Projects) or need specific credentials (Packages, organization custom properties).

## License

Apache License 2.0. See [LICENSE](LICENSE).
