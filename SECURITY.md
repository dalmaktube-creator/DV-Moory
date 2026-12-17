# Security policy

Report security issues privately to the repository owner. Do not open a public issue containing secrets or exploit details.

## Never commit

- GitHub App private keys
- Bearer tokens
- SSH deploy keys
- Android keystores
- Passwords, API keys, `.env` files, or credential exports

## Supported deployment

Only the latest release is supported. Rotate agent tokens, OAuth connections and the GitHub App key after suspected exposure. GitHub App installation must remain limited to explicitly selected repositories.

## GitHub authentication modes

Moory supports two GitHub credential modes. A GitHub App installation
limited to explicitly selected repositories is preferred. A
fine-grained personal access token (PAT) is also supported: create it
for only the repositories Moory manages, grant only the permissions
the tools you use need, set an expiry, and rotate it before it lapses.
In both modes the credential stays on the server in a root-only file,
is never sent to MCP clients, and must be rotated immediately after
suspected exposure. A PAT acts as its owner, so its repository and
permission scope is the real blast radius if the server is compromised.
