"""Small OAuth 2.1 authorization server inside Moory (auth phase B).

Single owner, simple owner approval (short one-time code from the Moory
menu, passkey optional), CIMD + DCR client registration with strict
allowlists, PKCE S256, resource/audience binding, opaque hashed access
tokens and rotating refresh tokens with reuse detection. Every client
gets read-only by default; write requires explicit owner consent.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

try:
    from identity import Identity, SCOPES
except ImportError:
    from moory.identity import Identity, SCOPES

# OAuth never issues moory:execute (or admin) in phase 2b: ChatGPT/Claude
# connectors stay read/write at most, and a read-only OAuth client can
# never run repository code.  Execute is a per-agent static-token grant.
OAUTH_SCOPES = ("moory:read", "moory:write")

CIMD_HOSTS = {"chatgpt.com", "claude.ai", "claude.com"}
EXACT_REDIRECTS = {
    "https://chatgpt.com/connector_platform_oauth_redirect",
    "https://claude.ai/api/mcp/auth_callback",
    "https://www.cursor.com/agents/mcp/oauth/callback",
    "http://localhost:8787/callback",
}
ACCESS_TTL = 3600
REFRESH_TTL = 30 * 86400
CODE_TTL = 300
SESSION_TTL = 3600
OWNER_CODE_TTL = 600
OWNER_CODE_MAX_ATTEMPTS = 5


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def public_base() -> str:
    base = os.environ.get("MOORY_PUBLIC_URL", "").rstrip("/")
    if base:
        return base
    # Pre-auth installs have no MOORY_PUBLIC_URL in install.env (the old
    # updater never rewrites it); derive it from the domain settings the
    # old installer did record.
    domain = os.environ.get("MOORY_DOMAIN", "").strip()
    if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?", domain) or ".." in domain:
        return ""
    port = os.environ.get("MOORY_HTTPS_PORT", "443").strip()
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        return ""
    return f"https://{domain}" + ("" if port == "443" else f":{port}")


def redirect_allowed(uri: str) -> bool:
    if uri in EXACT_REDIRECTS:
        return True
    parsed = urllib.parse.urlparse(uri)
    if parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1"}:
        return True
    if re.fullmatch(r"https://chatgpt\.com/connector/oauth/[A-Za-z0-9_-]{1,64}", uri):
        return True
    return False


class OAuthStore:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()

    def _load(self) -> dict[str, Any]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                return raw
        except (OSError, ValueError):
            pass
        return {"clients": {}, "codes": {}, "access": {}, "refresh": {},
                "credentials": [], "enrollment": {}, "challenges": {}}

    def _save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    def mutate(self, fn):
        with self._lock:
            data = self._load()
            result = fn(data)
            self._save(data)
            return result

    def read(self) -> dict[str, Any]:
        with self._lock:
            return self._load()

    # -- owner secret / session -------------------------------------------
    def secret(self) -> bytes:
        def ensure(data):
            if not data.get("session_secret"):
                data["session_secret"] = secrets.token_hex(32)
            return data["session_secret"]
        return self.mutate(ensure).encode()

    def make_session(self) -> str:
        payload = _b64u(json.dumps({"exp": int(time.time()) + SESSION_TTL,
                                     "owner": True}).encode())
        sig = hmac.new(self.secret(), payload.encode(), hashlib.sha256).hexdigest()
        return f"{payload}.{sig}"

    def check_session(self, cookie: str) -> bool:
        try:
            payload, sig = cookie.rsplit(".", 1)
            expected = hmac.new(self.secret(), payload.encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, expected):
                return False
            data = json.loads(_b64u_decode(payload))
            return bool(data.get("owner")) and int(data.get("exp", 0)) > time.time()
        except (ValueError, TypeError):
            return False

    # -- tokens ------------------------------------------------------------
    def issue_tokens(self, client_id: str, agent_id: str, scopes: list[str],
                     resource: str, family: str = "") -> dict[str, Any]:
        scopes = [s for s in scopes if s in OAUTH_SCOPES] or ["moory:read"]
        family = family or secrets.token_hex(8)
        access = f"moory_oauth_{secrets.token_hex(4)}_{secrets.token_urlsafe(32)}"
        refresh = f"moory_refresh_{secrets.token_hex(4)}_{secrets.token_urlsafe(32)}"
        now = time.time()

        def add(data):
            data["access"][_hash(access)] = {
                "client_id": client_id, "agent_id": agent_id, "scopes": scopes,
                "resource": resource, "family": family, "exp": now + ACCESS_TTL}
            data["refresh"][_hash(refresh)] = {
                "client_id": client_id, "agent_id": agent_id, "scopes": scopes,
                "resource": resource, "family": family, "exp": now + REFRESH_TTL,
                "used": False}
            # opportunistic cleanup
            for kind in ("access", "refresh", "codes"):
                data[kind] = {k: v for k, v in data[kind].items()
                              if v.get("exp", 0) > now}
        self.mutate(add)
        return {"access_token": access, "token_type": "Bearer",
                "expires_in": ACCESS_TTL, "refresh_token": refresh,
                "scope": " ".join(scopes)}

    def authenticate_access(self, token: str, resource: str) -> Identity | None:
        if not token.startswith("moory_oauth_"):
            return None
        record = self.read()["access"].get(_hash(token))
        if not record or record.get("exp", 0) <= time.time():
            return None
        if resource and record.get("resource") != resource:
            return None
        # Strip anything OAuth must never carry, even from a stored
        # record written by older/other code (execute, admin).
        scopes = [s for s in record.get("scopes", []) if s in OAUTH_SCOPES]
        return Identity(agent_id=str(record.get("agent_id", "oauth")),
                        display_name=str(record.get("agent_id", "oauth")),
                        auth_method="oauth", scopes=scopes, projects=["*"],
                        tool_profile="all",
                        read_only="moory:write" not in scopes,
                        token_id=_hash(token)[:8],
                        client_id=str(record.get("client_id", ""))[:120])

    def revoke(self, token: str) -> None:
        def drop(data):
            digest = _hash(token)
            record = data["access"].pop(digest, None) or data["refresh"].pop(digest, None)
            if record:
                family = record.get("family")
                data["access"] = {k: v for k, v in data["access"].items()
                                  if v.get("family") != family}
                data["refresh"] = {k: v for k, v in data["refresh"].items()
                                   if v.get("family") != family}
        self.mutate(drop)


# -- minimal CBOR (COSE public keys) ---------------------------------------

def _cbor(data: bytes, pos: int = 0) -> tuple[Any, int]:
    first = data[pos]
    pos += 1
    major, info = first >> 5, first & 31
    if info < 24:
        value = info
    elif info == 24:
        value = data[pos]; pos += 1
    elif info == 25:
        value = int.from_bytes(data[pos:pos + 2], "big"); pos += 2
    elif info == 26:
        value = int.from_bytes(data[pos:pos + 4], "big"); pos += 4
    elif info == 27:
        value = int.from_bytes(data[pos:pos + 8], "big"); pos += 8
    else:
        raise ValueError("unsupported CBOR")
    if major == 0:
        return value, pos
    if major == 1:
        return -1 - value, pos
    if major == 2:
        return data[pos:pos + value], pos + value
    if major == 3:
        return data[pos:pos + value].decode(), pos + value
    if major == 4:
        items = []
        for _ in range(value):
            item, pos = _cbor(data, pos)
            items.append(item)
        return items, pos
    if major == 5:
        mapping = {}
        for _ in range(value):
            key, pos = _cbor(data, pos)
            item, pos = _cbor(data, pos)
            mapping[key] = item
        return mapping, pos
    if major == 7:
        return {20: False, 21: True, 22: None}.get(value, value), pos
    raise ValueError("unsupported CBOR major type")


def _cose_public_key(cose: dict) -> Any:
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
    kty, alg = cose.get(1), cose.get(3)
    if kty == 2 and alg == -7:  # EC2 ES256
        curve = {1: ec.SECP256R1(), 2: ec.SECP384R1(), 3: ec.SECP521R1()}[cose[-1]]
        return ec.EllipticCurvePublicNumbers(
            int.from_bytes(cose[-2], "big"), int.from_bytes(cose[-3], "big"),
            curve).public_key()
    if kty == 1 and alg == -8:  # OKP EdDSA
        return ed25519.Ed25519PublicKey.from_public_bytes(cose[-2])
    if kty == 3 and alg in (-257, -258, -259):  # RSA
        return rsa.RSAPublicNumbers(
            int.from_bytes(cose[-2], "big"),
            int.from_bytes(cose[-1], "big")).public_key()
    raise ValueError("unsupported credential key type")


def _verify_signature(public_key: Any, signature: bytes, signed: bytes) -> None:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
    if isinstance(public_key, Ed25519PublicKey):
        public_key.verify(signature, signed)
    elif isinstance(public_key, RSAPublicKey):
        public_key.verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
    else:
        public_key.verify(signature, signed, ec.ECDSA(hashes.SHA256()))


def _parse_auth_data(auth_data: bytes, rp_id: str) -> dict[str, Any]:
    if len(auth_data) < 37:
        raise ValueError("authenticator data too short")
    if not hmac.compare_digest(auth_data[:32], hashlib.sha256(rp_id.encode()).digest()):
        raise ValueError("rpId hash mismatch")
    flags = auth_data[32]
    if not flags & 0x01:
        raise ValueError("user presence required")
    if not flags & 0x04:
        raise ValueError("user verification required")
    result: dict[str, Any] = {"flags": flags,
                              "sign_count": int.from_bytes(auth_data[33:37], "big")}
    if flags & 0x40:  # attested credential data
        cred_len = int.from_bytes(auth_data[53:55], "big")
        result["credential_id"] = auth_data[55:55 + cred_len]
        cose, _ = _cbor(auth_data, 55 + cred_len)
        result["cose"] = cose
    return result


def _check_client_data(client_data: bytes, expected_type: str, challenge: str,
                       origin: str) -> None:
    data = json.loads(client_data)
    if data.get("type") != expected_type:
        raise ValueError("clientData type mismatch")
    if not hmac.compare_digest(str(data.get("challenge", "")), challenge):
        raise ValueError("challenge mismatch")
    if origin and data.get("origin") != origin:
        raise ValueError("origin mismatch")


# -- HTTP handling ----------------------------------------------------------

class OAuthHandler:
    def __init__(self, store: OAuthStore, audit_fn=None):
        self.store = store
        self.audit = audit_fn or (lambda *a: None)
        self._cimd_cache: dict[str, tuple[float, dict]] = {}
        self._register_hits: dict[str, list[float]] = {}

    @property
    def base(self) -> str:
        return public_base()

    @property
    def resource(self) -> str:
        return f"{self.base}/mcp" if self.base else ""

    @property
    def rp_id(self) -> str:
        return urllib.parse.urlparse(self.base).hostname or "localhost"

    async def handle(self, scope, receive, send) -> bool:
        path = scope.get("path", "")
        method = scope.get("method", "GET")
        if path in {"/.well-known/oauth-protected-resource/mcp",
                    "/.well-known/oauth-protected-resource"}:
            await self._json(send, 200, {
                "resource": self.resource,
                "authorization_servers": [self.base],
                "scopes_supported": ["moory:read", "moory:write"],
                "bearer_methods_supported": ["header"],
                "resource_name": "DV-Moory"})
            return True
        if path == "/.well-known/oauth-authorization-server":
            await self._json(send, 200, {
                "issuer": self.base,
                "authorization_endpoint": f"{self.base}/oauth/authorize",
                "token_endpoint": f"{self.base}/oauth/token",
                "registration_endpoint": f"{self.base}/oauth/register",
                "revocation_endpoint": f"{self.base}/oauth/revoke",
                "response_types_supported": ["code"],
                "response_modes_supported": ["query"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none"],
                "revocation_endpoint_auth_methods_supported": ["none"],
                "scopes_supported": ["moory:read", "moory:write", "offline_access"],
                "client_id_metadata_document_supported": True,
                "authorization_response_iss_parameter_supported": True})
            return True
        if path == "/oauth/register" and method == "POST":
            await self._register(scope, receive, send)
            return True
        if path == "/oauth/authorize" and method == "GET":
            await self._authorize_page(scope, send)
            return True
        if path == "/oauth/authorize" and method == "POST":
            await self._authorize_submit(scope, receive, send)
            return True
        if path == "/connect" and method == "GET":
            await self._connect_page(send)
            return True
        if path == "/oauth/owner-code/verify" and method == "POST":
            await self._owner_code_verify(scope, receive, send)
            return True
        if path == "/oauth/token" and method == "POST":
            await self._token(scope, receive, send)
            return True
        if path == "/oauth/revoke" and method == "POST":
            form = await self._form(receive)
            self.store.revoke(form.get("token", ""))
            await self._json(send, 200, {})
            return True
        if path == "/oauth/enroll" and method == "GET":
            await self._enroll_page(scope, send)
            return True
        if path.startswith("/oauth/passkey/") and method == "POST":
            await self._passkey(scope, receive, send)
            return True
        return False

    # helpers
    @staticmethod
    async def _body(receive) -> bytes:
        chunks, total = [], 0
        while True:
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                total += len(chunk)
                if total > 65536:
                    raise ValueError("body too large")
                chunks.append(chunk)
                if not message.get("more_body"):
                    break
        return b"".join(chunks)

    async def _form(self, receive) -> dict[str, str]:
        raw = await self._body(receive)
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw.decode()).items()}

    @staticmethod
    async def _json(send, status: int, payload: dict, headers=None) -> None:
        body = json.dumps(payload).encode()
        hdrs = [(b"content-type", b"application/json"),
                (b"cache-control", b"no-store"),
                (b"content-length", str(len(body)).encode())]
        for key, value in (headers or {}).items():
            hdrs.append((key.encode(), value.encode()))
        await send({"type": "http.response.start", "status": status, "headers": hdrs})
        await send({"type": "http.response.body", "body": body})

    @staticmethod
    async def _html(send, status: int, text: str, headers=None) -> None:
        body = text.encode()
        hdrs = [(b"content-type", b"text/html; charset=utf-8"),
                (b"cache-control", b"no-store"),
                (b"content-security-policy",
                 b"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'self'"),
                (b"content-length", str(len(body)).encode())]
        for key, value in (headers or {}).items():
            hdrs.append((key.encode(), value.encode()))
        await send({"type": "http.response.start", "status": status, "headers": hdrs})
        await send({"type": "http.response.body", "body": body})

    @staticmethod
    def _headers(scope) -> dict[str, str]:
        return {k.decode("latin-1").lower(): v.decode("latin-1")
                for k, v in scope.get("headers", [])}

    def _session_ok(self, scope) -> bool:
        cookie = self._headers(scope).get("cookie", "")
        for part in cookie.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "moory_owner":
                return self.store.check_session(value)
        return False

    # clients
    def resolve_client(self, client_id: str) -> dict[str, Any] | None:
        if client_id.startswith("https://"):
            return self._cimd_client(client_id)
        return self.store.read()["clients"].get(client_id)

    def _cimd_client(self, url: str) -> dict[str, Any] | None:
        parsed = urllib.parse.urlparse(url)
        if parsed.hostname not in CIMD_HOSTS or parsed.scheme != "https":
            return None
        cached = self._cimd_cache.get(url)
        if cached and time.time() - cached[0] < 3600:
            return cached[1]
        try:
            request = urllib.request.Request(url, headers={"Accept": "application/json"})
            opener = urllib.request.build_opener(_NoRedirect())
            with opener.open(request, timeout=5) as response:
                raw = response.read(65537)
            if len(raw) > 65536:
                return None
            doc = json.loads(raw)
        except Exception:
            pinned = {
                "https://chatgpt.com/oauth/client.json": {
                    "client_id": url, "client_name": "ChatGPT",
                    "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
                    "cimd": True},
                "https://claude.ai/oauth/mcp-oauth-client-metadata": {
                    "client_id": url, "client_name": "Claude",
                    "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                    "cimd": True},
                "https://claude.ai/oauth/claude-code-client-metadata": {
                    "client_id": url, "client_name": "Claude Code",
                    "redirect_uris": ["http://localhost/callback",
                                      "http://127.0.0.1/callback"],
                    "cimd": True},
            }
            return pinned.get(url)
        if doc.get("client_id") != url:
            return None
        redirects = [u for u in doc.get("redirect_uris", []) if isinstance(u, str)]
        if not redirects or not all(redirect_allowed(u) for u in redirects):
            return None
        client = {"client_id": url, "client_name": str(doc.get("client_name", url))[:80],
                  "redirect_uris": redirects, "cimd": True}
        self._cimd_cache[url] = (time.time(), client)
        return client

    async def _register(self, scope, receive, send) -> None:
        client_ip = str((scope.get("client") or ("",))[0])
        now = time.time()
        hits = [t for t in self._register_hits.get(client_ip, []) if now - t < 3600]
        if len(hits) >= 10:
            await self._json(send, 429, {"error": "too_many_registrations"})
            return
        hits.append(now)
        self._register_hits[client_ip] = hits
        try:
            doc = json.loads(await self._body(receive))
        except ValueError:
            await self._json(send, 400, {"error": "invalid_client_metadata"})
            return
        redirects = doc.get("redirect_uris") or []
        if (not isinstance(redirects, list) or not redirects or len(redirects) > 5
                or not all(isinstance(u, str) and redirect_allowed(u) for u in redirects)):
            await self._json(send, 400, {"error": "invalid_redirect_uri"})
            return
        client_id = f"moory-client-{secrets.token_hex(8)}"
        client = {"client_id": client_id,
                  "client_name": str(doc.get("client_name", "MCP client"))[:80],
                  "redirect_uris": redirects, "cimd": False,
                  "created_at": _now().isoformat()}

        def add(data):
            if len(data["clients"]) >= 100:
                return False
            data["clients"][client_id] = client
            return True
        if not self.store.mutate(add):
            await self._json(send, 429, {"error": "too_many_clients"})
            return
        self.audit("oauth_register", "", True, f"client={client['client_name']}")
        await self._json(send, 201, {
            "client_id": client_id, "client_name": client["client_name"],
            "redirect_uris": redirects,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none"})

    # authorize
    def _validate_authorize(self, params: dict[str, str]) -> tuple[dict | None, str]:
        if params.get("response_type") != "code":
            return None, "unsupported_response_type"
        client = self.resolve_client(params.get("client_id", ""))
        if client is None:
            return None, "invalid_client"
        redirect_uri = params.get("redirect_uri", "")
        if redirect_uri not in client["redirect_uris"]:
            def loopback_key(uri: str):
                parsed = urllib.parse.urlparse(uri)
                if parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1"}:
                    return (parsed.hostname, parsed.path)
                return None
            key = loopback_key(redirect_uri)
            if not key or key not in {loopback_key(u) for u in client["redirect_uris"]}:
                return None, "invalid_redirect_uri"
        if params.get("code_challenge_method") != "S256" or not params.get("code_challenge"):
            return None, "invalid_request: PKCE S256 required"
        resource = params.get("resource", "")
        if resource and self.resource and resource != self.resource:
            return None, "invalid_target"
        scopes = [s for s in params.get("scope", "moory:read").split() if s in OAUTH_SCOPES]
        if not scopes:
            scopes = ["moory:read"]
        return {"client": client, "scopes": scopes}, ""

    async def _authorize_page(self, scope, send) -> None:
        params = {k: v[0] for k, v in urllib.parse.parse_qs(
            scope.get("query_string", b"").decode()).items()}
        valid, error = self._validate_authorize(params)
        if valid is None:
            await self._html(send, 400, f"<h1>Moory OAuth</h1><p>{html.escape(error)}</p>")
            return
        client = valid["client"]
        hidden = "".join(
            f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(v)}">'
            for k, v in params.items())
        page = f"""<!doctype html><html><head><meta charset=utf-8>
<title>Moory — authorize</title></head><body>
<h1>Authorize {html.escape(client['client_name'])}</h1>
<p>This client asks to connect to your Moory server.</p>
<div id=login>
<p>Owner approval: in the Moory menu choose <b>16 Connection info</b>, then <b>1 Connect an AI</b>,
then type the short code here. It works once and expires in 10 minutes.</p>
<input id=ownercode inputmode=numeric autocomplete=one-time-code
 placeholder="8-digit code" maxlength=9>
<button id=codego type=button>Approve with code</button>
<p>Optional: <button id=passkey type=button>Sign in with passkey</button></p>
<p id=status></p></div>
<form method=post action=/oauth/authorize id=consent>
{hidden}
<label><input type=checkbox name=scope_read checked disabled> Read (moory:read)</label><br>
<label><input type=checkbox name=scope_write> Write (moory:write) — off by default</label><br>
<button name=decision value=approve>Approve</button>
<button name=decision value=deny>Decline</button>
</form>
<script>
document.getElementById('codego').onclick=async()=>{{
 const status=document.getElementById('status');
 try{{
  const code=document.getElementById('ownercode').value.trim();
  const res=await fetch('/oauth/owner-code/verify',{{method:'POST',
   headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{code}})}});
  status.textContent=res.ok?'Approved. Now choose access and press Approve.':'Code is wrong or expired. Get a new code from the Moory menu.';
 }}catch(e){{status.textContent='Approval failed: '+e.message;}}
}};
const b64u=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));
const enc=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
document.getElementById('passkey').onclick=async()=>{{
 const status=document.getElementById('status');
 try{{
  const opts=await (await fetch('/oauth/passkey/authenticate/options',{{method:'POST'}})).json();
  opts.challenge=b64u(opts.challenge);
  opts.allowCredentials=(opts.allowCredentials||[]).map(c=>({{...c,id:b64u(c.id)}}));
  const cred=await navigator.credentials.get({{publicKey:opts}});
  const body={{id:cred.id,response:{{clientDataJSON:enc(cred.response.clientDataJSON),
    authenticatorData:enc(cred.response.authenticatorData),signature:enc(cred.response.signature)}}}};
  const res=await fetch('/oauth/passkey/authenticate/verify',{{method:'POST',
    headers:{{'Content-Type':'application/json'}},body:JSON.stringify(body)}});
  status.textContent=res.ok?'Signed in. Now choose access and press Approve.':'Passkey sign-in failed.';
 }}catch(e){{status.textContent='Passkey sign-in failed: '+e.message;}}
}};
</script></body></html>"""
        await self._html(send, 200, page)

    async def _authorize_submit(self, scope, receive, send) -> None:
        if self.base and self._headers(scope).get("origin") not in {None, self.base}:
            await self._html(send, 403, "<h1>Cross-origin request rejected</h1>")
            return
        form = await self._form(receive)
        if not self._session_ok(scope):
            await self._html(send, 401, "<h1>Approve with the owner code first</h1><p>Moory menu: 16 Connection info, then 1 Connect an AI.</p>")
            return
        valid, error = self._validate_authorize(form)
        if valid is None:
            await self._html(send, 400, f"<h1>Moory OAuth</h1><p>{html.escape(error)}</p>")
            return
        redirect = form["redirect_uri"]
        query = {"iss": self.base}
        if form.get("state"):
            query["state"] = form["state"]
        if form.get("decision") != "approve":
            query["error"] = "access_denied"
            await self._redirect(send, redirect, query)
            return
        scopes = ["moory:read"]
        if form.get("scope_write"):
            scopes.append("moory:write")
        code = secrets.token_urlsafe(32)
        client = valid["client"]
        agent_id = ("chatgpt" if "chatgpt.com" in str(client["client_id"])
                    else "claude" if "claude" in str(client["client_id"]).lower()
                    else re.sub(r"[^a-z0-9_-]", "-", client["client_name"].lower())[:32]
                    or "oauth-client")

        def add(data):
            data["codes"][_hash(code)] = {
                "client_id": client["client_id"], "agent_id": agent_id,
                "redirect_uri": redirect, "scopes": scopes,
                "code_challenge": form["code_challenge"],
                "resource": self.resource, "exp": time.time() + CODE_TTL}
        self.store.mutate(add)
        self.audit("oauth_authorize", "", True,
                   f"client={client['client_name']} scopes={','.join(scopes)}")
        query["code"] = code
        await self._redirect(send, redirect, query)

    async def _owner_code_verify(self, scope, receive, send) -> None:
        if self.base and self._headers(scope).get("origin") not in {None, self.base}:
            await self._json(send, 403, {"error": "cross-origin request rejected"})
            return
        try:
            doc = json.loads(await self._body(receive) or b"{}")
        except ValueError:
            doc = {}
        code = re.sub(r"[^0-9]", "", str(doc.get("code", "")))
        outcome: dict[str, Any] = {}

        def check(data):
            record = data.get("owner_code") or {}
            if (not record or record.get("exp", 0) <= time.time()
                    or int(record.get("attempts", 0)) >= OWNER_CODE_MAX_ATTEMPTS):
                data["owner_code"] = {}
                outcome["ok"] = False
                return
            if code and hmac.compare_digest(str(record.get("hash", "")), _hash(code)):
                data["owner_code"] = {}
                outcome["ok"] = True
                return
            record["attempts"] = int(record.get("attempts", 0)) + 1
            if record["attempts"] >= OWNER_CODE_MAX_ATTEMPTS:
                data["owner_code"] = {}
            else:
                data["owner_code"] = record
            outcome["ok"] = False
        self.store.mutate(check)
        self.audit("owner_code_login", "", bool(outcome.get("ok")), "")
        if not outcome.get("ok"):
            await self._json(send, 401, {"error": "invalid or expired code"})
            return
        cookie = (f"moory_owner={self.store.make_session()}; Path=/oauth; "
                  "HttpOnly; Secure; SameSite=Lax; Max-Age=3600")
        await self._json(send, 200, {"ok": True}, {"Set-Cookie": cookie})

    async def _connect_page(self, send) -> None:
        base = html.escape(self.base or "https://YOUR-MOORY-DOMAIN")
        mcp = f"{base}/mcp"
        page = f"""<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Connect an AI to Moory</title>
<style>body{{font-family:system-ui,sans-serif;max-width:760px;margin:24px auto;padding:0 16px;line-height:1.55}}
code,pre{{background:#f2f2f2;border-radius:6px}}code{{padding:2px 6px}}pre{{padding:12px;overflow:auto}}
.card{{border:1px solid #ddd;border-radius:12px;padding:14px 16px;margin:14px 0}}</style></head><body>
<h1>Connect an AI to Moory</h1>
<p>One address for every AI:</p><pre>{mcp}</pre>
<p><b>Safe default:</b> read-only. Write is off unless you tick it while approving.
No passkey is required: when an AI asks to connect, open the Moory menu,
choose <b>16 Connection info</b>, then <b>1 Connect an AI</b>, and type the short one-time code on the approval page.</p>
<div class=card><h2>ChatGPT / Claude</h2>
<p>Add a custom connector / custom MCP server and paste only this URL:</p><pre>{mcp}</pre>
<p>Then approve with the owner code. No token to copy.</p></div>
<div class=card><h2>Claude Code</h2><pre>claude mcp add --transport http moory {mcp}</pre>
<p>Then run <code>/mcp</code> and sign in in the browser with the owner code.</p></div>
<div class=card><h2>Codex</h2><p>Add to <code>~/.codex/config.toml</code>:</p>
<pre>[mcp_servers.moory]
url = "{mcp}"</pre><p>Then run <code>codex mcp login moory</code> and approve with the owner code.</p></div>
<div class=card><h2>Cursor / VS Code</h2><p>Add this MCP server entry:</p>
<pre>{{"mcpServers":{{"moory":{{"url":"{mcp}"}}}}}}</pre>
<p>Cursor: <code>~/.cursor/mcp.json</code>. VS Code: <code>.vscode/mcp.json</code>
(use <code>"servers"</code> instead of <code>"mcpServers"</code> there).
Sign in in the browser with the owner code when asked.</p></div>
<div class=card><h2>Gemini CLI</h2><p>Add to <code>~/.gemini/settings.json</code>:</p>
<pre>{{"mcpServers":{{"moory":{{"httpUrl":"{mcp}"}}}}}}</pre>
<p>Then run <code>/mcp auth moory</code> and approve with the owner code.</p></div>
<div class=card><h2>Other MCP clients / Muse</h2>
<p>Use the same URL with OAuth if the client supports it. If it only accepts a
fixed token, create a separate limited token in the Moory menu/server
(<code>moory token create NAME --scopes moory:read --projects '*'</code>)
and paste it only into that client's private token form — never into chat.</p></div>
</body></html>"""
        await self._html(send, 200, page)

    @staticmethod
    async def _redirect(send, uri: str, query: dict) -> None:
        location = uri + ("&" if "?" in uri else "?") + urllib.parse.urlencode(query)
        await send({"type": "http.response.start", "status": 302,
                    "headers": [(b"location", location.encode()),
                                (b"cache-control", b"no-store"),
                                (b"content-length", b"0")]})
        await send({"type": "http.response.body", "body": b""})

    async def _token(self, scope, receive, send) -> None:
        form = await self._form(receive)
        grant = form.get("grant_type", "")
        resource = form.get("resource", "")
        if resource and self.resource and resource != self.resource:
            await self._json(send, 400, {"error": "invalid_target"})
            return
        if grant == "authorization_code":
            code_hash = _hash(form.get("code", ""))

            def pop_code(data):
                return data["codes"].pop(code_hash, None)
            record = self.store.mutate(pop_code)
            verifier = form.get("code_verifier", "")
            challenge = _b64u(hashlib.sha256(verifier.encode()).digest())
            if (not record or record.get("exp", 0) <= time.time()
                    or record.get("client_id") != form.get("client_id")
                    or record.get("redirect_uri") != form.get("redirect_uri")
                    or not hmac.compare_digest(challenge, record.get("code_challenge", ""))):
                await self._json(send, 400, {"error": "invalid_grant"})
                return
            tokens = self.store.issue_tokens(
                record["client_id"], record["agent_id"], record["scopes"],
                record.get("resource") or self.resource)
            self.audit("oauth_token", "", True, f"agent={record['agent_id']}")
            await self._json(send, 200, tokens)
            return
        if grant == "refresh_token":
            digest = _hash(form.get("refresh_token", ""))
            outcome: dict[str, Any] = {}

            def rotate(data):
                record = data["refresh"].get(digest)
                if not record or record.get("exp", 0) <= time.time():
                    outcome["error"] = "invalid_grant"
                    return
                if record.get("used"):
                    if time.time() - float(record.get("used_at", 0)) <= 30:
                        outcome["record"] = dict(record)
                        outcome["grace"] = True
                        return
                    family = record.get("family")
                    data["access"] = {k: v for k, v in data["access"].items()
                                      if v.get("family") != family}
                    data["refresh"] = {k: v for k, v in data["refresh"].items()
                                       if v.get("family") != family}
                    outcome["error"] = "refresh_token_reuse"
                    return
                if record.get("client_id") != form.get("client_id"):
                    outcome["error"] = "invalid_grant"
                    return
                record["used"] = True
                record["used_at"] = time.time()
                outcome["record"] = dict(record)
            self.store.mutate(rotate)
            if "error" in outcome:
                self.audit("oauth_refresh_rejected", "", False, outcome["error"])
                await self._json(send, 400, {"error": "invalid_grant"})
                return
            record = outcome["record"]
            tokens = self.store.issue_tokens(
                record["client_id"], record["agent_id"], record["scopes"],
                record.get("resource") or self.resource, family=record["family"])
            await self._json(send, 200, tokens)
            return
        await self._json(send, 400, {"error": "unsupported_grant_type"})

    # passkey
    def _challenge(self, kind: str) -> str:
        challenge = _b64u(secrets.token_bytes(32))

        def add(data):
            data["challenges"] = {k: v for k, v in data["challenges"].items()
                                  if v.get("exp", 0) > time.time()}
            data["challenges"][challenge] = {"kind": kind, "exp": time.time() + 300}
        self.store.mutate(add)
        return challenge

    def _consume_challenge(self, challenge: str, kind: str) -> bool:
        def pop(data):
            record = data["challenges"].pop(challenge, None)
            return bool(record and record.get("kind") == kind
                        and record.get("exp", 0) > time.time())
        return self.store.mutate(pop)

    async def _enroll_page(self, scope, send) -> None:
        page = """<!doctype html><html><head><meta charset=utf-8>
<title>Moory — enroll passkey</title></head><body>
<h1>Enroll owner passkey</h1>
<p>Enter the one-time enrollment code from <code>moory token enroll-passkey</code>.</p>
<input id=code placeholder="enrollment code">
<button id=go type=button>Create passkey</button><p id=status></p>
<script>
const b64u=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));
const enc=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
document.getElementById('go').onclick=async()=>{
 const status=document.getElementById('status');
 try{
  const code=document.getElementById('code').value.trim();
  const opts=await (await fetch('/oauth/passkey/register/options',{method:'POST',
    headers:{'Content-Type':'application/json'},body:JSON.stringify({code})})).json();
  if(opts.error) throw new Error(opts.error);
  opts.challenge=b64u(opts.challenge); opts.user.id=b64u(opts.user.id);
  const cred=await navigator.credentials.create({publicKey:opts});
  const body={code,id:cred.id,response:{clientDataJSON:enc(cred.response.clientDataJSON),
    attestationObject:enc(cred.response.attestationObject)}};
  const res=await fetch('/oauth/passkey/register/verify',{method:'POST',
    headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  status.textContent=res.ok?'Passkey enrolled.':'Enrollment failed.';
 }catch(e){status.textContent='Enrollment failed: '+e.message;}
};
</script></body></html>"""
        await self._html(send, 200, page)

    async def _passkey(self, scope, receive, send) -> None:
        if self.base and self._headers(scope).get("origin") not in {None, self.base}:
            await self._json(send, 403, {"error": "cross-origin request rejected"})
            return
        path = scope.get("path", "")
        try:
            doc = json.loads(await self._body(receive) or b"{}")
        except ValueError:
            doc = {}
        if path == "/oauth/passkey/register/options":
            if not self._enrollment_valid(str(doc.get("code", ""))):
                await self._json(send, 403, {"error": "invalid enrollment code"})
                return
            await self._json(send, 200, {
                "challenge": self._challenge("register"),
                "rp": {"id": self.rp_id, "name": "Moory"},
                "user": {"id": _b64u(b"moory-owner"), "name": "owner",
                         "displayName": "Moory owner"},
                "pubKeyCredParams": [{"type": "public-key", "alg": -7},
                                     {"type": "public-key", "alg": -8},
                                     {"type": "public-key", "alg": -257}],
                "authenticatorSelection": {"residentKey": "preferred",
                                           "userVerification": "required"},
                "timeout": 300000, "attestation": "none"})
            return
        if path == "/oauth/passkey/register/verify":
            ok = self._verify_registration(doc)
            self.audit("passkey_enroll", "", ok, "")
            await self._json(send, 200 if ok else 400,
                             {"ok": ok} if ok else {"error": "registration failed"})
            return
        if path == "/oauth/passkey/authenticate/options":
            credentials = self.store.read()["credentials"]
            await self._json(send, 200, {
                "challenge": self._challenge("authenticate"),
                "rpId": self.rp_id, "timeout": 300000,
                "userVerification": "required",
                "allowCredentials": [{"type": "public-key", "id": c["id"]}
                                     for c in credentials]})
            return
        if path == "/oauth/passkey/authenticate/verify":
            ok = self._verify_assertion(doc)
            self.audit("passkey_login", "", ok, "")
            if not ok:
                await self._json(send, 401, {"error": "authentication failed"})
                return
            cookie = (f"moory_owner={self.store.make_session()}; Path=/oauth; "
                      "HttpOnly; Secure; SameSite=Lax; Max-Age=3600")
            await self._json(send, 200, {"ok": True}, {"Set-Cookie": cookie})
            return
        await self._json(send, 404, {"error": "not found"})

    def _enrollment_valid(self, code: str) -> bool:
        record = self.store.read().get("enrollment", {})
        return bool(code and record.get("exp", 0) > time.time()
                    and hmac.compare_digest(str(record.get("hash", "")), _hash(code)))

    def _verify_registration(self, doc: dict) -> bool:
        try:
            if not self._enrollment_valid(str(doc.get("code", ""))):
                return False
            client_data = _b64u_decode(doc["response"]["clientDataJSON"])
            challenge = json.loads(client_data)["challenge"]
            if not self._consume_challenge(challenge, "register"):
                return False
            _check_client_data(client_data, "webauthn.create", challenge, self.base)
            attestation, _ = _cbor(_b64u_decode(doc["response"]["attestationObject"]))
            parsed = _parse_auth_data(attestation["authData"], self.rp_id)
            cose = parsed["cose"]
            _cose_public_key(cose)  # validate supported key
            credential = {"id": _b64u(parsed["credential_id"]),
                          "cose": {str(k): (_b64u(v) if isinstance(v, bytes) else v)
                                   for k, v in cose.items()},
                          "sign_count": parsed["sign_count"],
                          "created_at": _now().isoformat()}

            def add(data):
                data["credentials"] = [c for c in data["credentials"]
                                       if c["id"] != credential["id"]]
                data["credentials"].append(credential)
                data["enrollment"] = {}
            self.store.mutate(add)
            return True
        except Exception:
            return False

    def _verify_assertion(self, doc: dict) -> bool:
        try:
            credential = next((c for c in self.store.read()["credentials"]
                               if c["id"] == doc.get("id")), None)
            if credential is None:
                return False
            client_data = _b64u_decode(doc["response"]["clientDataJSON"])
            challenge = json.loads(client_data)["challenge"]
            if not self._consume_challenge(challenge, "authenticate"):
                return False
            _check_client_data(client_data, "webauthn.get", challenge, self.base)
            auth_data = _b64u_decode(doc["response"]["authenticatorData"])
            parsed = _parse_auth_data(auth_data, self.rp_id)
            cose = {int(k): (_b64u_decode(v) if isinstance(v, str) and int(k) < 0 else v)
                    for k, v in credential["cose"].items()}
            public_key = _cose_public_key(cose)
            signed = auth_data + hashlib.sha256(client_data).digest()
            _verify_signature(public_key, _b64u_decode(doc["response"]["signature"]), signed)
            if parsed["sign_count"] and credential.get("sign_count", 0) \
                    and parsed["sign_count"] <= credential["sign_count"]:
                return False

            def update(data):
                for item in data["credentials"]:
                    if item["id"] == credential["id"]:
                        item["sign_count"] = parsed["sign_count"]
            self.store.mutate(update)
            return True
        except Exception:
            return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def main(argv: list[str] | None = None) -> int:
    root = Path(os.environ.get("MOORY_ROOT", "/srv/moory"))
    parser = argparse.ArgumentParser(prog="moory-oauth")
    parser.add_argument("--store", default=str(root / "state/oauth.json"))
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("enroll-passkey")
    sub.add_parser("approve-code")
    sub.add_parser("connect")
    sub.add_parser("list-clients")
    sub.add_parser("report")
    revoke = sub.add_parser("revoke-client")
    revoke.add_argument("client_id")
    args = parser.parse_args(argv)
    store = OAuthStore(Path(args.store))
    if args.command == "enroll-passkey":
        code = secrets.token_urlsafe(18)

        def add(data):
            data["enrollment"] = {"hash": _hash(code), "exp": time.time() + 900}
        store.mutate(add)
        print("Open /oauth/enroll on your Moory domain and enter this code (15 minutes):")
        print(code)
    elif args.command == "approve-code":
        code = f"{secrets.randbelow(100_000_000):08d}"

        def add_code(data):
            data["owner_code"] = {"hash": _hash(code),
                                  "exp": time.time() + OWNER_CODE_TTL,
                                  "attempts": 0}
        store.mutate(add_code)
        base = public_base()
        if base:
            print(f"Connect page: {base}/connect")
            print(f"MCP URL: {base}/mcp")
        print("Owner approval code (one use, 10 minutes):")
        print(f"{code[:4]} {code[4:]}")
    elif args.command == "connect":
        base = public_base()
        print(f"Connect page: {base}/connect" if base else "Connect page: /connect")
        print(f"MCP URL: {base}/mcp" if base else "MCP URL: /mcp")
    elif args.command == "list-clients":
        data = store.read()
        for client in data["clients"].values():
            print(client["client_id"], client.get("client_name", ""))
        print(f"passkeys: {len(data['credentials'])}")
    elif args.command == "report":
        audit_path = root / "logs/audit.jsonl"
        legacy = failed = denied = 0
        last_legacy = ""
        try:
            for line in audit_path.read_text(encoding="utf-8").splitlines()[-20000:]:
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if record.get("agent_id") == "legacy":
                    legacy += 1
                    last_legacy = str(record.get("time", ""))
                if record.get("action") == "auth_failed":
                    failed += 1
                if record.get("action") == "authz_denied":
                    denied += 1
        except OSError:
            pass
        print(f"legacy_token_uses={legacy} last_legacy_use={last_legacy or '-'}")
        print(f"auth_failed={failed} authz_denied={denied}")
        print("Disable the legacy token only when legacy_token_uses stays 0 "
              "after all clients moved (MOORY_LEGACY_TOKEN_DISABLED=1).")
    elif args.command == "revoke-client":
        def drop(data):
            data["clients"].pop(args.client_id, None)
            for kind in ("access", "refresh", "codes"):
                data[kind] = {k: v for k, v in data[kind].items()
                              if v.get("client_id") != args.client_id}
        store.mutate(drop)
        print("revoked")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
