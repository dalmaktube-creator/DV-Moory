"""Auth phase B: OAuth metadata, DCR/CIMD guards, PKCE, refresh, passkey."""
import asyncio
import base64
import hashlib
import json
import os
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src/moory"))
import oauth as oauth_mod  # noqa: E402

BASE = "https://moory.example.com"


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def cbor_map(mapping: dict) -> bytes:
    def enc(value):
        if isinstance(value, int):
            if value >= 0:
                return bytes([value]) if value < 24 else b"\x18" + bytes([value])
            n = -1 - value
            return bytes([0x20 + n]) if n < 24 else b"\x38" + bytes([n])
        if isinstance(value, bytes):
            return bytes([0x40 + len(value)]) + value if len(value) < 24 else \
                b"\x58" + bytes([len(value)]) + value
        if isinstance(value, str):
            raw = value.encode()
            return bytes([0x60 + len(raw)]) + raw
        raise TypeError(value)
    return bytes([0xA0 + len(mapping)]) + b"".join(
        enc(k) + enc(v) for k, v in mapping.items())


class FakeASGI:
    def __init__(self, handler):
        self.handler = handler

    def call(self, method, path, body=b"", headers=None, query=""):
        sent = []
        scope = {"type": "http", "method": method, "path": path,
                 "query_string": query.encode(),
                 "headers": [(k.lower().encode(), v.encode())
                             for k, v in (headers or {}).items()],
                 "client": ("127.0.0.1", 1)}
        messages = [{"type": "http.request", "body": body}]

        async def receive():
            return messages.pop(0) if messages else {"type": "http.request", "body": b""}

        async def send(message):
            sent.append(message)
        handled = asyncio.run(self.handler.handle(scope, receive, send))
        status = next((m["status"] for m in sent
                       if m["type"] == "http.response.start"), None)
        hdrs = {}
        for m in sent:
            if m["type"] == "http.response.start":
                hdrs = {k.decode(): v.decode() for k, v in m["headers"]}
        payload = b"".join(m.get("body", b"") for m in sent
                           if m["type"] == "http.response.body")
        return handled, status, hdrs, payload


class OAuthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = oauth_mod.OAuthStore(Path(self.tmp.name) / "oauth.json")
        self.env = patch.dict(os.environ, {"MOORY_PUBLIC_URL": BASE})
        self.env.start()
        self.handler = oauth_mod.OAuthHandler(self.store)
        self.http = FakeASGI(self.handler)

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def register(self, redirects=None):
        body = json.dumps({"client_name": "Test",
                           "redirect_uris": redirects or
                           ["https://claude.ai/api/mcp/auth_callback"]}).encode()
        handled, status, _, payload = self.http.call("POST", "/oauth/register", body)
        return status, json.loads(payload)

    def test_metadata(self):
        _, status, _, payload = self.http.call(
            "GET", "/.well-known/oauth-protected-resource/mcp")
        doc = json.loads(payload)
        self.assertEqual(status, 200)
        self.assertEqual(doc["resource"], f"{BASE}/mcp")
        _, status, _, payload = self.http.call(
            "GET", "/.well-known/oauth-authorization-server")
        doc = json.loads(payload)
        self.assertTrue(doc["client_id_metadata_document_supported"])
        self.assertEqual(doc["code_challenge_methods_supported"], ["S256"])
        self.assertTrue(doc["authorization_response_iss_parameter_supported"])

    def test_dcr_redirect_allowlist(self):
        status, _ = self.register(["https://evil.example.com/callback"])
        self.assertEqual(status, 400)
        status, doc = self.register(["http://localhost:9999/callback"])
        self.assertEqual(status, 201)
        self.assertTrue(doc["client_id"].startswith("moory-client-"))

    def test_cimd_domain_guard(self):
        self.assertIsNone(self.handler.resolve_client("https://evil.example.com/client.json"))
        with patch.object(oauth_mod.urllib.request, "build_opener") as opener:
            doc = {"client_id": "https://chatgpt.com/oauth/client.json",
                   "client_name": "ChatGPT",
                   "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"]}
            response = opener.return_value.open.return_value.__enter__.return_value
            response.read.return_value = json.dumps(doc).encode()
            client = self.handler.resolve_client("https://chatgpt.com/oauth/client.json")
            self.assertEqual(client["client_name"], "ChatGPT")

    def authorize_params(self, client_id, redirect, scope="moory:read moory:write"):
        verifier = "test-verifier-" + "x" * 40
        challenge = b64u(hashlib.sha256(verifier.encode()).digest())
        params = {"response_type": "code", "client_id": client_id,
                  "redirect_uri": redirect, "scope": scope, "state": "s1",
                  "code_challenge": challenge, "code_challenge_method": "S256",
                  "resource": f"{BASE}/mcp"}
        return params, verifier

    def test_full_flow_pkce_refresh_reuse_and_revoke(self):
        _, client = self.register()
        redirect = "https://claude.ai/api/mcp/auth_callback"
        params, verifier = self.authorize_params(client["client_id"], redirect)
        # consent requires owner session
        form = urllib.parse.urlencode({**params, "decision": "approve"}).encode()
        _, status, _, _ = self.http.call("POST", "/oauth/authorize", form)
        self.assertEqual(status, 401)
        cookie = {"Cookie": f"moory_owner={self.store.make_session()}"}
        _, status, headers, _ = self.http.call("POST", "/oauth/authorize", form, cookie)
        self.assertEqual(status, 302)
        query = urllib.parse.parse_qs(urllib.parse.urlparse(headers["location"]).query)
        self.assertEqual(query["iss"], [BASE])
        code = query["code"][0]
        # wrong verifier rejected (and code consumed)
        bad = urllib.parse.urlencode({
            "grant_type": "authorization_code", "code": code,
            "client_id": client["client_id"], "redirect_uri": redirect,
            "code_verifier": "wrong", "resource": f"{BASE}/mcp"}).encode()
        _, status, _, _ = self.http.call("POST", "/oauth/token", bad)
        self.assertEqual(status, 400)
        # fresh code, correct exchange; read-only because scope_write unchecked
        _, status, headers, _ = self.http.call("POST", "/oauth/authorize", form, cookie)
        code = urllib.parse.parse_qs(
            urllib.parse.urlparse(headers["location"]).query)["code"][0]
        good = urllib.parse.urlencode({
            "grant_type": "authorization_code", "code": code,
            "client_id": client["client_id"], "redirect_uri": redirect,
            "code_verifier": verifier, "resource": f"{BASE}/mcp"}).encode()
        _, status, _, payload = self.http.call("POST", "/oauth/token", good)
        self.assertEqual(status, 200, payload)
        tokens = json.loads(payload)
        identity = self.store.authenticate_access(tokens["access_token"], f"{BASE}/mcp")
        self.assertIsNotNone(identity)
        self.assertTrue(identity.read_only)
        self.assertIsNone(self.store.authenticate_access(
            tokens["access_token"], "https://other.example.com/mcp"))
        # refresh rotates; reuse of old refresh revokes the family
        refresh_form = urllib.parse.urlencode({
            "grant_type": "refresh_token", "refresh_token": tokens["refresh_token"],
            "client_id": client["client_id"]}).encode()
        _, status, _, payload = self.http.call("POST", "/oauth/token", refresh_form)
        self.assertEqual(status, 200)
        rotated = json.loads(payload)
        # immediate reuse is a client race (grace); aged reuse is theft
        _, status, _, _ = self.http.call("POST", "/oauth/token", refresh_form)
        self.assertEqual(status, 200)
        def age(data):
            for record in data["refresh"].values():
                if record.get("used"):
                    record["used_at"] = 0
        self.store.mutate(age)
        _, status, _, _ = self.http.call("POST", "/oauth/token", refresh_form)
        self.assertEqual(status, 400)
        self.assertIsNone(self.store.authenticate_access(
            rotated["access_token"], f"{BASE}/mcp"))

    def _refresh(self, token, client_id):
        form = urllib.parse.urlencode({
            "grant_type": "refresh_token", "refresh_token": token,
            "client_id": client_id}).encode()
        _, status, _, payload = self.http.call("POST", "/oauth/token", form)
        return status, (json.loads(payload) if status == 200 else {})

    def test_refresh_grace_same_client_only_and_no_disconnect(self):
        tokens = self.store.issue_tokens(
            "client-a", "claude", ["moory:read"], f"{BASE}/mcp")
        status, rotated = self._refresh(tokens["refresh_token"], "client-a")
        self.assertEqual(status, 200)
        # A different client presenting the just-rotated token inside
        # the grace window gets nothing and cannot force a revocation.
        status, _ = self._refresh(tokens["refresh_token"], "client-b")
        self.assertEqual(status, 400)
        status, _ = self._refresh(tokens["refresh_token"], "")
        self.assertEqual(status, 400)
        # The healthy client's current token still works.
        status, again = self._refresh(rotated["refresh_token"], "client-a")
        self.assertEqual(status, 200)
        self.assertIsNotNone(self.store.authenticate_access(
            again["access_token"], f"{BASE}/mcp"))

    def test_refresh_grace_race_recovers_and_is_capped(self):
        tokens = self.store.issue_tokens(
            "client-a", "chatgpt", ["moory:read"], f"{BASE}/mcp")
        status, first = self._refresh(tokens["refresh_token"], "client-a")
        self.assertEqual(status, 200)
        # Lost response / concurrent retry with the old token recovers.
        status, recovered = self._refresh(tokens["refresh_token"], "client-a")
        self.assertEqual(status, 200)
        # The other racer holding the first successor recovers too.
        status, latest = self._refresh(first["refresh_token"], "client-a")
        self.assertEqual(status, 200)
        # Repeated stale-token recoveries are capped...
        for _ in range(oauth_mod.REFRESH_GRACE_MAX_RECOVERIES):
            status, recovered = self._refresh(
                tokens["refresh_token"], "client-a")
            if status == 400:
                break
            latest = recovered
        self.assertEqual(status, 400)
        # ...but exhausting grace never tears down the live connection:
        # the newest token still rotates normally.
        status, _ = self._refresh(latest["refresh_token"], "client-a")
        self.assertEqual(status, 200)

    def test_refresh_family_absolute_lifetime_and_legacy_migration(self):
        import time as time_mod
        tokens = self.store.issue_tokens(
            "client-a", "claude", ["moory:read"], f"{BASE}/mcp")
        # Legacy family without family_exp migrates instead of dying.
        def strip(data):
            for record in data["refresh"].values():
                record.pop("family_exp", None)
        self.store.mutate(strip)
        status, rotated = self._refresh(tokens["refresh_token"], "client-a")
        self.assertEqual(status, 200)
        records = self.store.read()["refresh"].values()
        self.assertTrue(all(r.get("family_exp", 0) > time_mod.time()
                            for r in records))
        # Refresh expiry is capped by the family end, and past the
        # absolute lifetime rotation stops (one fresh consent).
        def age_family(data):
            for record in data["refresh"].values():
                if not record.get("used"):
                    record["family_exp"] = time_mod.time() + 60
        self.store.mutate(age_family)
        status, capped = self._refresh(rotated["refresh_token"], "client-a")
        self.assertEqual(status, 200)
        live = [r for r in self.store.read()["refresh"].values()
                if not r.get("used")]
        self.assertEqual(len(live), 1)
        self.assertLessEqual(live[0]["exp"], live[0]["family_exp"])
        def expire_family(data):
            for record in data["refresh"].values():
                record["family_exp"] = time_mod.time() - 1
        self.store.mutate(expire_family)
        status, _ = self._refresh(capped["refresh_token"], "client-a")
        self.assertEqual(status, 400)

    def test_owner_code_single_use_and_attempt_limit(self):
        import time as time_mod
        self.store.mutate(lambda d: d.update({"owner_code": {
            "hash": oauth_mod._hash("12345678"),
            "exp": time_mod.time() + 600, "attempts": 0}}))
        _, status, headers, _ = self.http.call(
            "POST", "/oauth/owner-code/verify",
            json.dumps({"code": "1234 5678"}).encode(),
            {"Origin": BASE})
        self.assertEqual(status, 200)
        self.assertIn("moory_owner=", headers.get("Set-Cookie", ""))
        # single use: the same code never works twice
        _, status, _, _ = self.http.call(
            "POST", "/oauth/owner-code/verify",
            json.dumps({"code": "12345678"}).encode(), {"Origin": BASE})
        self.assertEqual(status, 401)
        # five wrong tries burn the code
        self.store.mutate(lambda d: d.update({"owner_code": {
            "hash": oauth_mod._hash("87654321"),
            "exp": time_mod.time() + 600, "attempts": 0}}))
        for _ in range(5):
            _, status, _, _ = self.http.call(
                "POST", "/oauth/owner-code/verify",
                json.dumps({"code": "00000000"}).encode(), {"Origin": BASE})
            self.assertEqual(status, 401)
        _, status, _, _ = self.http.call(
            "POST", "/oauth/owner-code/verify",
            json.dumps({"code": "87654321"}).encode(), {"Origin": BASE})
        self.assertEqual(status, 401)
        # cross-origin is rejected even with a fresh valid code
        self.store.mutate(lambda d: d.update({"owner_code": {
            "hash": oauth_mod._hash("11112222"),
            "exp": time_mod.time() + 600, "attempts": 0}}))
        _, status, _, _ = self.http.call(
            "POST", "/oauth/owner-code/verify",
            json.dumps({"code": "11112222"}).encode(),
            {"Origin": "https://evil.example.com"})
        self.assertEqual(status, 403)

    def test_owner_code_then_approve_redirects_to_client(self):
        # Regression: CSP form-action 'self' made the browser silently block
        # the 302 to the client after Approve; the page only refreshed.
        import time as time_mod
        _, client = self.register()
        redirect = "https://claude.ai/api/mcp/auth_callback"
        params, verifier = self.authorize_params(client["client_id"], redirect)
        _, status, headers, _ = self.http.call(
            "GET", "/oauth/authorize", query=urllib.parse.urlencode(params))
        self.assertEqual(status, 200)
        self.assertIn("form-action 'self' https://claude.ai",
                      headers.get("content-security-policy", ""))
        self.store.mutate(lambda d: d.update({"owner_code": {
            "hash": oauth_mod._hash("12345678"),
            "exp": time_mod.time() + 600, "attempts": 0}}))
        _, status, headers, _ = self.http.call(
            "POST", "/oauth/owner-code/verify",
            json.dumps({"code": "1234 5678"}).encode(), {"Origin": BASE})
        self.assertEqual(status, 200)
        cookie = {"Cookie": headers["Set-Cookie"].split(";")[0],
                  "Origin": BASE}
        form = urllib.parse.urlencode(
            {**params, "decision": "approve", "scope_write": "on"}).encode()
        _, status, headers, _ = self.http.call(
            "POST", "/oauth/authorize", form, cookie)
        self.assertEqual(status, 302)
        location = urllib.parse.urlparse(headers["location"])
        self.assertEqual(
            f"{location.scheme}://{location.netloc}{location.path}", redirect)
        query = urllib.parse.parse_qs(location.query)
        self.assertEqual(query["state"], ["s1"])
        self.assertEqual(query["iss"], [BASE])
        token_form = urllib.parse.urlencode({
            "grant_type": "authorization_code", "code": query["code"][0],
            "client_id": client["client_id"], "redirect_uri": redirect,
            "code_verifier": verifier, "resource": f"{BASE}/mcp"}).encode()
        _, status, _, payload = self.http.call(
            "POST", "/oauth/token", token_form)
        self.assertEqual(status, 200, payload)
        self.assertEqual(json.loads(payload)["scope"],
                         "moory:read moory:write")
        # without the owner session the error is shown, not a silent refresh
        _, status, _, payload = self.http.call(
            "POST", "/oauth/authorize", form, {"Origin": BASE})
        self.assertEqual(status, 401)
        self.assertIn("Approve first", payload.decode())
        self.assertIn("Back to approval", payload.decode())

    def test_connect_page_and_readonly_default(self):
        _, status, _, payload = self.http.call("GET", "/connect")
        page = payload.decode()
        self.assertEqual(status, 200)
        for name in ("ChatGPT", "Claude", "Claude Code", "Codex", "Cursor",
                     "VS Code", "Gemini CLI"):
            self.assertIn(name, page)
        self.assertIn(f"{BASE}/mcp", page)
        self.assertIn("read-only", page)
        self.assertNotIn("moory_", page.replace("moory:read", ""))
        _, client = self.register()
        params, _ = self.authorize_params(
            client["client_id"], "https://claude.ai/api/mcp/auth_callback")
        query = urllib.parse.urlencode(params)
        _, status, _, payload = self.http.call(
            "GET", "/oauth/authorize", query=query)
        page = payload.decode()
        self.assertEqual(status, 200)
        self.assertIn("16 Connection info", page)
        self.assertIn("1 Connect an AI", page)
        self.assertIn("off by default", page)
        self.assertIn("prefers-color-scheme:dark", page)
        self.assertIn("width=device-width", page)
        self.assertIn('class="card"', page)
        self.assertIn("Approve with code", page)
        self.assertNotIn("name=scope_write checked", page)

    def test_passkey_enroll_and_login(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        key = ec.generate_private_key(ec.SECP256R1())
        numbers = key.public_key().public_numbers()
        cose = {1: 2, 3: -7, -1: 1,
                -2: numbers.x.to_bytes(32, "big"),
                -3: numbers.y.to_bytes(32, "big")}
        cred_id = b"test-credential-id"
        # enrollment code via store
        code = "enroll-code-123"
        self.store.mutate(lambda d: d.update(
            {"enrollment": {"hash": oauth_mod._hash(code), "exp": 9999999999}}))
        _, status, _, payload = self.http.call(
            "POST", "/oauth/passkey/register/options",
            json.dumps({"code": code}).encode())
        self.assertEqual(status, 200, payload)
        challenge = json.loads(payload)["challenge"]
        client_data = json.dumps({"type": "webauthn.create", "challenge": challenge,
                                  "origin": BASE}).encode()
        auth_data = (hashlib.sha256(b"moory.example.com").digest() + b"\x45"
                     + (0).to_bytes(4, "big") + b"\x00" * 16
                     + len(cred_id).to_bytes(2, "big") + cred_id + cbor_map(cose))
        attestation = cbor_map({"fmt": "none", "attStmt": {}, "authData": auth_data}) \
            if False else None
        # build attestation manually (nested map value not supported by helper)
        def enc_text(s):
            raw = s.encode()
            return bytes([0x60 + len(raw)]) + raw
        def enc_bytes(b):
            return b"\x59" + len(b).to_bytes(2, "big") + b
        attestation = (b"\xa3" + enc_text("fmt") + enc_text("none")
                       + enc_text("attStmt") + b"\xa0"
                       + enc_text("authData") + enc_bytes(auth_data))
        body = {"code": code, "id": b64u(cred_id),
                "response": {"clientDataJSON": b64u(client_data),
                             "attestationObject": b64u(attestation)}}
        _, status, _, payload = self.http.call(
            "POST", "/oauth/passkey/register/verify", json.dumps(body).encode())
        self.assertEqual(status, 200, payload)
        # login assertion
        _, status, _, payload = self.http.call(
            "POST", "/oauth/passkey/authenticate/options", b"{}")
        challenge = json.loads(payload)["challenge"]
        client_data = json.dumps({"type": "webauthn.get", "challenge": challenge,
                                  "origin": BASE}).encode()
        auth_data = (hashlib.sha256(b"moory.example.com").digest() + b"\x05"
                     + (1).to_bytes(4, "big"))
        signature = key.sign(auth_data + hashlib.sha256(client_data).digest(),
                             ec.ECDSA(hashes.SHA256()))
        body = {"id": b64u(cred_id),
                "response": {"clientDataJSON": b64u(client_data),
                             "authenticatorData": b64u(auth_data),
                             "signature": b64u(signature)}}
        _, status, headers, payload = self.http.call(
            "POST", "/oauth/passkey/authenticate/verify", json.dumps(body).encode())
        self.assertEqual(status, 200, payload)
        self.assertIn("moory_owner=", headers.get("Set-Cookie", ""))


if __name__ == "__main__":
    unittest.main()
