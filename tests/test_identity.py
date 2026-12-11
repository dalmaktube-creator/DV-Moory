"""Auth phase A: per-agent identity, scopes, projects, audit, middleware."""
import asyncio
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src/moory"))
import identity as ident  # noqa: E402


class IdentityStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = ident.IdentityStore(Path(self.tmp.name) / "identities.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_create_authenticate_revoke_expire(self):
        record, token = self.store.create(
            "muse", scopes=["moory:read", "moory:write"], projects=["dv-moory"])
        self.assertTrue(token.startswith("moory_"))
        stored = Path(self.tmp.name, "identities.json").read_text()
        self.assertNotIn(token, stored)
        who = self.store.authenticate(token)
        self.assertEqual(who.agent_id, "muse")
        self.assertTrue(who.project_allowed("dv-moory"))
        self.assertFalse(who.project_allowed("dv_bot"))
        self.assertIsNone(self.store.authenticate(token + "x"))
        self.assertTrue(self.store.revoke(record["token_id"]))
        self.assertIsNone(self.store.authenticate(token))

    def test_expired_and_rotate_overlap(self):
        record, token = self.store.create("cursor", scopes=["moory:read"], projects=["*"],
                                          expires_days=0)
        # expires_days=0 means no expiry in this store; force expiry instead
        records = self.store.records()
        records[0]["expires_at"] = "2000-01-01T00:00:00+00:00"
        self.store._save(records)
        self.assertIsNone(self.store.authenticate(token))
        record2, token2 = self.store.create("cursor", scopes=["moory:read"], projects=["*"])
        rotated = self.store.rotate(record2["token_id"], overlap_days=7)
        self.assertIsNotNone(rotated)
        self.assertIsNotNone(self.store.authenticate(token2))  # overlap
        self.assertIsNotNone(self.store.authenticate(rotated[1]))

    def test_legacy_token(self):
        with patch.dict(os.environ, {"MOORY_LEGACY_TOKEN": "legacy-secret-value"}):
            who = ident.authenticate_token(self.store, "legacy-secret-value")
            self.assertEqual(who.agent_id, "legacy")
            self.assertTrue(who.has_scope("moory:admin"))
        with patch.dict(os.environ, {"MOORY_LEGACY_TOKEN": "legacy-secret-value",
                                     "MOORY_LEGACY_TOKEN_DISABLED": "1"}):
            self.assertIsNone(ident.authenticate_token(self.store, "legacy-secret-value"))


class ServerIdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        (root / "config").mkdir()
        (root / "logs").mkdir()
        (root / "config/projects.json").write_text("{}")
        with patch.dict(os.environ, {"MOORY_ROOT": str(root)}):
            spec = importlib.util.spec_from_file_location(
                "moory_identity_server", ROOT / "src/moory/server.py")
            cls.m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.m)
        cls.root = root

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_read_only_identity_tool_filtering(self):
        who = ident.Identity(agent_id="chatgpt", scopes=["moory:read"],
                             projects=["dv-moory"], read_only=True)
        self.assertTrue(self.m._identity_tool_allowed("search_tracked_code", who))
        self.assertFalse(self.m._identity_tool_allowed("apply_change_set", who))
        self.assertFalse(self.m._identity_tool_allowed("push_project", who))
        self.assertEqual(self.m._required_scope("github_update_repository_settings"),
                         "moory:admin")

    def test_call_tool_denied_and_audited(self):
        who = ident.Identity(agent_id="chatgpt", auth_method="oauth",
                             scopes=["moory:read"], projects=["dv-moory"],
                             read_only=True, token_id="tok1", ip="1.2.3.4")
        reset = ident.CURRENT_IDENTITY.set(who)
        try:
            result = asyncio.run(self.m.mcp.call_tool(
                "apply_change_set", {"project": "dv-moory", "patch_text": "x"}))
            self.assertTrue(result.is_error)
            result2 = asyncio.run(self.m.mcp.call_tool(
                "git_status", {"project": "dv_bot"}))
            self.assertTrue(result2.is_error)
        finally:
            ident.CURRENT_IDENTITY.reset(reset)
        audit_text = (self.root / "logs/audit.jsonl").read_text()
        self.assertIn('"agent_id": "chatgpt"', audit_text)
        self.assertIn("authz_denied", audit_text)

    def test_middleware_rejects_without_token(self):
        sent = []

        async def app(scope, receive, send):
            sent.append("app-called")

        async def receive():
            return {"type": "http.request", "body": b""}

        async def send(message):
            sent.append(message)

        middleware = self.m.AuthMiddleware(app)
        scope = {"type": "http", "path": "/mcp", "headers": [], "client": ("127.0.0.1", 1)}
        asyncio.run(middleware(scope, receive, send))
        self.assertNotIn("app-called", sent)
        start = next(m for m in sent if isinstance(m, dict) and m["type"] == "http.response.start")
        self.assertEqual(start["status"], 401)
        headers = dict(start["headers"])
        self.assertIn(b"www-authenticate", headers)

    def test_middleware_accepts_per_agent_and_x_api_key(self):
        record, token = self.m.IDENTITY_STORE.create(
            "muse", scopes=["moory:read"], projects=["*"])
        seen = {}

        async def app(scope, receive, send):
            who = ident.CURRENT_IDENTITY.get()
            seen["agent"] = who.agent_id if who else None

        async def receive():
            return {"type": "http.request", "body": b""}

        async def send(message):
            pass

        middleware = self.m.AuthMiddleware(app)
        for headers in ([(b"authorization", f"Bearer {token}".encode())],
                        [(b"x-api-key", token.encode())]):
            scope = {"type": "http", "path": "/mcp", "headers": headers,
                     "client": ("127.0.0.1", 1)}
            asyncio.run(middleware(scope, receive, send))
            self.assertEqual(seen["agent"], "muse")


if __name__ == "__main__":
    unittest.main()
