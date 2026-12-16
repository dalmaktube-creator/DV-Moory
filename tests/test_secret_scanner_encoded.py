"""Encoded / split secret forms must be caught everywhere.

Regression: the scanner only knew raw token spellings, so an
escaped, concatenated, URL-encoded, base64 or space-split token
passed patches and commits and was not masked in reads/logs.
Samples are built dynamically so this file itself contains no
secret-looking literal (its own patch must pass the scanner).
"""
import base64
import importlib.util
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
U = chr(95)  # underscore, kept out of literal samples
BODY = "Ab3_-xY9" * 6
PREFIX = U.join(["moory", "oauth", "a1b2c3d4"]) + U
TOKEN = PREFIX + BODY
Q = chr(34)
SQ = chr(39)
BS = chr(92)


def encoded_samples():
    b64 = base64.b64encode(TOKEN.encode()).decode()
    key = "".join(["pass", "word"])
    return {
        "escape-u": TOKEN.replace(U, BS + "u005f"),
        "escape-x": TOKEN.replace(U, BS + "x5f"),
        "escape-octal": TOKEN.replace(U, BS + "137"),
        "escape-js": TOKEN.replace(U, BS + "u{5f}"),
        "url-encoded": TOKEN.replace(U, "%5F"),
        "url-encoded-full": "".join(
            "%" + format(ord(c), "02x") for c in TOKEN),
        "html-entity": TOKEN.replace(U, "&#95;"),
        "html-entity-hex": TOKEN.replace(U, "&#x5f;"),
        "concat-plus": Q + PREFIX + Q + " + " + Q + BODY + Q,
        "concat-implicit": SQ + PREFIX + SQ + " " + SQ + BODY + SQ,
        "concat-dot": Q + PREFIX + Q + " . " + Q + BODY + Q,
        "concat-array": "[" + Q + PREFIX + Q + ", " + Q + BODY + Q + "]",
        "concat-paren": "(" + Q + PREFIX + Q + ") + (" + Q + BODY + Q + ")",
        "concat-multiline": Q + PREFIX + Q + "\n    + " + Q + BODY + Q,
        "concat-escape": (Q + PREFIX.replace(U, BS + "u005f") + Q
                          + " + " + Q + BODY + Q),
        "line-continuation": PREFIX + BS + "\n" + BODY,
        "split-space": PREFIX + BODY[:20] + " " + BODY[20:],
        "split-newline": PREFIX + "\n" + BODY,
        "split-prefix": TOKEN[:3] + " " + TOKEN[3:],
        "split-groups": PREFIX + " ".join(
            BODY[i:i + 8] for i in range(0, len(BODY), 8)),
        "zero-width": TOKEN[:10] + chr(0x200B) + TOKEN[10:],
        "base64": b64,
        "base64-urlsafe": base64.urlsafe_b64encode(
            TOKEN.encode()).decode().rstrip("="),
        "base64-json": base64.b64encode(
            ('{"t":"' + TOKEN + '"}').encode()).decode(),
        "base64-double": base64.b64encode(b64.encode()).decode(),
        "base64-wrapped": "\n".join(
            b64[i:i + 32] for i in range(0, len(b64), 32)),
        "base64-concat": Q + b64[:40] + Q + " + " + Q + b64[40:] + Q,
        "hex": TOKEN.encode().hex(),
        "passphrase-yaml": key + ": correct horse battery staple",
        "passphrase-env": key.upper() + "=correct horse battery staple",
        "passphrase-url": ("https://x.test/login?" + key
                           + "=correct%20horse%20battery%20staple&n=/"),
        "bearer-split": "Authorization: Bearer " + BODY[:20]
                        + " " + BODY[20:],
    }


class EncodedSecretScannerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        cls.repo = root / "repos" / "demo"
        cls.repo.mkdir(parents=True)
        (root / "config").mkdir()
        (root / "logs").mkdir()
        config = {"demo": {"repo": "example/demo", "branch": "main",
                           "write_branches": ["*"],
                           "path": str(cls.repo)}}
        (root / "config/projects.json").write_text(json.dumps(config))
        with patch.dict(os.environ, {"MOORY_ROOT": str(root)}):
            spec = importlib.util.spec_from_file_location(
                "moory_encoded_scanner_server",
                ROOT / "src/moory/server.py")
            cls.m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.m)
        cls.git("init", "-q", "-b", "main")
        cls.git("config", "user.email", "test@example.invalid")
        cls.git("config", "user.name", "Test")
        (cls.repo / "a.txt").write_text("clean\n")
        cls.git("add", ".")
        cls.git("commit", "-qm", "baseline")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def git(cls, *args):
        return subprocess.run(
            ["git", "-C", str(cls.repo), *args], check=True,
            capture_output=True, text=True).stdout

    def test_encoded_forms_detected_and_masked(self):
        for name, sample in encoded_samples().items():
            with self.subTest(form=name):
                self.assertTrue(self.m._contains_secret(sample), name)
                masked, spans = self.m._mask_sensitive_text(
                    "value " + sample + " end")
                self.assertTrue(spans, name)
                self.assertNotIn(sample, masked, name)
                self.assertNotIn(TOKEN, masked, name)

    def test_ordinary_text_not_flagged(self):
        key = "".join(["pass", "word"])
        ordinary = [
            "moory_capabilities and moory_tool_catalog are tools",
            'msg = "hello " + "world, a long ordinary sentence here"',
            'words = ["apple", "banana", "cherry", "dragonfruit"]',
            "the moory_ oauth_ flow uses abcdefgh_ the quick brown fox",
            key + ": change me please now",
            key + ": required for all users today",
            key + ": str = field(default='')",
            "https://example.com/path?query=hello%20world&x=1",
            's = "line one' + BS + 'nline two' + BS + 'tindented %s"',
            base64.b64encode(
                b"The quick brown fox jumps over the lazy dog "
                b"again and again").decode(),
            "a1b2c3d4" * 8,
            "someVeryLongIdentifierName1234567890WithMixedCase12345",
            "token = " + Q + "moory_" + Q + " + token_id",
        ]
        # Masked by the pre-existing bearer rule, but not a secret
        # for patch/commit blocking purposes.
        self.assertFalse(
            self.m._contains_secret("Authorization: Bearer <token>"))
        for text in ordinary:
            with self.subTest(text=text[:32]):
                self.assertFalse(self.m._contains_secret(text), text[:32])
                masked, spans = self.m._mask_sensitive_text(text)
                self.assertEqual(masked, text)
                self.assertEqual(spans, [])

    def test_patch_title_and_commit_message_paths(self):
        sample = encoded_samples()["base64"]

        def make_patch(sign, line):
            return (
                "diff --git a/a.txt b/a.txt\n"
                "--- a/a.txt\n+++ b/a.txt\n"
                "@@ -1,1 +1,1 @@\n"
                f"{sign}{line}\n"
                f"{'+' if sign == '-' else '-'}clean\n")

        added = self.m.apply_unified_patch(
            "demo", make_patch("+", sample), check_only=True)
        self.assertEqual(added.get("error_code"), "secret_detected")
        # Removing an encoded secret stays possible.
        removed = self.m.apply_unified_patch(
            "demo", make_patch("-", sample), check_only=True)
        self.assertNotEqual(removed.get("error_code"), "secret_detected")
        with self.assertRaises(ValueError):
            self.m.validate_title("fix " + sample)
        result = self.m.commit_changes("demo", "fix " + sample)
        self.assertEqual(result.get("error_code"), "secret_detected")
        # Diff review blocks a token concatenated across added lines.
        review = self.m._review_diff_text(
            "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n"
            "@@ -1,1 +1,2 @@\n-clean\n"
            "+" + Q + PREFIX + Q + " +\n"
            "+" + Q + BODY + Q + "\n",
            source="patch")
        self.assertTrue(review["blocked"], review)

    def test_commit_staged_encoded_file_blocked(self):
        (self.repo / "b.txt").write_text(
            encoded_samples()["concat-plus"] + "\n")
        try:
            result = self.m.commit_changes("demo", "add encoded sample")
            self.assertEqual(result.get("error_code"), "secret_detected")
            self.assertEqual(
                self.git("diff", "--cached", "--name-only"), "")
        finally:
            (self.repo / "b.txt").unlink(missing_ok=True)
            self.git("restore", "--staged", ".")
        # A clean commit still works after the block.
        (self.repo / "c.txt").write_text("clean\n")
        result = self.m.commit_changes("demo", "add clean file")
        self.assertTrue(result.get("ok"), result)

    def test_scanner_speed_on_adversarial_text(self):
        texts = [
            "a" * 100_000 + "https://example.com/path?query=1 " * 5000,
            (Q + "a" + BS + "u0062" + Q + " + " + Q + "c" + BS
             + "u0064" + Q + " ") * 20000,
            ("AbC123xYz9" * 6 + " ") * 5000,
            (BS + "u0041" + BS + "n%20&amp;") * 20000,
        ]
        started = time.monotonic()
        for text in texts:
            self.assertFalse(self.m._contains_secret(text))
            self.m._mask_sensitive_text(text)
        self.assertLess(time.monotonic() - started, 10)


if __name__ == "__main__":
    unittest.main()
