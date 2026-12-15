"""Fast health gate: same criteria, less waiting.

Measured on the owner's server: the gate ran the full local
healthcheck and then the full public one (which repeats every
local check), slept a fixed 3s between 10 attempts (including
after the last), recompiled server.py on every attempt and used
5-10s curl caps against loopback. Now: one run per attempt, 1s
polling under a 60s deadline, fail-fast on a failed unit, cached
bytecode proof and short loopback caps. No health criterion is
dropped: service, Caddy, autostart, listener, registry, broker,
GitHub config, source compile, unauthenticated rejection, OAuth
metadata, audit writability and the public MCP/GitHub checks.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UPDATE = (ROOT / "scripts/update.sh").read_text(encoding="utf-8")
HEALTH = (ROOT / "scripts/healthcheck.sh").read_text(encoding="utf-8")


class FastHealthcheckTests(unittest.TestCase):
    def test_one_healthcheck_run_per_attempt(self):
        # --public includes every local check; never run both.
        self.assertNotIn(
            "/usr/local/lib/moory/healthcheck.sh &&", UPDATE)
        self.assertIn(
            "[[ $PUBLIC_HEALTH -eq 1 ]] && "
            "/usr/local/lib/moory/healthcheck.sh --public", UPDATE)

    def test_polling_deadline_and_fail_fast(self):
        self.assertIn("health_deadline=$((SECONDS + 60))", UPDATE)
        self.assertIn("sleep 1", UPDATE)
        self.assertNotIn("sleep 3", UPDATE)
        self.assertNotIn("{1..10}", UPDATE)
        self.assertIn("systemctl is-failed --quiet moory", UPDATE)
        self.assertIn(
            'fail_update "Updated runtime failed end-to-end '
            'health checks', UPDATE)

    def test_short_caps_and_cached_compile(self):
        self.assertIn("--connect-timeout 1 --max-time 2", HEALTH)
        self.assertIn("--connect-timeout 2 --max-time 5", HEALTH)
        # The external GitHub check keeps its generous cap.
        self.assertIn("github=$(curl --fail-with-body -sS "
                      "--max-time 10", HEALTH)
        self.assertIn("server_pyc", HEALTH)
        self.assertIn("-m py_compile", HEALTH)

    def test_no_criterion_dropped(self):
        for marker in (
            "moory service is not active",
            "caddy service is not active",
            "will not survive a reboot",
            "test broker is enabled but not active",
            "local endpoint must reject unauthenticated requests",
            "local OAuth protected-resource metadata response",
            "projects registry validation",
            "audit log is not writable by moory",
            "public endpoint must reject unauthenticated requests",
            "OAuth protected-resource metadata request",
            "MCP initialize response",
            "MCP tools/list response",
            "GitHub authentication health",
        ):
            self.assertIn(marker, HEALTH)

    def test_broker_health_pings_as_moory(self):
        # Regression: health ran as root and only test -S the socket,
        # while /run/moory-test-broker was root:root 750, so moory
        # could not enter it and run_tests always failed
        # broker_unavailable under a green health check. Health must
        # connect and ping as the moory user itself.
        self.assertIn("broker_ping", HEALTH)
        self.assertIn("runuser -u moory -- python3 -c", HEALTH)
        self.assertIn(r'\"action\": \"ping\"', HEALTH)
        self.assertIn("chown root:moory \"$broker_dir\"", HEALTH)
        self.assertNotIn(
            "test -S /run/moory-test-broker/broker.sock", HEALTH)


if __name__ == "__main__":
    unittest.main()
