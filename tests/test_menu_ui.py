"""Operator menu presentation and explicit credential disclosure checks."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'scripts/moory').read_text(encoding='utf-8')

class MenuUITests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = Path(self.tmp.name)
        self.old = p / 'old.env'
        self.lab = p / 'lab.token'
        self.unit = p / 'lab.service'
        self.old.write_text('MOORY_TOKEN=old-placeholder\n')
        self.lab.write_text('lab-placeholder\n')
        self.unit.write_text('ExecStart=/usr/bin/python -m lab --public-domain lab.example.org\n')
        # Load functions only, without privilege escalation or command dispatch.
        self.code = SOURCE.split('\ncase ${1:-menu} in', 1)[0]
        self.code = self.code.replace('if [[ ${EUID} -ne 0 ]]; then\n  exec sudo -- "$0" "$@"\nfi', '')
        self.code = self.code.replace('/etc/moory/install.env', str(p/'missing'))
        self.code = self.code.replace('/etc/moory/caddy.env', str(self.old))
        self.code = self.code.replace('/etc/moory-lab/api.token', str(self.lab))
        self.code = self.code.replace('/etc/systemd/system/moory-lab-mcp.service', str(self.unit))
        self.code += '\nneed_root() { :; }; clear() { :; }; DOMAIN=moory.example.org; AUTHORITY=moory.example.org\n'

    def run_shell(self, suffix, width=80):
        env = {**os.environ, 'TERM': 'dumb', 'NO_COLOR': '1', 'COLUMNS': str(width)}
        return subprocess.run(['bash','-c',self.code + suffix], env=env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout

    def test_wide_and_narrow_layout_and_option_numbers(self):
        labels = {1:'System status', 2:'Restart MCP service',
                  3:'View service logs', 4:'Backup & restore',
                  5:'Update Moory', 6:'Transfer to new server',
                  7:'Add repository', 8:'List repositories',
                  9:'Remove repository', 10:'Safe repository fetch',
                  11:'Turn on / off', 12:'Allocate CPU & RAM',
                  13:'Execution status', 14:'Recent test jobs',
                  15:'GitHub authentication', 16:'Connection info',
                  17:'Rotate Bearer token', 18:'Domain, port & HTTPS',
                  19:'Install Moory Desktop', 20:'Enable Desktop HTTPS',
                  21:'Full uninstall', 0:'Exit'}
        for width in (80, 40):
            with self.subTest(width=width):
                result = self.run_shell(
                    "\ntest_execution_summary() { printf 'OFF|0.5|512'; }; "
                    "header; render_menu; footer\n", width)
                self.assertNotIn('\x1b[', result)
                self.assertTrue(all(len(line) <= width
                                    for line in result.splitlines()))
                for number, label in labels.items():
                    self.assertRegex(result,
                                     rf'(?<!\d){number}\s+{re.escape(label)}')
                for heading in ('SYSTEM', 'REPOSITORIES', 'TEST EXECUTION',
                                'CONNECTION & SECURITY', 'MOORY DESKTOP'):
                    self.assertIn(heading, result)
                # Model D: vertical boxed sections.
                self.assertGreaterEqual(result.count('╭'), 5)
                self.assertGreaterEqual(result.count('╰'), 5)
                self.assertIn('● OFF', result)
                if width >= 48:
                    self.assertIn('CPU 0.5', result)
                    self.assertIn('RAM 512MB', result)

    def test_menu_is_compact_single_column(self):
        # Boxes are sized to the longest title (~52 columns, not the
        # terminal) with no blank lines, so the whole menu fits one
        # window without scrolling.
        for width in (120, 80, 40):
            with self.subTest(width=width):
                result = self.run_shell(
                    "\ntest_execution_summary() { printf 'OFF|1|1024'; }; "
                    "header; render_menu\n", width)
                lines = result.splitlines()
                self.assertLessEqual(len(lines), 35)
                self.assertTrue(all(line.strip() for line in lines))
                self.assertTrue(all(len(line) <= min(width, 52)
                                    for line in lines))
                self.assertEqual(result.count('╭'), 5)
                self.assertEqual(result.count('╰'), 5)

    def test_test_execution_toggle_uses_safe_enable_disable(self):
        # OFF + confirm -> existing enable flow (self-test/broker/health);
        # ON + choice 1 -> refresh/enable all; choice 2 -> disable;
        # no confirmation -> no change.
        out = self.run_shell(
            "\ntest_execution_summary() { printf 'OFF|1|1024'; }; "
            "confirm() { return 0; }; ensure_layout() { :; }; header() { :; }; "
            "test_execution_cli() { echo CLI:$1; }; "
            "test_execution_toggle\n")
        self.assertIn('CLI:enable', out)
        self.assertIn('moory:execute', out)
        out = self.run_shell(
            "\ntest_execution_summary() { printf 'ON|1|1024'; }; "
            "ask() { printf '1'; }; ensure_layout() { :; }; header() { :; }; "
            "test_execution_cli() { echo CLI:$1; }; "
            "test_execution_toggle\n")
        self.assertIn('CLI:enable', out)
        self.assertIn('every Python project with tests', out)
        out = self.run_shell(
            "\ntest_execution_summary() { printf 'ON|1|1024'; }; "
            "ask() { printf '2'; }; ensure_layout() { :; }; header() { :; }; "
            "test_execution_cli() { echo CLI:$1; }; "
            "test_execution_toggle\n")
        self.assertIn('CLI:disable', out)
        out = self.run_shell(
            "\ntest_execution_summary() { printf 'OFF|1|1024'; }; "
            "confirm() { return 1; }; ensure_layout() { :; }; header() { :; }; "
            "test_execution_cli() { echo CLI:$1; }; "
            "test_execution_toggle\n")
        self.assertNotIn('CLI:', out)
        self.assertIn('No settings were changed', out)

    def test_test_execution_output_is_human_not_json(self):
        # Production output: short summary + next step, raw JSON only
        # in the log (clig.dev/gh human-default pattern).
        out = self.run_shell(
            "\nTEST_EXEC_LOG=" + str(Path(self.tmp.name) / 'exec.log') + "; "
            "printf '%s' '{\"ok\":true,\"checks\":{\"a\":true,\"b\":true}}' "
            "| render_test_exec_json self-test; "
            "printf '%s' '{\"enabled\":true,\"projects\":[\"dv-moory\",\"dv-lab\"],"
            "\"caps\":{\"cpu_percent\":100,\"memory_mb\":1024,"
            "\"timeout_seconds\":300,\"max_concurrent_jobs\":1}}' "
            "| render_test_exec_json enable\n")
        self.assertIn('Sandbox security check passed (2/2)', out)
        self.assertIn('Status:   ON', out)
        self.assertIn('Projects: dv-moory, dv-lab', out)
        self.assertIn('1 CPU core', out)
        self.assertNotIn('{', out)
        self.assertNotIn('phase 2b', SOURCE)
        toggle = SOURCE.split('test_execution_toggle() {', 1)[1] \
            .split('\n}\n', 1)[0]
        self.assertIn('Turn test execution on?', toggle)
        self.assertNotIn('escape self-test', toggle)

    def test_recent_test_jobs_lists_without_output(self):
        jobs = Path(self.tmp.name) / 'jobs'
        jobs.mkdir()
        (jobs / 'abc123.json').write_text(
            '{"job_id":"abc123","project":"dv-moory",'
            '"status":"passed","created_at":"2026-12-13T01:00:00",'
            '"exit_code":0,"output":"secret-output"}')
        out = self.run_shell(
            f"\nTEST_JOBS_DIR={jobs}; header() {{ :; }}; "
            "recent_test_jobs\n")
        self.assertIn('✔ passed', out)
        self.assertNotIn('abc123', out)
        self.assertIn('dv-moory', out)
        self.assertNotIn('secret-output', out)

    def test_interactive_color_and_no_color_override(self):
        import pty
        def render(no_color):
            master, slave = pty.openpty()
            env = {**os.environ, 'TERM': 'xterm-256color', 'COLUMNS': '80'}
            env.pop('NO_COLOR', None)
            if no_color: env['NO_COLOR'] = '1'
            try:
                proc = subprocess.Popen(['bash', '-c', self.code + '\nrender_menu\n'],
                                        stdout=slave, stderr=subprocess.PIPE, env=env)
                os.close(slave); slave = -1
                output = bytearray()
                while True:
                    try: chunk = os.read(master, 4096)
                    except OSError: break
                    if not chunk: break
                    output.extend(chunk)
                _, stderr = proc.communicate(timeout=5)
                self.assertEqual(proc.returncode, 0, stderr.decode())
                return bytes(output)
            finally:
                if slave >= 0: os.close(slave)
                os.close(master)
        self.assertIn(b'\x1b[', render(False))
        self.assertNotIn(b'\x1b[', render(True))

    def test_connection_info_submenu_manages_ai_connections(self):
        # Option 16 stays Connection info inside CONNECTION &
        # SECURITY; its submenu owns connect/status/revoke/details.
        answers = iter(['1', '2', '3', '1', 'client-1', '0'])
        # Drive ask() from a file so the sequence survives subshells.
        queue = Path(self.tmp.name) / 'answers'
        queue.write_text('\n'.join(answers) + '\n')
        out = self.run_shell(
            f"\nask() {{ local v; IFS= read -r v < {queue}; "
            f"tail -n +2 {queue} > {queue}.next; mv {queue}.next {queue}; "
            "printf '%s' \"$v\"; }; "
            "confirm() { return 0; }; pause() { :; }; header() { :; }; "
            "auth_cli() { echo AUTH:$*; }; connection_menu\n")
        self.assertIn('CONNECTION INFO / CONNECT AN AI', out)
        self.assertIn('https://moory.example.org/mcp', out)
        self.assertIn('https://moory.example.org/connect', out)
        self.assertIn('1) Connect an AI (one-time approval code)', out)
        self.assertIn('2) Connected AIs', out)
        self.assertIn('3) Revoke an AI connection', out)
        self.assertIn('4) Connection details & tokens', out)
        self.assertIn('AUTH:oauth.py approve-code', out)
        self.assertIn('AUTH:oauth.py list-clients', out)
        self.assertIn('AUTH:identity.py list', out)
        self.assertIn('AUTH:oauth.py revoke-client client-1', out)
        self.assertIn("16) connection_menu", SOURCE)
        self.assertIn("connection) connection_menu", SOURCE)

    def test_tokens_hidden_until_separately_confirmed(self):
        hidden = self.run_shell('\nconfirm() { return 1; }; show_connection_details\n')
        self.assertIn('https://moory.example.org/mcp',hidden)
        self.assertIn('https://lab.example.org/mcp',hidden)
        self.assertNotIn('old-placeholder',hidden)
        self.assertNotIn('lab-placeholder',hidden)
        lab_only = self.run_shell('\nconfirm() { [[ "$1" == *"Moory Desktop token"* ]]; }; show_connection_details\n')
        self.assertNotIn('old-placeholder',lab_only)
        self.assertIn('lab-placeholder',lab_only)
        old_only = self.run_shell('\nconfirm() { [[ "$1" == *"Moory token"* ]]; }; show_connection_details\n')
        self.assertIn('old-placeholder',old_only)
        self.assertNotIn('lab-placeholder',old_only)

    def test_without_lab_is_graceful(self):
        self.lab.unlink()
        out = self.run_shell('\nconfirm() { return 1; }; show_connection_details\n')
        self.assertIn('Moory Desktop is not installed',out)
        self.assertNotIn('lab-placeholder',out)

    def test_no_persian_in_menu_or_cli_output(self):
        # Owner rule: terminal menus/CLI are English only (docs may
        # stay Persian). Scan every operator-facing script source.
        persian = re.compile(r'[\u0600-\u06FF]')
        paths = [ROOT / 'install.sh'] + sorted((ROOT / 'scripts').iterdir())
        for path in paths:
            if path.is_file():
                self.assertIsNone(
                    persian.search(path.read_text(encoding='utf-8',
                                                  errors='ignore')),
                    f'Persian text in {path.relative_to(ROOT)}')

if __name__ == '__main__':
    unittest.main()
