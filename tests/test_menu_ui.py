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
        labels = {1:'System status', 2:'Add repository', 3:'List repositories',
                  4:'Remove repository', 5:'GitHub authentication', 6:'Notion connection info',
                  7:'Restart MCP service', 8:'View service logs', 9:'Backup & restore',
                  10:'Rotate Bearer token', 11:'Update Moory', 12:'Domain, port & HTTPS',
                  13:'Full uninstall', 14:'Safe repository fetch', 15:'Install isolated lab',
                  16:'Enable lab HTTPS (reload)', 17:'Transfer to new server',
                  18:'Test execution resources', 0:'Exit'}
        for width in (80,40):
            with self.subTest(width=width):
                result = self.run_shell('\nheader; render_menu; footer\n', width)
                self.assertNotIn('\x1b[', result)
                self.assertTrue(all(len(line) <= width for line in result.splitlines()))
                for number, label in labels.items():
                    self.assertRegex(result, rf'(?<!\d){number}\s+{re.escape(label)}')
                for heading in ('SYSTEM & MAINTENANCE','REPOSITORIES','CONNECTION & SECURITY','LAPTOP LAB'):
                    self.assertIn(heading,result)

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

    def test_tokens_hidden_until_separately_confirmed(self):
        hidden = self.run_shell('\nconfirm() { return 1; }; show_connection\n')
        self.assertIn('https://moory.example.org/mcp',hidden)
        self.assertIn('https://lab.example.org/mcp',hidden)
        self.assertNotIn('old-placeholder',hidden)
        self.assertNotIn('lab-placeholder',hidden)
        lab_only = self.run_shell('\nconfirm() { [[ "$1" == *"lab token"* ]]; }; show_connection\n')
        self.assertNotIn('old-placeholder',lab_only)
        self.assertIn('lab-placeholder',lab_only)
        old_only = self.run_shell('\nconfirm() { [[ "$1" == *"Moory token"* ]]; }; show_connection\n')
        self.assertIn('old-placeholder',old_only)
        self.assertNotIn('lab-placeholder',old_only)

    def test_without_lab_is_graceful(self):
        self.lab.unlink()
        out = self.run_shell('\nconfirm() { return 1; }; show_connection\n')
        self.assertIn('Laptop lab is not installed',out)
        self.assertNotIn('lab-placeholder',out)

if __name__ == '__main__':
    unittest.main()
