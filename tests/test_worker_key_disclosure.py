"""VM worker-key disclosure must remain local and explicit."""
import os
from pathlib import Path
import pty
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'scripts/moory').read_text(encoding='utf-8')

class WorkerKeyDisclosureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.key = Path(self.tmp.name) / 'worker.key'
        self.key.write_text('worker-placeholder\n')
        self.code = SOURCE.split('\ncase ${1:-menu} in', 1)[0]
        self.code = self.code.replace('if [[ ${EUID} -ne 0 ]]; then\n  exec sudo -- "$0" "$@"\nfi', '')
        self.code = self.code.replace('/etc/moory/install.env', str(Path(self.tmp.name) / 'missing'))
        self.code = self.code.replace('/etc/moory-lab/worker.key', str(self.key))
        self.code += '\nneed_root() { :; }; clear() { :; }; DOMAIN=moory.example.org; AUTHORITY=moory.example.org\n'

    def noninteractive(self, suffix):
        env = {**os.environ, 'TERM': 'dumb', 'NO_COLOR': '1'}
        return subprocess.run(['bash', '-c', self.code + suffix], env=env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout

    def interactive(self, suffix):
        master, slave = pty.openpty()
        env = {**os.environ, 'TERM': 'dumb', 'NO_COLOR': '1'}
        try:
            proc = subprocess.Popen(['bash', '-c', self.code + suffix], stdin=slave,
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
            return bytes(output).decode()
        finally:
            if slave >= 0: os.close(slave)
            os.close(master)

    def test_worker_key_needs_tty_and_its_own_confirmation(self):
        redirected = self.noninteractive('\nconfirm() { return 0; }; show_connection_details\n')
        self.assertNotIn('worker-placeholder', redirected)
        hidden = self.interactive('\nconfirm() { return 1; }; show_connection_details\n')
        self.assertNotIn('worker-placeholder', hidden)
        revealed = self.interactive('\nconfirm() { [[ "$1" == *"VM worker key"* ]]; }; show_connection_details\n')
        self.assertIn('worker-placeholder', revealed)

if __name__ == '__main__':
    unittest.main()
