"""Unattended install, source pinning, install.env preservation and
local/public healthcheck tests (transfer PR 1).

Scripts run in a sandbox with host services mocked (apt, systemctl,
ss, caddy, curl, ...), following tests/test_endpoint_ports.py. No
network, no root, no real secret: token fixtures are assembled strings.
"""
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FAKE_TOKEN = "-".join(("unattended", "test", "token", "0123456789abcdef"))

# The shebang must name the real interpreter: bin/ also contains a
# python3 mock, so /usr/bin/env python3 would recurse into itself.
DISPATCH = r'''#!__REAL_PYTHON__
import json, os, subprocess, sys
from pathlib import Path
name = Path(sys.argv[0]).name
args = sys.argv[1:]
root = Path(os.environ['MOCK_ROOT'])
with (root/'commands.jsonl').open('a') as log:
    log.write(json.dumps([name, *args]) + '\n')
if name == 'systemctl':
    inactive = os.environ.get('MOCK_INACTIVE', '')
    if args[:1] == ['is-active']:
        if inactive and inactive in args:
            print('inactive'); sys.exit(3)
        print('active')
    elif args[:1] == ['is-enabled']:
        if '--quiet' not in args:
            print('enabled')
elif name == 'id':
    sys.exit(0)
elif name == 'install':
    clean = []; i = 0
    while i < len(args):
        if args[i] in ('-o', '-g'):
            i += 2
        else:
            clean.append(args[i]); i += 1
    sys.exit(subprocess.call(['/usr/bin/install', *clean]))
elif name == 'python3':
    if not args:
        sys.stdin.read(); sys.exit(0)
    if args[:2] == ['-m', 'venv']:
        bindir = Path(args[2]) / 'bin'
        bindir.mkdir(parents=True, exist_ok=True)
        for stub in ('pip', 'python'):
            path = bindir / stub
            path.write_text('#!/bin/sh\nexit 0\n')
            path.chmod(0o755)
        sys.exit(0)
    if args[:2] == ['-m', 'py_compile']:
        sys.exit(0)
    sys.exit(subprocess.call([os.environ['REAL_PYTHON'], *args]))
elif name == 'curl':
    url = args[-1] if args else ''
    if 'oauth-protected-resource' in url:
        if os.environ.get('MOCK_METADATA_FAIL') == '1':
            sys.exit(22)
        print('{"authorization_servers":["https://mcp.example.test"]}')
    elif url.endswith('/connect'):
        print('<h1>Connect an AI to Moory</h1>')
    elif '--data' not in args:
        print(os.environ.get('MOCK_UNAUTH_CODE', '401'))
    elif 'initialize' in args[args.index('--data') + 1]:
        print('{"protocolVersion":"2025-03-26"}')
    elif 'tools/list' in args[args.index('--data') + 1]:
        print('{"tools":["list_projects"]}')
    else:
        print('{"authentication":"ok"}')
elif name == 'ufw':
    if args == ['status']:
        print('Status: inactive')
elif name == 'git':
    if args[:1] == ['clone']:
        dest = Path(args[-1])
        (dest / 'scripts').mkdir(parents=True, exist_ok=True)
        (dest / '.git').mkdir(exist_ok=True)
        stub = dest / 'scripts' / 'install.sh'
        stub.write_text(
            '#!/usr/bin/env bash\n'
            'printf "%s\\n" "$@" > "$MOCK_ROOT/installer-args.txt"\n'
            'printf "%s" "${MOORY_SOURCE_REF:-}" > "$MOCK_ROOT/installer-ref.txt"\n'
            'echo stub-installer-ran\n')
        stub.chmod(0o755)
    elif 'rev-parse' in args and '--quiet' in args:
        sys.exit(1)
    elif 'rev-parse' in args:
        print(os.environ.get('MOCK_HEAD', 'b' * 40))
    elif 'get-url' in args:
        print('https://github.com/dalmaktube-creator/DV-Moory.git')
# apt-get, chown, useradd, ss, caddy, getent, runuser: succeed silently.
'''


class Sandbox:
    def __init__(self, test):
        temporary = tempfile.TemporaryDirectory()
        test.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for path in ('etc/moory', 'etc/caddy/conf.d', 'etc/systemd/system',
                     'usr/local/bin', 'usr/local/lib/moory', 'srv', 'root',
                     'bin'):
            (self.root / path).mkdir(parents=True, exist_ok=True)
        (self.root / 'commands.jsonl').touch()
        (self.root / 'os-release').write_text('ID=ubuntu\nVERSION_ID=24.04\n')
        # age/age-keygen: the installer now verifies both binaries
        # after apt, so the sandbox provides them as apt would.
        for name in ('apt-get', 'age', 'age-keygen', 'systemctl', 'id',
                     'useradd', 'chown',
                     'install', 'python3', 'ss', 'caddy', 'getent', 'ufw',
                     'curl', 'runuser', 'git'):
            path = self.root / 'bin' / name
            path.write_text(DISPATCH.replace('__REAL_PYTHON__',
                                             sys.executable))
            path.chmod(0o755)
        self.env = {
            key: value for key, value in os.environ.items()
            if not key.startswith('MOORY_') and key != 'GITHUB_TOKEN'
        }
        self.env.update({
            'PATH': f"{self.root}/bin:" + os.environ['PATH'],
            'MOCK_ROOT': str(self.root),
            'REAL_PYTHON': sys.executable,
            'HOME': str(self.root),
            'TERM': 'dumb',
        })

    def patch(self, text):
        root = str(self.root)
        text = text.replace('[[ ${EUID} -eq 0 ]]', '[[ 1 -eq 1 ]]')
        text = text.replace('/etc/os-release', f'{root}/os-release')
        text = text.replace('/srv/moory', f'{root}/srv/moory')
        text = text.replace('^/srv/', f'^{root}/srv/')
        text = text.replace('/etc/', f'{root}/etc/')
        text = text.replace('/usr/local/', f'{root}/usr/local/')
        text = text.replace('/var/lib/', f'{root}/var/lib/')
        text = text.replace('/root/', f'{root}/root/')
        text = text.replace('[[ ! -e /$path ]]', f'[[ ! -e {root}/$path ]]')
        text = text.replace('rm -f "/$path"', f'rm -f "{root}/$path"')
        text = text.replace('-C / ', f'-C {root} ')
        return text

    def make_source(self, git_commit=False):
        source = self.root / 'source'
        (source / 'scripts').mkdir(parents=True)
        (source / 'src/moory').mkdir(parents=True)
        (source / 'systemd').mkdir()
        for path in (ROOT / 'scripts').iterdir():
            if path.is_file():
                (source / 'scripts' / path.name).write_text(
                    self.patch(path.read_text()))
                (source / 'scripts' / path.name).chmod(0o755)
        # Every app module the installer/updater may copy, so adding a
        # module never breaks this fixture (phase 2b generic copy).
        for module in (ROOT / 'src/moory').glob('*.py'):
            (source / 'src/moory' / module.name).write_text('# fixture\n')
        for unit in (ROOT / 'systemd').iterdir():
            if unit.is_file():
                (source / 'systemd' / unit.name).write_text(unit.read_text())
        (source / 'requirements.lock').write_text('# fixture\n')
        head = None
        if git_commit:
            env = {**self.env, 'PATH': os.environ['PATH']}
            for args in (['init', '-q'], ['config', 'user.email', 't@t'],
                         ['config', 'user.name', 't'], ['add', '-A'],
                         ['commit', '-qm', 'fixture']):
                subprocess.run(['git', '-C', str(source), *args], env=env,
                               check=True, capture_output=True)
            head = subprocess.run(
                ['git', '-C', str(source), 'rev-parse', 'HEAD'], env=env,
                check=True, capture_output=True, text=True).stdout.strip()
            # The installer resolves the source commit with git; use the
            # real git for install runs (bootstrap tests keep the mock).
            (self.root / 'bin/git').unlink()
        return source, head

    def commands(self):
        return [json.loads(line) for line in
                (self.root / 'commands.jsonl').read_text().splitlines()
                if line.strip()]

    def run(self, args, env_extra=None, timeout=60):
        env = {**self.env, **(env_extra or {})}
        return subprocess.run(args, env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True,
                              timeout=timeout)

    def write_answer(self, values, mode=0o600, name='answer.env'):
        path = self.root / name
        path.write_text(''.join(f'{k}={v}\n' for k, v in values.items()))
        path.chmod(mode)
        return path

    def seed_install_env(self, extra=''):
        config = (
            f'MOORY_ROOT={self.root}/srv/moory\n'
            'MOORY_PORT=8787\n'
            'MOORY_DOMAIN=\n'
            'MOORY_HTTPS_PORT=8443\n'
            'MOORY_TOOL_PROFILE=core\n'
            'MOORY_LEGACY_TOKEN_DISABLED=1\n'
            'MOORY_OPERATOR_NOTE=keep-me\n'
            + extra)
        (self.root / 'etc/moory/install.env').write_text(config)
        return config

    def seed_caddyfile(self):
        (self.root / 'etc/caddy/Caddyfile').write_text(
            '{\n}\nimport ' + str(self.root) + '/etc/caddy/conf.d/*.caddy\n')


class UnattendedInstall(unittest.TestCase):
    def test_pat_install_preserves_extras_and_records_pin(self):
        box = Sandbox(self)
        source, head = box.make_source(git_commit=True)
        box.seed_install_env()
        box.seed_caddyfile()
        token_file = box.root / 'github-token.txt'
        token_file.write_text(FAKE_TOKEN + '\n')
        token_file.chmod(0o600)
        answer = box.write_answer({
            'MOORY_ROOT': f'{box.root}/srv/moory',
            'MOORY_PORT': '8787',
            'MOORY_DOMAIN': 'mcp.example.test',
            'MOORY_HTTPS_PORT': '8443',
            'MOORY_GITHUB_AUTH_MODE': 'fine_grained_pat',
            'MOORY_GITHUB_TOKEN_FILE': str(token_file),
            'MOORY_SOURCE_REF': head,
        })
        result = box.run(['bash', str(source / 'scripts/install.sh'),
                          '--unattended', '--config', str(answer)])
        self.assertEqual(result.returncode, 0, result.stderr)
        config = (box.root / 'etc/moory/install.env').read_text()
        for expected in ('MOORY_DOMAIN=mcp.example.test',
                         'MOORY_PUBLIC_URL=https://mcp.example.test:8443',
                         'MOORY_CADDY_CONFIGURED=1',
                         'MOORY_TOOL_PROFILE=core',
                         'MOORY_LEGACY_TOKEN_DISABLED=1',
                         'MOORY_OPERATOR_NOTE=keep-me',
                         f'MOORY_SOURCE_REF={head}',
                         f'MOORY_SOURCE_COMMIT={head}'):
            self.assertEqual(config.count(expected), 1, expected)
        manifest = json.loads(
            (box.root / 'etc/moory/install-manifest.json').read_text())
        self.assertEqual(manifest['source_commit'], head)
        self.assertEqual(manifest['source_ref'], head)
        self.assertTrue(manifest['unattended'])
        runtime = box.root / 'srv/moory'
        self.assertEqual((runtime / 'config/github-token').read_text(),
                         FAKE_TOKEN)
        mode = stat.S_IMODE((runtime / 'config/github-token').stat().st_mode)
        self.assertEqual(mode, 0o640)
        self.assertIn('GITHUB_AUTH_MODE=fine_grained_pat',
                      (runtime / 'config/github-auth.env').read_text())
        self.assertTrue((box.root / 'etc/caddy/conf.d/moory.caddy').exists())
        self.assertIn(['systemctl', 'enable', '--now', 'moory.service'],
                      box.commands())
        # No secret in stdout, stderr or any mocked command's argv.
        caddy_env = (box.root / 'etc/moory/caddy.env').read_text()
        legacy = caddy_env.split('=', 1)[1].strip()
        haystack = (result.stdout + result.stderr
                    + (box.root / 'commands.jsonl').read_text())
        self.assertNotIn(FAKE_TOKEN, haystack)
        self.assertNotIn(legacy, haystack)

    def test_rejections_happen_before_any_mutation(self):
        cases = {}

        def case(name):
            def register(fn):
                cases[name] = fn
                return fn
            return register

        @case('answer file group-readable')
        def _(box, values):
            return box.write_answer(values, mode=0o640), {}

        @case('unknown key')
        def _(box, values):
            return box.write_answer({**values, 'MOORY_SURPRISE': '1'}), {}

        @case('secret value instead of file path')
        def _(box, values):
            return box.write_answer(
                {**values, 'MOORY_GITHUB_TOKEN': FAKE_TOKEN}), {}

        @case('duplicate key')
        def _(box, values):
            path = box.write_answer(values)
            with path.open('a') as handle:
                handle.write('MOORY_ROOT=/srv/other\n')
            return path, {}

        @case('token file group-readable')
        def _(box, values):
            Path(values['MOORY_GITHUB_TOKEN_FILE']).chmod(0o640)
            return box.write_answer(values), {}

        @case('missing auth mode')
        def _(box, values):
            values = {k: v for k, v in values.items()
                      if k != 'MOORY_GITHUB_AUTH_MODE'}
            return box.write_answer(values), {}

        @case('invalid profile')
        def _(box, values):
            return box.write_answer(
                {**values, 'MOORY_TOOL_PROFILE': 'everything'}), {}

        @case('caddy without domain')
        def _(box, values):
            return box.write_answer(
                {**values, 'MOORY_CONFIGURE_CADDY': '1'}), {}

        @case('pin mismatch')
        def _(box, values):
            return box.write_answer(
                {**values, 'MOORY_SOURCE_REF': 'a' * 40}), {}

        @case('pin traversal')
        def _(box, values):
            return box.write_answer(
                {**values, 'MOORY_SOURCE_REF': '../evil'}), {}

        @case('token in environment')
        def _(box, values):
            return box.write_answer(values), {'GITHUB_TOKEN': FAKE_TOKEN}

        for name, prepare in cases.items():
            with self.subTest(name=name):
                box = Sandbox(self)
                source, _ = box.make_source(git_commit=True)
                seeded = box.seed_install_env()
                token_file = box.root / 'github-token.txt'
                token_file.write_text(FAKE_TOKEN)
                token_file.chmod(0o600)
                values = {
                    'MOORY_ROOT': f'{box.root}/srv/moory',
                    'MOORY_GITHUB_AUTH_MODE': 'fine_grained_pat',
                    'MOORY_GITHUB_TOKEN_FILE': str(token_file),
                }
                answer, env_extra = prepare(box, values)
                result = box.run(
                    ['bash', str(source / 'scripts/install.sh'),
                     '--unattended', '--config', str(answer)],
                    env_extra=env_extra)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(
                    any(c[0] == 'apt-get' for c in box.commands()),
                    'rejection must happen before apt/mutation')
                self.assertEqual(
                    (box.root / 'etc/moory/install.env').read_text(), seeded)
                self.assertNotIn(FAKE_TOKEN, result.stdout + result.stderr)

    def test_no_domain_none_auth_skips_caddy_and_keeps_legacy_flag(self):
        box = Sandbox(self)
        source, _ = box.make_source()
        box.seed_install_env()
        answer = box.write_answer({
            'MOORY_ROOT': f'{box.root}/srv/moory',
            'MOORY_DOMAIN': 'skip',
            'MOORY_GITHUB_AUTH_MODE': 'none',
            'MOORY_CONFIGURE_CADDY': '0',
        })
        result = box.run(['bash', str(source / 'scripts/install.sh'),
                          '--config', str(answer)])
        self.assertEqual(result.returncode, 0, result.stderr)
        config = (box.root / 'etc/moory/install.env').read_text()
        self.assertIn('MOORY_CADDY_CONFIGURED=0', config)
        self.assertIn('MOORY_LEGACY_TOKEN_DISABLED=1', config)
        self.assertIn('MOORY_OPERATOR_NOTE=keep-me', config)
        self.assertNotIn('MOORY_PUBLIC_URL=', config)
        self.assertFalse(
            (box.root / 'etc/caddy/conf.d/moory.caddy').exists())
        manifest = json.loads(
            (box.root / 'etc/moory/install-manifest.json').read_text())
        self.assertEqual(manifest['domain'], '')
        self.assertIsNone(manifest['source_commit'])

    def test_github_app_unattended(self):
        box = Sandbox(self)
        source, _ = box.make_source()
        key_file = box.root / 'app-key.pem'
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'ED25519',
                        '-out', str(key_file)],
                       check=True, capture_output=True)
        key_file.chmod(0o600)
        answer = box.write_answer({
            'MOORY_ROOT': f'{box.root}/srv/moory',
            'MOORY_DOMAIN': 'skip',
            'MOORY_GITHUB_AUTH_MODE': 'github_app',
            'MOORY_GITHUB_APP_ID': '12345',
            'MOORY_GITHUB_INSTALLATION_ID': '67890',
            'MOORY_GITHUB_OWNER': 'example-owner',
            'MOORY_GITHUB_PRIVATE_KEY_FILE': str(key_file),
        })
        result = box.run(['bash', str(source / 'scripts/install.sh'),
                          '--unattended', '--config', str(answer)])
        self.assertEqual(result.returncode, 0, result.stderr)
        runtime = box.root / 'srv/moory'
        self.assertEqual((runtime / 'config/github-app.pem').read_text(),
                         key_file.read_text())
        auth = (runtime / 'config/github-auth.env').read_text()
        self.assertIn('GITHUB_AUTH_MODE=github_app', auth)
        self.assertIn('GITHUB_APP_ID=12345', auth)
        self.assertNotIn('PRIVATE KEY', result.stdout + result.stderr)

    def test_existing_auth_is_default_on_reinstall(self):
        box = Sandbox(self)
        source, _ = box.make_source()
        box.seed_install_env()
        config_dir = box.root / 'srv/moory/config'
        config_dir.mkdir(parents=True)
        auth = 'GITHUB_AUTH_MODE=fine_grained_pat\nGITHUB_TOKEN_PATH=x\n'
        (config_dir / 'github-auth.env').write_text(auth)
        answer = box.write_answer({
            'MOORY_ROOT': f'{box.root}/srv/moory',
            'MOORY_DOMAIN': 'skip',
        })
        result = box.run(['bash', str(source / 'scripts/install.sh'),
                          '--unattended', '--config', str(answer)],
                         env_extra={'MOORY_LOG_DIR': str(box.root / 'logs')})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((config_dir / 'github-auth.env').read_text(), auth)
        # Quiet output: bars on the terminal, detail in the capped log.
        self.assertIn('install complete', result.stdout)
        logs = list((box.root / 'logs').glob('install-*.log'))
        self.assertEqual(len(logs), 1)
        self.assertIn('Keeping existing GitHub authentication',
                      logs[0].read_text())

    def test_configure_caddy_preserves_every_extra_key(self):
        box = Sandbox(self)
        source, _ = box.make_source()
        box.seed_install_env(extra='MOORY_SOURCE_COMMIT=' + 'c' * 40 + '\n')
        box.seed_caddyfile()
        result = box.run(['bash', str(source / 'scripts/configure-caddy.sh'),
                          'mcp.example.test', '8787', '8443'])
        self.assertEqual(result.returncode, 0, result.stderr)
        config = (box.root / 'etc/moory/install.env').read_text()
        for expected in ('MOORY_TOOL_PROFILE=core',
                         'MOORY_LEGACY_TOKEN_DISABLED=1',
                         'MOORY_OPERATOR_NOTE=keep-me',
                         'MOORY_SOURCE_COMMIT=' + 'c' * 40,
                         'MOORY_CADDY_CONFIGURED=1',
                         'MOORY_PUBLIC_URL=https://mcp.example.test:8443'):
            self.assertEqual(config.count(expected), 1, expected)

    def test_interactive_prompts_remain(self):
        installer = (ROOT / 'scripts/install.sh').read_text()
        setup = (ROOT / 'scripts/moory-setup').read_text()
        for prompt in ('Data path', 'Local MCP port', 'Public MCP domain',
                       'Public HTTPS port'):
            self.assertIn(prompt, installer)
        for prompt in ('Select mode [1/2]', 'Paste GitHub token (hidden)',
                       'Add a repository now? [Y/n]'):
            self.assertIn(prompt, setup)


class BootstrapPin(unittest.TestCase):
    def make_bootstrap(self, box):
        text = (ROOT / 'install.sh').read_text()
        text = box.patch(text)
        text = text.replace('/opt/moory', f'{box.root}/opt/moory')
        text = text.replace('/dev/tty', '/dev/null')
        text = text.replace(
            "stat -c '%u' \"$INSTALL_DIR\") -eq 0",
            "stat -c '%u' \"$INSTALL_DIR\") -ge 0")
        path = box.root / 'bootstrap.sh'
        path.write_text(text)
        return path

    def test_pinned_commit_unattended(self):
        box = Sandbox(self)
        bootstrap = self.make_bootstrap(box)
        pin = 'd' * 40
        result = box.run(
            ['bash', str(bootstrap), '--ref', pin, '--unattended',
             '--config', '/root/answer.env'],
            env_extra={'MOCK_HEAD': pin,
                       'MOORY_LOG_DIR': str(box.root / 'logs')})
        self.assertEqual(result.returncode, 0, result.stderr)
        commands = box.commands()
        self.assertTrue(any(c[0] == 'git' and 'clone' in c
                            for c in commands))
        self.assertTrue(any(c[0] == 'git' and 'fetch' in c and pin in c
                            for c in commands))
        self.assertTrue(any(c[0] == 'git' and 'checkout' in c
                            and '--detach' in c and pin in c
                            for c in commands))
        args = (box.root / 'installer-args.txt').read_text().splitlines()
        self.assertEqual(args, ['--unattended', '--config',
                                '/root/answer.env'])
        self.assertEqual((box.root / 'installer-ref.txt').read_text(), pin)
        # Quiet output: bars on the terminal, pin detail in the log.
        self.assertIn('download complete', result.stdout)
        logs = list((box.root / 'logs').glob('install-*.log'))
        self.assertEqual(len(logs), 1)
        self.assertIn(f'commit={pin}', logs[0].read_text())

    def test_invalid_ref_rejected_before_clone(self):
        for ref in ('../evil', '-x', 'a..b', 'a//b'):
            with self.subTest(ref=ref):
                box = Sandbox(self)
                bootstrap = self.make_bootstrap(box)
                result = box.run(['bash', str(bootstrap), '--ref', ref])
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(any(c[0] == 'git' for c in box.commands()))

    def test_default_bootstrap_still_main_interactive(self):
        box = Sandbox(self)
        bootstrap = self.make_bootstrap(box)
        result = box.run(['bash', str(bootstrap)])
        self.assertEqual(result.returncode, 0, result.stderr)
        clones = [c for c in box.commands()
                  if c[0] == 'git' and 'clone' in c]
        self.assertEqual(len(clones), 1)
        self.assertIn('main', clones[0])
        self.assertEqual((box.root / 'installer-args.txt').read_text().strip(), '')


class Healthcheck(unittest.TestCase):
    def make_health(self, box, *, domain='mcp.example.test',
                    legacy_disabled=True, caddy_configured=None,
                    token=None):
        runtime = box.root / 'srv/moory'
        for path in ('app', 'config', 'repos', 'logs', 'venv/bin'):
            (runtime / path).mkdir(parents=True, exist_ok=True)
        (runtime / 'app/server.py').write_text('# fixture\n')
        (runtime / 'config/projects.json').write_text('{}')
        (runtime / 'config/github-auth.env').write_text('# fixture\n')
        (runtime / 'logs/audit.jsonl').touch()
        (runtime / 'venv/bin/python').symlink_to(sys.executable)
        config = (f'MOORY_ROOT={runtime}\nMOORY_PORT=8787\n'
                  f'MOORY_DOMAIN={domain}\nMOORY_HTTPS_PORT=8443\n')
        if legacy_disabled:
            config += 'MOORY_LEGACY_TOKEN_DISABLED=1\n'
        if caddy_configured is not None:
            config += f'MOORY_CADDY_CONFIGURED={caddy_configured}\n'
        (box.root / 'etc/moory/install.env').write_text(config)
        if token is not None:
            (box.root / 'etc/moory/caddy.env').write_text(
                f'MOORY_TOKEN={token}\n')
        script = box.root / 'health.sh'
        script.write_text(box.patch(
            (ROOT / 'scripts/healthcheck.sh').read_text()))
        return script

    def curl_urls(self, box):
        return [c[-1] for c in box.commands() if c[0] == 'curl']

    def test_local_needs_no_legacy_token_or_public_endpoint(self):
        box = Sandbox(self)
        script = self.make_health(box)  # legacy disabled, no caddy.env
        result = box.run(['bash', str(script)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Local health: valid', result.stdout)
        urls = self.curl_urls(box)
        self.assertTrue(urls)
        self.assertTrue(all(u.startswith('http://127.0.0.1:8787/')
                            for u in urls))

    def test_local_without_domain_ignores_caddy(self):
        box = Sandbox(self)
        script = self.make_health(box, domain='', caddy_configured=0)
        result = box.run(['bash', str(script)],
                         env_extra={'MOCK_INACTIVE': 'caddy'})
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_local_failures(self):
        for name, env in (('metadata', {'MOCK_METADATA_FAIL': '1'}),
                          ('unauthenticated accepted',
                           {'MOCK_UNAUTH_CODE': '200'}),
                          ('service inactive', {'MOCK_INACTIVE': 'moory'})):
            with self.subTest(name=name):
                box = Sandbox(self)
                script = self.make_health(box)
                result = box.run(['bash', str(script)], env_extra=env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('FAILED:', result.stderr)

    def test_public_legacy_disabled_skips_authenticated_checks(self):
        box = Sandbox(self)
        script = self.make_health(box)
        result = box.run(['bash', str(script), '--public'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('authenticated public MCP checks skipped',
                      result.stdout)
        self.assertFalse(any('--data' in c for c in box.commands()
                             if c[0] == 'curl'))
        self.assertIn('https://mcp.example.test:8443/mcp',
                      self.curl_urls(box))

    def test_public_legacy_enabled_uses_token_from_header_file(self):
        box = Sandbox(self)
        script = self.make_health(box, legacy_disabled=False,
                                  token=FAKE_TOKEN)
        result = box.run(['bash', str(script), '--public'])
        self.assertEqual(result.returncode, 0, result.stderr)
        data_calls = [c for c in box.commands()
                      if c[0] == 'curl' and '--data' in c]
        self.assertEqual(len(data_calls), 3)
        haystack = (result.stdout + result.stderr
                    + (box.root / 'commands.jsonl').read_text())
        self.assertNotIn(FAKE_TOKEN, haystack)

    def test_public_legacy_enabled_without_token_fails(self):
        box = Sandbox(self)
        script = self.make_health(box, legacy_disabled=False)
        result = box.run(['bash', str(script), '--public'])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('legacy token configuration is missing',
                      result.stderr)

    def test_public_without_domain_fails(self):
        box = Sandbox(self)
        script = self.make_health(box, domain='', caddy_configured=0)
        result = box.run(['bash', str(script), '--public'])
        self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    unittest.main()
