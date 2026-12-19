"""Restricted workspace operations. Run ONLY inside a dedicated isolated VM.

These path checks are defense in depth, NOT an OS sandbox. Never run this
worker on a personal host. Do not expose it until authentication, VM setup,
transport and resource limits have been reviewed.
"""
from __future__ import annotations
import hashlib
import os
from pathlib import Path, PurePosixPath
import platform
import stat
import subprocess
import tempfile
import sys
import threading

MAX_BYTES = 100_000
MAX_FILES = 200

class WorkerError(ValueError):
    pass

def _path(root: Path, value: str, *, must_exist: bool = True) -> Path:
    if not isinstance(value, str) or not value or len(value) > 512:
        raise WorkerError('invalid path')
    if '\\' in value or ':' in value or '\x00' in value:
        raise WorkerError('invalid path')
    raw = value.split('/')
    if any(not p or p in ('.', '..') or p.endswith((' ', '.')) for p in raw):
        raise WorkerError('invalid path')
    # Windows device names can resolve to devices even with extensions.
    for part in raw:
        lowered = part.casefold()
        if lowered in {'.git', '.ssh', 'secrets', 'credentials', 'credentials.json', 'auth.json'} or lowered.startswith('.env') or lowered.endswith(('.pem', '.key', '.p12', '.pfx', '.keystore')):
            raise WorkerError('sensitive path not allowed')
        stem = part.split('.')[0].upper()
        if stem in {'CON','PRN','AUX','NUL',*[f'COM{x}' for x in range(1,10)],*[f'LPT{x}' for x in range(1,10)]}:
            raise WorkerError('invalid path')
    base = root.resolve(strict=True)
    current = base
    for i, part in enumerate(raw):
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            if must_exist or i != len(raw)-1:
                raise WorkerError('path not found') from None
            break
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400):
            raise WorkerError('links are not allowed')
        if stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
            raise WorkerError('hard links are not allowed')
        if i < len(raw)-1 and not stat.S_ISDIR(info.st_mode):
            raise WorkerError('invalid parent')
    # This does not remove TOCTOU races: VM isolation is mandatory.
    if not current.resolve(strict=False).is_relative_to(base):
        raise WorkerError('path outside workspace')
    return current

def looks_like_windows_vm() -> bool:
    """Accident-prevention check, not proof of isolation or an attestation."""
    if os.name != 'nt': return False
    binary=Path(os.environ.get('SystemRoot', r'C:\Windows'))/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    try:
        proc=subprocess.run([str(binary),'-NoProfile','-NonInteractive','-Command',
                             '(Get-CimInstance Win32_ComputerSystem).Model'],
                            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=12,check=True,
                            creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        model=proc.stdout.decode('utf-8','replace').strip().lower()
        return any(name in model for name in ('virtual machine','virtualbox','vmware','kvm','qemu'))
    except (OSError,subprocess.SubprocessError): return False

def device_info() -> dict:
    info = {'os': platform.system(), 'os_version': platform.release(),
            'architecture': platform.machine(), 'logical_cpu_count': os.cpu_count(),
            'gpu': [], 'cuda_available': 'not tested'}
    if os.name == 'nt':
        # Fixed NVIDIA locations only; never accept an executable from a job.
        locations = [Path(os.environ.get('SystemRoot', r'C:\Windows'))/'System32'/'nvidia-smi.exe',
                     Path(os.environ.get('ProgramFiles', r'C:\Program Files'))/'NVIDIA Corporation'/'NVSMI'/'nvidia-smi.exe']
    else:
        locations = [Path('/usr/bin/nvidia-smi')]
    executable = next((p for p in locations if p.is_file()), None)
    if executable:
        try:
            completed = subprocess.run([str(executable),'--query-gpu=name,memory.total,driver_version',
                                        '--format=csv,noheader,nounits'], stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, timeout=5, check=True)
            output = completed.stdout[:8192].decode('utf-8','replace')
            for line in output.splitlines()[:8]:
                parts=[part.strip() for part in line.split(',')]
                if len(parts)==3:
                    info['gpu'].append({'name':parts[0][:120], 'memory_mb':parts[1][:24], 'driver':parts[2][:40]})
        except (OSError, subprocess.SubprocessError):
            info['gpu_query_error'] = True
    return info

def list_files(root: Path, name: str = "") -> dict:
    directory = root if name == "" else _path(root, name)
    if not directory.is_dir(): raise WorkerError("not a directory")
    result = []
    for entry in directory.iterdir():
        try:
            rel = entry.relative_to(root).as_posix()
            try: _path(root, rel)
            except WorkerError: continue
            st = entry.lstat()
            if stat.S_ISLNK(st.st_mode) or getattr(st, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400):
                continue
            if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                continue
            result.append({'name': entry.name, 'kind': 'directory' if stat.S_ISDIR(st.st_mode) else 'file'})
            if len(result) > MAX_FILES:
                break
        except OSError:
            continue
    return {'entries': sorted(result[:MAX_FILES], key=lambda x: x['name'].casefold()), 'truncated': len(result)>MAX_FILES}

def read_text(root: Path, name: str) -> dict:
    path = _path(root, name)
    if not path.is_file():
        raise WorkerError('not a regular file')
    with path.open('rb') as f:
        data = f.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise WorkerError('file too large')
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise WorkerError('not UTF-8 text') from None
    return {'text': text, 'sha256': hashlib.sha256(data).hexdigest()}

def write_text(root: Path, name: str, text: str, expected_sha256: str) -> dict:
    if not isinstance(text, str) or len(text.encode('utf-8')) > MAX_BYTES:
        raise WorkerError('invalid content')
    path = _path(root, name, must_exist=False)
    if path.exists():
        current = read_text(root, name)
        if current['sha256'] != expected_sha256:
            raise WorkerError('file changed; read it again')
    elif expected_sha256 != 'new':
        raise WorkerError('file does not exist')
    data = text.encode('utf-8')
    temp = None
    try:
        with tempfile.NamedTemporaryFile(mode='wb', dir=path.parent, prefix='.lab-', delete=False) as f:
            temp = Path(f.name)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        # Prevent accidental overwrite for a new file. Existing-file update is
        # optimistic but not atomic against another local writer; single worker
        # and an isolated workspace are required.
        if expected_sha256 == 'new':
            os.link(temp, path)
            temp.unlink()
        else:
            if read_text(root, name)['sha256'] != expected_sha256:
                raise WorkerError('file changed; read it again')
            os.replace(temp, path)
        temp = None
    except FileExistsError:
        raise WorkerError('file already exists') from None
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)
    return {'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data)}

def execute(root: Path, job: dict, *, allow_tests: bool = False, cancel_event=None) -> dict:
    """Execute fixed workspace actions only; no shell and no network access."""
    action = job.get('action')
    expected = {
        'device_info': {'id', 'action'}, 'run_tests': {'id', 'action'}, 'list_files': {'id', 'action', 'path'},
        'read_text': {'id', 'action', 'path'},
        'write_text': {'id', 'action', 'path', 'text', 'expected_sha256'},
    }
    if not isinstance(action, str) or action not in expected or set(job) not in (expected[action], expected[action] | {'title'}):
        raise WorkerError('unsupported action or fields')
    if action == 'device_info': return device_info()
    if action == 'run_tests':
        if not allow_tests: raise WorkerError('test runs disabled by operator')
        return run_tests(root,cancel_event=cancel_event)
    if action == 'list_files': return list_files(root, job['path'])
    if action == 'read_text': return read_text(root, job['path'])
    if action == 'write_text': return write_text(root, job['path'], job['text'], job['expected_sha256'])
    raise WorkerError('unsupported action')


def run_tests(root: Path, cancel_event=None) -> dict:
    """Run a fixed unittest command inside the VM; no command arguments accepted.

    Tests execute project code. They are not a sandbox: the VM must be isolated,
    network-restricted and resource-limited. Process-tree limits are best-effort,
    not a sandbox. No host files or credentials may be mounted.
    """
    tests = _path(root, 'tests')
    if not tests.is_dir(): raise WorkerError('tests directory not found')
    executable = Path(sys.executable)
    if os.name == 'nt' and executable.name.lower() == 'pythonw.exe':
        exe = executable.with_name('python.exe')
        if exe.is_file(): executable=exe
    env = {k: os.environ[k] for k in ('SYSTEMROOT','WINDIR','TEMP','TMP','PATH','HOME','USERPROFILE') if k in os.environ}
    from process_job import launch, kill_tree, JobError
    try:
        proc, job = launch(executable, root, env)
    except JobError as exc:
        raise WorkerError("Unable to confine test process") from exc
    captured=bytearray(); truncated=False
    def read_output():
        nonlocal truncated
        while True:
            chunk=proc.stdout.read(4096)
            if not chunk: break
            remaining=50000-len(captured)
            if remaining > 0: captured.extend(chunk[:remaining])
            if len(chunk)>remaining: truncated=True
    reader=threading.Thread(target=read_output,daemon=True); reader.start()
    timed_out=False;cancelled=False
    import time as _time
    end=_time.monotonic()+120
    while True:
        if cancel_event is not None and cancel_event.is_set():
            cancelled=True;kill_tree(proc,job);proc.wait(timeout=10);code=proc.returncode;break
        remaining=end-_time.monotonic()
        if remaining<=0:
            timed_out=True;kill_tree(proc,job);proc.wait(timeout=10);code=proc.returncode;break
        try:
            code=proc.wait(timeout=min(0.1,remaining));break
        except subprocess.TimeoutExpired:
            continue
    kill_tree(proc,job)
    reader.join(timeout=3)
    if not reader.is_alive(): proc.stdout.close()
    return {'exit_code':code, 'timed_out':timed_out, 'cancelled':cancelled, 'output':captured.decode('utf-8','replace'),
            'truncated':truncated or reader.is_alive()}
