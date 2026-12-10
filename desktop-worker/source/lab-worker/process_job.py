"""Constrain the fixed test runner's child process tree.

This is defense in depth and NOT an isolation boundary. A dedicated VM without
host sharing and with resource/network restrictions is mandatory.
"""
import os
import signal
import subprocess

class JobError(RuntimeError): pass

class WindowsJob:
    def __init__(self, max_processes=16, max_memory=4*1024*1024*1024):
        import ctypes
        from ctypes import wintypes
        self.k=ctypes.WinDLL('kernel32',use_last_error=True)
        self.k.CreateJobObjectW.argtypes=[ctypes.c_void_p,wintypes.LPCWSTR]
        self.k.CreateJobObjectW.restype=wintypes.HANDLE
        self.k.SetInformationJobObject.argtypes=[wintypes.HANDLE,ctypes.c_int,ctypes.c_void_p,wintypes.DWORD]
        self.k.SetInformationJobObject.restype=wintypes.BOOL
        self.k.AssignProcessToJobObject.argtypes=[wintypes.HANDLE,wintypes.HANDLE]
        self.k.AssignProcessToJobObject.restype=wintypes.BOOL
        self.k.CloseHandle.argtypes=[wintypes.HANDLE]
        self.k.CloseHandle.restype=wintypes.BOOL
        class Basic(ctypes.Structure):
            _fields_=[('PerProcessUserTimeLimit',ctypes.c_longlong),('PerJobUserTimeLimit',ctypes.c_longlong),('LimitFlags',wintypes.DWORD),('MinimumWorkingSetSize',ctypes.c_size_t),('MaximumWorkingSetSize',ctypes.c_size_t),('ActiveProcessLimit',wintypes.DWORD),('Affinity',ctypes.c_size_t),('PriorityClass',wintypes.DWORD),('SchedulingClass',wintypes.DWORD)]
        class IO(ctypes.Structure):
            _fields_=[(x,ctypes.c_ulonglong) for x in ('ReadOperationCount','WriteOperationCount','OtherOperationCount','ReadTransferCount','WriteTransferCount','OtherTransferCount')]
        class Extended(ctypes.Structure):
            _fields_=[('BasicLimitInformation',Basic),('IoInfo',IO),('ProcessMemoryLimit',ctypes.c_size_t),('JobMemoryLimit',ctypes.c_size_t),('PeakProcessMemoryUsed',ctypes.c_size_t),('PeakJobMemoryUsed',ctypes.c_size_t)]
        self.handle=self.k.CreateJobObjectW(None,None)
        if not self.handle: raise JobError('Cannot create test process job')
        limits=Extended(); limits.BasicLimitInformation.LimitFlags=0x2000|0x8|0x200
        limits.BasicLimitInformation.ActiveProcessLimit=max_processes
        limits.JobMemoryLimit=max_memory
        if not self.k.SetInformationJobObject(self.handle,9,ctypes.byref(limits),ctypes.sizeof(limits)):
            self.close();raise JobError('Cannot restrict test process job')
    def assign(self, proc):
        if not self.k.AssignProcessToJobObject(self.handle, proc._handle):
            raise JobError('Cannot assign test process to job')
    def close(self):
        if getattr(self,'handle',None): self.k.CloseHandle(self.handle);self.handle=None


def launch(executable, root, env):
    # The child blocks on stdin before importing project tests. Assign it to the
    # Windows job first, then release it; Linux uses a fresh process group.
    bootstrap="import sys,runpy; go=sys.stdin.buffer.read(1); sys.exit(2) if go!=b'1' else None; sys.argv=['unittest','discover','-s','tests']; runpy.run_module('unittest',run_name='__main__')"
    job=WindowsJob() if os.name=='nt' else None
    flags=getattr(subprocess,'CREATE_NO_WINDOW',0) if os.name=='nt' else 0
    proc=None
    try:
        proc=subprocess.Popen([str(executable),'-I','-c',bootstrap], cwd=str(root),env=env,
                              stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                              creationflags=flags,start_new_session=os.name!='nt')
        if job: job.assign(proc)
        proc.stdin.write(b'1');proc.stdin.close()
        return proc,job
    except Exception:
        if proc is not None:
            proc.kill();proc.wait();proc.stdout.close()
        if job: job.close()
        raise

def kill_tree(proc,job):
    if job:
        job.close()  # KILL_ON_JOB_CLOSE terminates all job descendants
    else:
        try: os.killpg(proc.pid,signal.SIGKILL)
        except ProcessLookupError: pass
