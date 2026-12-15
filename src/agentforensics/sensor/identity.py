"""Verify an owned, blocked Python worker before selecting a Frida target."""

import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import secrets
import sys


def worker_hello(nonce):
    """Report identity on the owned pipe; the controller must verify it independently."""
    return {"state": "worker_ready", "pid": os.getpid(), "ppid": os.getppid(),
            "executable": sys.executable, "controller_nonce": nonce}


def controller_nonce():
    """Create a per-launch protocol challenge, unrelated to API/SSH credentials."""
    return secrets.token_hex(16)


class WindowsProcess:
    """Hold a query/synchronize handle to bind identity to a live process object."""

    def __init__(self, pid):
        self.pid = pid
        self.api = ctypes.WinDLL("kernel32", use_last_error=True)
        api = self.api
        api.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        api.OpenProcess.restype = wintypes.HANDLE
        api.CloseHandle.argtypes = [wintypes.HANDLE]
        api.CloseHandle.restype = wintypes.BOOL
        api.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        api.WaitForSingleObject.restype = wintypes.DWORD
        api.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
        api.GetProcessTimes.restype = wintypes.BOOL
        api.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        api.QueryFullProcessImageNameW.restype = wintypes.BOOL
        self.handle = api.OpenProcess(0x1000 | 0x100000, False, pid)  # QUERY_LIMITED_INFORMATION | SYNCHRONIZE
        if not self.handle:
            raise OSError(ctypes.get_last_error(), "Cannot retain worker process")
        try:
            self.initial = self.inspect()
        except BaseException:
            self.close()
            raise

    def inspect(self):
        """Read image, creation time and PPID from OS APIs, never from worker text."""
        if self.api.WaitForSingleObject(self.handle, 0) != 258:  # WAIT_TIMEOUT = still alive
            raise RuntimeError("Worker terminated prematurely")
        times = [wintypes.FILETIME() for _ in range(4)]
        if not self.api.GetProcessTimes(self.handle, *(ctypes.byref(t) for t in times)):
            raise ctypes.WinError(ctypes.get_last_error())
        size = wintypes.DWORD(32768)
        image = ctypes.create_unicode_buffer(size.value)
        if not self.api.QueryFullProcessImageNameW(self.handle, 0, image, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        class Entry(ctypes.Structure):
            _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                        ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                        ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                        ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
                        ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]
        api = self.api
        api.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        api.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        api.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(Entry)]
        api.Process32FirstW.restype = wintypes.BOOL
        api.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(Entry)]
        api.Process32NextW.restype = wintypes.BOOL
        snapshot = api.CreateToolhelp32Snapshot(2, 0)
        if snapshot == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        parent = None
        try:
            entry = Entry()
            entry.dwSize = ctypes.sizeof(entry)
            valid = api.Process32FirstW(snapshot, ctypes.byref(entry))
            while valid:
                if entry.th32ProcessID == self.pid:
                    parent = entry.th32ParentProcessID
                    break
                valid = api.Process32NextW(snapshot, ctypes.byref(entry))
        finally:
            api.CloseHandle(snapshot)
        if parent is None or api.WaitForSingleObject(self.handle, 0) != 258:
            raise RuntimeError("Worker disappeared during OS identity query")
        return {"pid": self.pid, "ppid": parent, "image": image.value,
                "created": (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime}

    def close(self):
        """Release the retained OS handle without modifying the process."""
        if self.handle:
            self.api.CloseHandle(self.handle)
            self.handle = None


class VerifiedWorker:
    """Keep the verified launcher and interpreter identities alive until cleanup."""

    def __init__(self, process, hello, leases, evidence):
        self.process, self.hello, self.leases, self.evidence = process, hello, leases, evidence
        self.pid = hello["pid"]

    def check(self):
        """Recheck liveness and immutable OS identity immediately before attachment/release."""
        if self.process.poll() is not None:
            raise RuntimeError("Owned launcher/worker terminated prematurely")
        for lease in self.leases:
            if lease.inspect() != lease.initial:
                raise RuntimeError("OS process identity changed")

    def close(self):
        """Release all retained handles once sensor and process cleanup are finished."""
        for lease in self.leases:
            lease.close()
        self.leases = []


def verify_worker(process, hello, nonce, *, windows=None, lease_factory=WindowsProcess):
    """Accept only the live direct child or its immediate verified Windows interpreter.

    On POSIX Popen.poll independently checks the exact owned child through waitpid;
    interpreter indirection is rejected. Windows additionally queries image/PPID/
    creation time and retains process handles. No unverified reported PID is used.
    """
    if not isinstance(hello, dict) or hello.get("state") != "worker_ready" or hello.get("controller_nonce") != nonce:
        raise RuntimeError("Invalid worker handshake/challenge")
    if any(type(hello.get(key)) is not int or hello[key] <= 0 for key in ("pid", "ppid")):
        raise RuntimeError("Invalid worker PID/PPID")
    if hello.get("executable") != sys.executable or process.poll() is not None:
        raise RuntimeError("Wrong executable or terminated owned process")
    windows = sys.platform == "win32" if windows is None else windows
    leases = []
    try:
        if not windows:
            if hello["pid"] != process.pid or hello["ppid"] != os.getpid():
                raise RuntimeError("Worker is not the directly owned POSIX process")
            evidence = {"method": "Popen-owned-direct-child", "launcher_pid": process.pid, "worker_pid": hello["pid"]}
        else:
            root = lease_factory(process.pid)
            leases.append(root)
            worker = root if hello["pid"] == process.pid else lease_factory(hello["pid"])
            if worker is not root:
                leases.append(worker)
            allowed_images = {os.path.normcase(os.path.realpath(path)) for path in (sys.executable, sys._base_executable)}
            if root.initial["ppid"] != os.getpid() or worker.initial["ppid"] != hello["ppid"]:
                raise RuntimeError("OS parent identity disagrees with owned launch/handshake")
            if worker is not root and (worker.initial["ppid"] != process.pid or worker.initial["created"] < root.initial["created"]):
                raise RuntimeError("Worker is not the immediate child of the owned launcher")
            if any(os.path.normcase(os.path.realpath(lease.initial["image"])) not in allowed_images for lease in leases):
                raise RuntimeError("Unexpected OS process image")
            evidence = {"method": "Windows-retained-handles-and-process-snapshot", "launcher": root.initial,
                        "worker": worker.initial, "launcher_pid": process.pid, "worker_pid": hello["pid"]}
        verified = VerifiedWorker(process, hello, leases, evidence)
        verified.check()
        return verified
    except BaseException:
        for lease in leases:
            lease.close()
        raise
