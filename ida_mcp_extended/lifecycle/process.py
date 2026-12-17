"""Start and identify the operating-system processes which own IDA openings."""

from ctypes import wintypes
import asyncio
import ctypes
import os
import subprocess


def _kernel32():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    timestamp = ctypes.POINTER(wintypes.FILETIME)
    kernel.GetProcessTimes.argtypes = [wintypes.HANDLE, timestamp, timestamp, timestamp, timestamp]
    kernel.GetProcessTimes.restype = wintypes.BOOL
    return kernel


class WindowsProcess:
    def __init__(self, pid: int, created: int | None = None):
        self.pid = pid
        self._kernel = _kernel32()
        synchronize = 0x00100000
        query_limited_information = 0x1000
        self._handle = self._kernel.OpenProcess(synchronize | query_limited_information, False, pid)
        if not self._handle:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            creation, exit_time, kernel_time, user_time = (wintypes.FILETIME() for _ in range(4))
            if not self._kernel.GetProcessTimes(
                self._handle, ctypes.byref(creation), ctypes.byref(exit_time),
                ctypes.byref(kernel_time), ctypes.byref(user_time),
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            self.created = (creation.dwHighDateTime << 32) | creation.dwLowDateTime
            if (created is not None and created != self.created) or self.returncode is not None:
                raise ProcessLookupError("The registered process is no longer live.")
        except BaseException:
            self.close()
            raise

    @property
    def returncode(self) -> int | None:
        if not self._handle:
            return 0
        wait_timeout = 258
        return None if self._kernel.WaitForSingleObject(self._handle, 0) == wait_timeout else 0

    def close(self):
        if self._handle:
            self._kernel.CloseHandle(self._handle)
            self._handle = None


def current_process_created() -> int:
    process = WindowsProcess(os.getpid())
    try:
        return process.created
    finally:
        process.close()


class HeadlessChild:
    """Popen leaves custody of the child to its IDB owner when the broker exits."""

    def __init__(self, arguments, **options):
        self._child = subprocess.Popen(arguments, **options, stdin=subprocess.DEVNULL,
                                       start_new_session=os.name != "nt",
                                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self.pid = self._child.pid

    @property
    def returncode(self):
        return self._child.poll()


async def launch_gui_process(arguments, *, env, cwd):
    options = ({"creationflags": subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP}
               if os.name == "nt" else {"start_new_session": True})
    return await asyncio.create_subprocess_exec(*arguments, env=env, cwd=cwd, **options)
