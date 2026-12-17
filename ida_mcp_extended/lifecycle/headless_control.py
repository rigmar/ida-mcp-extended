"""Discovery and ownership of a headless opening across broker restarts."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
from threading import Lock, Timer
from time import monotonic

from ida_mcp_extended.lifecycle.process import HeadlessChild as HeadlessChild, WindowsProcess, current_process_created
from ida_mcp_extended.transport.protocol import WorkerEndpoint, encode_message


ORPHAN_GRACE_SECONDS = 60


class HeadlessControl:
    """Only the current broker may hold the control connection."""

    def __init__(self, enqueue):
        self._lock = Lock()
        self._state = "waiting"
        self._timer = None
        self._deadline = None
        self._enqueue = enqueue

    def wait_for_broker(self):
        with self._lock:
            if self._state == "stopped":
                return
            self._state = "waiting"
            self._deadline = monotonic() + ORPHAN_GRACE_SECONDS
            timer = Timer(ORPHAN_GRACE_SECONDS, self._expire, args=(self._deadline,))
            timer.daemon = True
            self._timer = timer
            timer.start()

    def _expire(self, deadline):
        with self._lock:
            if self._timer is not None and self._deadline == deadline:
                self._timer = None
                self._state = "saving"
                self._enqueue()

    def claim(self):
        with self._lock:
            if self._state != "waiting" or (self._deadline is not None and monotonic() >= self._deadline):
                return False
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
            self._state = "owned"
            self._deadline = None
            return True

    @property
    def held(self) -> bool:
        with self._lock:
            return self._state == "owned"

    def close_failed(self):
        with self._lock:
            self._state = "waiting"
            self._deadline = None

    def stop(self):
        with self._lock:
            self._state = "stopped"
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None


@contextmanager
def publish_headless(directory: Path, endpoint: WorkerEndpoint, path: Path):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    record = directory / (endpoint.opening + ".json")
    temporary = record.with_suffix(".tmp")
    info = {"opening": endpoint.opening, "port": endpoint.port, "token": endpoint.token,
            "pid": os.getpid(), "path": str(path)}
    if os.name == "nt":
        info["created"] = current_process_created()
    try:
        with os.fdopen(os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
            stream.write(encode_message(info))
            if os.name != "nt":
                import fcntl

                stream.flush()
                fcntl.flock(stream, fcntl.LOCK_EX)
                temporary.replace(record)
                yield
                return
        temporary.replace(record)
        yield
    finally:
        temporary.unlink(missing_ok=True)
        record.unlink(missing_ok=True)


class RegisteredHeadlessProcess:
    """A POSIX lock follows the worker lifetime even when its PID is reused."""

    def __init__(self, record: Path, pid: int):
        self.pid = pid
        self.record = record

    @property
    def returncode(self):
        import fcntl

        try:
            with self.record.open("rb") as stream:
                try:
                    fcntl.flock(stream, fcntl.LOCK_SH | fcntl.LOCK_NB)
                except BlockingIOError:
                    return None
        except FileNotFoundError:
            return 0
        return 0


def read_headless(record: Path):
    info = json.loads(record.read_text(encoding="utf-8"))
    endpoint = WorkerEndpoint.from_registration(record.stem, info)
    path, pid = Path(info["path"]), info["pid"]
    if type(pid) is not int or pid <= 0 or not path.is_absolute():
        raise ValueError("Invalid headless registration.")
    process = WindowsProcess(pid, info["created"]) if os.name == "nt" else RegisteredHeadlessProcess(record, pid)
    return endpoint, path, process
