"""Private HTTP listener with one database owner thread per opening."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BufferedIOBase
import json
import logging
from pathlib import Path
from queue import Queue
import socket
from threading import Event, Lock, Thread

from ida_mcp_extended.journal.requests import JournalError, RequestJournal, RequestTrace
from ida_mcp_extended.lifecycle.headless_control import HeadlessControl
from ida_mcp_extended.outcome import Outcome, error, observed
from ida_mcp_extended.transport.protocol import JSON_TYPE, ROWS_TYPE, WorkerEndpoint, encode_message, worker_proof
from ida_mcp_extended.transport.results import PagedResult, materialize_rows


_LOG = logging.getLogger(__name__)
_OWNER_LOST = object()


Operation = Callable[[dict, str], Outcome]


class _Reply:
    def __init__(self, value: dict | PagedResult):
        if isinstance(value, PagedResult):
            self.content_type = ROWS_TYPE
            self._data = value.data
        else:
            self.content_type = JSON_TYPE
            self._data = encode_message(value)
        self.length = len(self._data)

    def write_to(self, destination: BufferedIOBase):
        destination.write(self._data)


@dataclass
class _Command:
    name: str
    opening: str
    occurrence: str
    arguments: dict
    trace: RequestTrace | None = None
    done: Event = field(default_factory=Event)
    response_finished: Event = field(default_factory=Event)
    reply: _Reply | None = None
    status: int = 202


class WorkerHTTPServer(ThreadingHTTPServer):
    """Call serve() on the thread that owns the database."""

    allow_reuse_address = False
    allow_reuse_port = False

    def __init__(self, operations: Mapping[str, Operation], *,
                 endpoint: WorkerEndpoint | None = None, journal_path: Path | None = None,
                 journal: RequestJournal | None = None, orphan_close: Callable[[], None] | None = None):
        self.operations = operations
        endpoint = endpoint or WorkerEndpoint.from_environment()
        self.opening = endpoint.opening
        self._secret = endpoint.token.encode("ascii")
        self.authorization = b"Bearer " + self._secret
        if journal is None and journal_path is not None:
            journal = RequestJournal(journal_path, initialize=False)
        self.journal = journal
        self._journal_users: dict[RequestJournal, int] = {}
        self._seen: set[str] = set()
        self._queue = Queue()
        self._orphan_close = orphan_close
        self.control = HeadlessControl(lambda: self._queue.put(_OWNER_LOST)) if orphan_close else None
        self._lock = Lock()
        self.stopping = False
        super().__init__(("127.0.0.1", endpoint.port), WorkerRequest)

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def get_request(self):
        connection, peer = super().get_request()
        connection.settimeout(30)
        return connection, peer

    def serve(self, *, prepare: Callable[[], None] | None = None):
        if self.control is not None:
            self.control.wait_for_broker()
        listener = Thread(target=self.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        listener.start()
        try:
            # The broker can authenticate and claim this process while the owner
            # thread is opening the IDB. Commands stay queued until it is ready.
            if prepare is not None:
                try:
                    prepare()
                except Exception as exc:
                    self._fail_preparation(exc)
                    raise
            while (command := self._queue.get()) is not None:
                if command is _OWNER_LOST:
                    if not self.stopping:
                        self._orphan_close()
                        if not self.stopping:
                            self.control.close_failed()
                    continue
                if self.stopping:
                    self._complete(command, 503)
                    continue
                if command.opening != self.opening:
                    self._complete(command, 403)
                    continue
                self._complete(command, 200, self._run(command))
                if self.stopping:
                    command.response_finished.wait()
        finally:
            self.shutdown()

    def _fail_preparation(self, exc: Exception):
        # No new submissions after the sentinel. Release requests already waiting
        # for the initial readback without running a handler on an unopened IDB.
        self.stop_after_reply()
        failure = observed(error("open_failed", str(exc) or "Could not open the IDB."), "worker", "accepted")
        while (command := self._queue.get()) is not None:
            if command is _OWNER_LOST:
                continue
            if command.trace is not None:
                try:
                    command.trace.finish_worker(failure)
                except JournalError:
                    _LOG.exception("Could not record startup rejection for %r", command.occurrence)
            self._complete(command, 200, _Reply(failure.wire()))
            command.response_finished.wait()

    def _run(self, command: _Command) -> _Reply:
        trace = command.trace
        if trace is not None:
            try:
                trace.journal.record_stage(trace.occurrence_id, "running", source="worker")
            except JournalError as exc:
                outcome = observed(error("journal_unavailable", str(exc)), "worker", "accepted")
                return _Reply(outcome.wire())
        try:
            outcome = observed(materialize_rows(self.operations[command.name](command.arguments, command.occurrence)),
                               "worker", "running")
            rows = outcome.result
            reply = _Reply(rows if outcome.status == "ok" and isinstance(rows, PagedResult) else outcome.wire())
        except Exception as exc:
            outcome = observed(error("worker_failed", str(exc)), "worker", "running")
            reply = _Reply(outcome.wire())
        if trace is not None:
            try:
                trace.finish_worker(outcome)
            except JournalError:
                _LOG.exception("Could not record worker outcome for %r", command.occurrence)
        return reply

    def stop_after_reply(self):
        """Stop the owner loop after the current command's response is sent."""
        with self._lock:
            if not self.stopping:
                self.stopping = True
                self._queue.put(None)

    def bind_journal(self, path: Path) -> bool:
        with self._lock:
            if self.stopping:
                return False
            previous = self.journal
            if previous is None or previous.path != path:
                pending = next((journal for journal in self._journal_users if journal.path == path), None)
                self.journal = pending if pending is not None else RequestJournal(path, initialize=False)
                self._close_unused_journal(previous)
            return True

    def _close_unused_journal(self, journal: RequestJournal | None):
        if journal is not None and journal is not self.journal and journal not in self._journal_users:
            try:
                journal.close()
            except JournalError:
                _LOG.exception("Could not close the worker request journal")

    def server_close(self):
        if self.control is not None:
            self.control.stop()
        with self._lock:
            self.stopping = True
            previous, self.journal = self.journal, None
            self._close_unused_journal(previous)
        super().server_close()

    def submit(self, command: _Command, *, record: bool = False) -> int:
        with self._lock:
            if command.occurrence in self._seen:
                return 409
            if self.stopping or (self.control is not None and not self.control.held):
                return 503
            if record:
                journal = self.journal
                if journal is None:
                    raise JournalError("The worker has no attached journal.")
                journal.record_stage(command.occurrence, "accepted", source="worker")
                command.trace = RequestTrace(journal, command.occurrence)
                self._journal_users[journal] = self._journal_users.get(journal, 0) + 1
            self._seen.add(command.occurrence)
            self._queue.put(command)
            return 200

    def prove(self, challenge: str) -> str:
        return worker_proof(self._secret, self.opening, challenge.encode("ascii"))

    def receipt(self, command: _Command) -> tuple[int, _Reply | None]:
        with self._lock:
            return command.status, command.reply

    def release_reply(self, command: _Command):
        with self._lock:
            command.reply = None

    def _complete(self, command: _Command, status: int, reply: _Reply | None = None):
        with self._lock:
            command.arguments = {}
            command.status = status
            command.reply = reply
            if command.trace is not None:
                journal = command.trace.journal
                command.trace = None
                self._journal_users[journal] -= 1
                if self._journal_users[journal] == 0:
                    del self._journal_users[journal]
                    self._close_unused_journal(journal)
            command.done.set()


class WorkerRequest(BaseHTTPRequestHandler):
    server: WorkerHTTPServer
    protocol_version = "HTTP/1.1"
    _verified = False

    def handle(self):
        try:
            super().handle()
        except ConnectionError:
            self.close_connection = True

    def log_message(self, *args, **kwargs) -> None:
        pass  # The broker owns the command log.

    def _authorized(self):
        value = self.headers.get("Authorization", "").encode("latin-1")
        if self._verified and hmac.compare_digest(value, self.server.authorization):
            return True
        self.send_error(403)
        return False

    def do_GET(self):
        if self.path != "/ready":
            self.send_error(404)
            return
        challenge = self.headers.get("X-Challenge", "")
        if len(challenge) != 64 or any(char not in "0123456789abcdef" for char in challenge):
            self.send_error(400)
            return
        proof = self.server.prove(challenge)
        self._verified = self._send(_Reply({"opening": self.server.opening, "proof": proof}))

    def _read_body(self) -> dict:
        length = int(self.headers.get("Content-Length", ""))
        if length < 0 or self.headers.get("Transfer-Encoding"):
            raise ValueError("Invalid request framing.")
        body = self.rfile.read(length)
        if len(body) != length:
            raise ValueError("Incomplete request.")
        request = json.loads(body.decode("utf-8"))
        if not isinstance(request, dict):
            raise ValueError("Missing request object.")
        return request

    def _hold_headless_owner(self):
        control = self.server.control
        if control is None or self.server.stopping or not control.claim():
            self._send_status(409)
            return
        try:
            self.connection.settimeout(None)
            self._send_status(200)
            self.connection.recv(1)
        except OSError:
            pass
        finally:
            self.close_connection = True
            control.wait_for_broker()

    def do_POST(self):
        if not self._authorized():
            return
        name = self.path.removeprefix("/")
        if not self.path.startswith("/") or (name not in ("attach", "headless_owner") and name not in self.server.operations):
            self.send_error(404)
            return
        try:
            request = self._read_body()
            if request.get("opening") != self.server.opening:
                self.send_error(403)
                return
            if name == "headless_owner":
                self._hold_headless_owner()
                return
            if name == "attach":
                journal_path = request.get("journal")
                if not isinstance(journal_path, str) or not Path(journal_path).is_absolute():
                    raise ValueError("An absolute journal path is required.")
                self._send_status(200 if self.server.bind_journal(Path(journal_path)) else 503)
                return
            if not isinstance(request.get("arguments"), dict):
                raise ValueError("Missing arguments.")
            occurrence = request.get("occurrence")
            if not isinstance(occurrence, str) or not occurrence:
                raise ValueError("Missing occurrence.")
        except (ValueError, TypeError, RecursionError):
            self.send_error(400)
            return

        command = _Command(name, request["opening"], occurrence, request["arguments"])
        try:
            status = self.server.submit(command, record=request.get("record") is True)
        except JournalError as exc:
            outcome = observed(error("journal_unavailable", str(exc)), "worker", "received")
            self._send(_Reply(outcome.wire()))
            return
        if status != 200:
            self._send_status(status)
            return
        try:
            command.done.wait()
            status, reply = self.server.receipt(command)
            if reply is None:
                self._send_status(status)
            else:
                self._send(reply)
        finally:
            self.server.release_reply(command)
            command.response_finished.set()

    def _send_status(self, status: int):
        try:
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()
        except OSError:
            self.close_connection = True

    def _send(self, reply: _Reply) -> bool:
        try:
            self.send_response(200)
            self.send_header("Content-Type", reply.content_type)
            self.send_header("Content-Length", str(reply.length))
            if self.server.stopping:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            reply.write_to(self.wfile)
        except OSError:
            self.close_connection = True
            return False
        return True
