"""One verified HTTP connection and command queue for an IDA opening."""

import asyncio
from collections import deque
from contextlib import closing
from dataclasses import dataclass
import hmac
from http.client import HTTPConnection, HTTPException, HTTPResponse
import json
from pathlib import Path
import secrets
import select
import socket
from typing import Protocol

from ida_mcp_extended.journal.requests import RequestTrace
from ida_mcp_extended.outcome import Outcome, ok
from ida_mcp_extended.transport.protocol import JSON_TYPE, ROWS_TYPE, WorkerEndpoint, encode_message, worker_proof
from ida_mcp_extended.transport.results import PagedResult


class CommandNotSent(ConnectionError):
    """The broker did not send the command for execution."""


class WorkerDisconnected(ConnectionError):
    """The broker lost the response after starting to send the command."""


class WorkerProcess(Protocol):
    @property
    def returncode(self) -> int | None: ...


_NETWORK_ERRORS = (OSError, HTTPException, ValueError, RecursionError)


@dataclass
class _Call:
    operation: str
    body: bytes
    future: asyncio.Future[Outcome]
    trace: RequestTrace | None


class WorkerConnection:
    """Commands enter one FIFO and any dispatched command is sent only once."""

    def __init__(self, *, endpoint: WorkerEndpoint | None = None):
        if endpoint is None:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as available:
                available.bind(("127.0.0.1", 0))
                endpoint = WorkerEndpoint.create(available.getsockname()[1])
        self._endpoint = endpoint
        self._queue: deque[_Call] = deque()
        self._pump: asyncio.Task[None] | None = None
        self._process: WorkerProcess | None = None
        self._ready = False
        self._attached_journal: Path | None = None
        self._control: HTTPConnection | None = None
        self._released = False

    @property
    def opening(self) -> str:
        return self._endpoint.opening

    @property
    def port(self) -> int:
        return self._endpoint.port

    def worker_environment(self) -> dict[str, str]:
        return self._endpoint.environment()

    async def verify_registration(self, *, select_opening: bool = False) -> bool:
        """Check the opening's proof without running an IDA operation."""
        try:
            connection = await asyncio.to_thread(self._verified_connection, 5)
        except (ConnectionRefusedError, CommandNotSent, HTTPException, ValueError, RecursionError):
            return False
        except OSError as exc:
            raise CommandNotSent(f"Could not confirm the registered IDA opening: {exc}") from exc
        connection.close()
        if select_opening:
            self._ready = True
        return True

    @property
    def controls_headless(self):
        if self._control is None or self._control.sock is None:
            return False
        return not select.select([self._control.sock], [], [], 0)[0]

    async def claim_headless(self):
        if self.controls_headless:
            return
        if self._control:
            self._control.close()
        connection = await asyncio.to_thread(self._claim_headless)
        if self._released:
            connection.close()
            raise CommandNotSent("The broker has released this opening.")
        self._control = connection

    def _claim_headless(self):
        connection = self._verified_connection(3)
        try:
            connection.sock.settimeout(3)
            connection.request("POST", "/headless_owner", body=encode_message({"opening": self.opening}),
                               headers={"Authorization": "Bearer " + self._endpoint.token, "Content-Type": JSON_TYPE})
            with connection.getresponse() as response:
                if response.status != 200 or self._length(response) != 0:
                    raise CommandNotSent("The headless opening did not grant broker ownership.")
                response.read()
            return connection
        except BaseException:
            connection.close()
            raise

    def release_headless(self):
        self._released = True
        if self._control is not None:
            self._control.close()
            self._control = None

    async def wait_until_ready(self, process: WorkerProcess, timeout: float):
        if self._process is not None and self._process is not process:
            raise CommandNotSent("This opening cannot attach to the supplied process.")
        self._process = process
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while process.returncode is None and (remaining := deadline - loop.time()) > 0:
            try:
                connection = await asyncio.to_thread(self._verified_connection, min(remaining, 1.0))
            except CommandNotSent:
                raise
            except _NETWORK_ERRORS:
                await asyncio.sleep(min(max(0, deadline - loop.time()), 0.1))
                continue
            connection.close()
            if process.returncode is None:
                self._ready = True
                return
        if process.returncode is not None:
            raise CommandNotSent(f"Worker exited during startup (code {process.returncode}).")
        raise CommandNotSent("Worker startup timed out.")

    async def call(self, operation: str, arguments: dict, occurrence: str,
                   *, trace: RequestTrace | None = None) -> Outcome:
        if not isinstance(operation, str) or not operation.isascii() or not operation.isidentifier():
            raise ValueError("Invalid operation name.")
        if not self._ready:
            raise CommandNotSent("Select a live connection before sending a command.")
        # Older GUI workers still use journal_required when recording a command.
        body = encode_message({"opening": self.opening, "arguments": arguments, "occurrence": occurrence,
                               "record": trace is not None, "journal_required": trace is not None})
        future = asyncio.get_running_loop().create_future()
        future.add_done_callback(self._observe)
        self._queue.append(_Call(operation, body, future, trace))
        if self._pump is None or self._pump.done():
            self._pump = asyncio.create_task(self._dispatch())
        return await asyncio.shield(future)

    @staticmethod
    def _observe(future: asyncio.Future[Outcome]):
        if not future.cancelled():
            future.exception()

    async def attach_journal(self, path: Path):
        if self._attached_journal != path:
            await asyncio.to_thread(self._attach, path)
            self._attached_journal = path

    def _attach(self, path: Path):
        with closing(self._verified_connection(5)) as connection:
            connection.request("POST", "/attach", body=encode_message({"opening": self.opening, "journal": str(path)}),
                               headers={"Authorization": "Bearer " + self._endpoint.token, "Content-Type": JSON_TYPE})
            with connection.getresponse() as response:
                response.read()
                if response.status != 200:
                    raise CommandNotSent(f"The GUI worker refused the journal binding (HTTP {response.status}).")

    async def _dispatch(self):
        while self._queue:
            entry = self._queue.popleft()
            if not self._ready:
                entry.future.set_exception(CommandNotSent("The connection stopped before dispatch."))
                continue
            try:
                connection = await asyncio.to_thread(self._verified_connection, 5)
            except _NETWORK_ERRORS as exc:
                entry.future.set_exception(CommandNotSent(f"Could not connect to the database worker: {exc}"))
                continue
            try:
                if entry.trace is not None:
                    await entry.trace.stage("dispatching")
                reply = await asyncio.to_thread(self._send, connection, entry)
            except WorkerDisconnected as exc:
                self._ready = False
                entry.future.set_exception(exc)
            except Exception as exc:
                entry.future.set_exception(exc)
            else:
                entry.future.set_result(reply)
                del reply
            finally:
                connection.close()

    def _send(self, connection: HTTPConnection, entry: _Call) -> Outcome:
        self._require_process()
        try:
            connection.request("POST", "/" + entry.operation, body=entry.body, headers={
                "Authorization": "Bearer " + self._endpoint.token,
                "Content-Type": JSON_TYPE,
            })
            with connection.getresponse() as response:
                if response.status in (400, 403, 404, 409, 503):
                    raise CommandNotSent(f"The worker declined execution (HTTP {response.status}).")
                if response.status != 200:
                    raise ValueError(f"The worker returned HTTP {response.status}.")
                return self._receive(response)
        except CommandNotSent:
            raise
        except _NETWORK_ERRORS as exc:
            raise WorkerDisconnected(f"Connection to the IDA worker was interrupted: {exc}") from exc

    def _require_process(self):
        if self._process is not None and self._process.returncode is not None:
            raise CommandNotSent("The database worker has exited.")

    def _verified_connection(self, timeout: float) -> HTTPConnection:
        self._require_process()
        connection = HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        connection.auto_open = 0
        try:
            connection.connect()
            physical_socket = connection.sock
            challenge = secrets.token_hex(32)
            connection.request("GET", "/ready", headers={"X-Challenge": challenge})
            with connection.getresponse() as response:
                if response.status != 200 or not 0 <= self._length(response) <= 1024:
                    raise CommandNotSent("The listener did not prove its worker identity.")
                proof = json.loads(response.read())
            expected = worker_proof(self._endpoint.token.encode("ascii"), self.opening, challenge.encode("ascii"))
            reported = proof.get("proof") if isinstance(proof, dict) else None
            if (not isinstance(reported, str) or not reported.isascii()
                    or not hmac.compare_digest(reported, expected)
                    or proof.get("opening") != self.opening or connection.sock is not physical_socket):
                raise CommandNotSent("The listener did not prove its worker identity on this socket.")
            self._require_process()
            physical_socket.settimeout(None)
            return connection
        except BaseException:
            connection.close()
            raise

    @staticmethod
    def _length(response: HTTPResponse) -> int:
        if response.length is None or response.length < 0:
            raise ValueError("The worker response needs a content length.")
        return response.length

    def _receive(self, response: HTTPResponse) -> Outcome:
        length = self._length(response)
        content_type = response.getheader("Content-Type")
        if content_type == JSON_TYPE:
            return Outcome.from_wire(json.loads(response.read().decode("utf-8")))
        if content_type != ROWS_TYPE:
            raise ValueError("Unknown worker response content type.")
        data = response.read()
        if len(data) != length:
            raise ValueError("The worker response ended before all rows arrived.")
        return ok(PagedResult(data))
