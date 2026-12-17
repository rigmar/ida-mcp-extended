"""Loopback Streamable HTTP entry point for the Extended broker."""

import argparse
import asyncio
from contextlib import asynccontextmanager, contextmanager, nullcontext, suppress
import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import hashlib
import json
import logging
import os
from pathlib import Path
import secrets
import sys
import tempfile
import time
from typing import Any

from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.routing import Route
import uvicorn

from ida_mcp_extended.broker.openings import Broker
from ida_mcp_extended.broker.pages import Page, PageDelivery
from ida_mcp_extended.input_numbers import json_integer
from ida_mcp_extended.journal.requests import JournalError, RequestTrace
from ida_mcp_extended.tools.database import DATABASE_OPEN, REQUEST_LOOKUP
from ida_mcp_extended.tools.catalog import EDIT_BATCH, EDITORS, TOOLS
from ida_mcp_extended.tools.registry import Tool
from ida_mcp_extended.tools.contracts.database import CONTINUATION
from ida_mcp_extended.tools.contracts.validation import batch_validation_error, prepare_validator, validation_error
from ida_mcp_extended.transport.connection import CommandNotSent, WorkerDisconnected
from ida_mcp_extended.transport.results import PagedResult
from ida_mcp_extended.outcome import Outcome, error as fail, ok


_LOG = logging.getLogger(__name__)


def _published_schema(tool: Tool) -> dict:
    schema = tool.schema
    if not tool.paged:
        return schema
    definitions = {}
    if "$id" not in schema:
        definitions = {key: schema.pop(key) for key in ("$defs", "definitions") if key in schema}
    return {"type": "object", **definitions, "oneOf": [schema, CONTINUATION]}


@dataclass
class _Delivery:
    broker: Broker
    occurrence_id: str | None = None
    finished: bool = False
    failure: str | None = None
    closed: bool = False
    watcher: asyncio.Task | None = None
    assembling_page: PageDelivery | None = None
    outgoing_page: PageDelivery | None = None

    def begin_page_assembly(self, attempt: PageDelivery):
        if self.finished or self.closed or self.failure is not None:
            self.broker.pages.finish_delivery(attempt, False)
        else:
            self.assembling_page = attempt

    def discard_page_assembly(self):
        attempt = self.assembling_page
        self.assembling_page = None
        if attempt is not None:
            self.broker.pages.finish_delivery(attempt, False)

    def handoff_page_to_http(self):
        self.outgoing_page = self.assembling_page
        self.assembling_page = None

    def finish_page(self, delivered: bool):
        self.discard_page_assembly()
        attempt = self.outgoing_page
        self.outgoing_page = None
        if attempt is not None:
            self.broker.pages.finish_delivery(attempt, delivered)

    async def lost(self, message: str = "The client disconnected before response delivery."):
        if self.finished or self.failure is not None:
            return
        self.failure = message
        self.finish_page(False)
        if self.occurrence_id is not None:
            await self._record_failure(self.occurrence_id, message)

    async def admitted(self, occurrence_id: str, request: Request):
        self.occurrence_id = occurrence_id
        if self.failure is not None:
            await self._record_failure(occurrence_id, self.failure)
        elif not self.closed:
            self.watcher = asyncio.create_task(self.watch(request))

    async def _record_failure(self, occurrence_id: str, message: str):
        journal = self.broker.journal
        write = asyncio.ensure_future(journal.run(journal.record_delivery_error, occurrence_id, message))
        try:
            await asyncio.shield(write)
        except asyncio.CancelledError:
            write.add_done_callback(lambda _: _report_delivery_failure(write))
            raise
        except JournalError:
            _LOG.exception("Could not record client delivery failure")

    async def watch(self, request: Request):
        try:
            while not self.finished:
                message = await request.receive()
                if message["type"] == "http.disconnect":
                    await self.lost()
                    return
        except OSError as exc:
            await self.lost(f"Could not read the client connection: {exc}")


def _report_delivery_failure(write: asyncio.Task[Any] | asyncio.Future[Any]):
    if not write.cancelled() and (error := write.exception()) is not None:
        _LOG.error("Could not record client delivery failure: %s", error)


class _SessionManager(StreamableHTTPSessionManager):
    def is_live(self, session: str) -> bool:
        transport = self._server_instances.get(session)
        return transport is not None and not transport.is_terminated


class _Endpoint:
    def __init__(self, transport: _SessionManager, broker: Broker):
        self.transport = transport
        self.broker = broker

    async def __call__(self, scope, receive, send):
        delivery = _Delivery(self.broker)
        scope["extended_delivery"] = delivery
        response_ok = False

        async def send_response(message):
            nonlocal response_ok
            if message["type"] == "http.response.start":
                response_ok = 200 <= message["status"] < 300
                if not response_ok:
                    delivery.finish_page(False)
                if scope["method"] == "DELETE" and message["status"] == 200:
                    session = Request(scope).headers.get("mcp-session-id")
                    if session is not None:
                        self.broker.pages.close_client(session)
            try:
                await send(message)
                if message["type"] == "http.response.body" and not message.get("more_body", False):
                    delivery.finished = True
                    if delivery.outgoing_page is not None:
                        session = Request(scope).headers.get("mcp-session-id")
                        delivery.finish_page(response_ok and session is not None and self.transport.is_live(session))
            except OSError as exc:
                await delivery.lost(f"Could not send the response to the client: {exc}")
                raise
            except BaseException:
                delivery.finish_page(False)
                raise

        try:
            await self.transport.handle_request(scope, receive, send_response)
        finally:
            delivery.closed = True
            delivery.finish_page(False)
            if delivery.watcher is not None:
                delivery.watcher.cancel()
                await asyncio.gather(delivery.watcher, return_exceptions=True)


def _result(identifier: str, outcome: Outcome, *, stage: str | None = None,
            warning: str | None = None, continuation: dict | None = None,
            remaining_pages: int | None = None, text: str | None = None):
    content: dict[str, Any] = {"occurrence_id": identifier, **outcome.wire()}
    if warning is not None:
        content["journal_warning"] = warning
    if outcome.status == "error":
        failure = {"source": "broker", "stage": stage or "received", **(outcome.error or {})}
        content["error"] = failure
        # Some MCP clients expose only the text of an isError result as an exception.
        message = (f"{failure['message']}\ncode={failure['code']}; source={failure['source']}; "
                   f"stage={failure['stage']}; occurrence_id={identifier}")
        blocks: list[types.ContentBlock] = [types.TextContent(type="text", text=message)]
        return types.CallToolResult.model_validate({"content": blocks, "structuredContent": content, "isError": True})
    if continuation is not None:
        content["continuation"] = continuation
    if remaining_pages is not None:
        content["remaining_pages"] = remaining_pages
    blocks = [types.TextContent(type="text", text=text)] if text is not None else []
    return types.CallToolResult.model_validate({"content": blocks, "structuredContent": content, "isError": False})


@dataclass(frozen=True)
class _PageLimit:
    max_bytes: int
    max_text_lines: int | None

    @classmethod
    def for_client(cls, name: str):
        if name == "opencode":
            return cls(51_200, 2_000)
        # Codex Code Mode's default 10k-token output budget uses its UTF-8
        # byte estimate (4 bytes/token). Unknown clients get the smaller
        # byte budget and OpenCode's text line limit.
        return cls(10_000 * 4, None if name == "codex-mcp-client" else 2_000)

    def fits(self, reply: types.CallToolResult) -> bool:
        if self.max_text_lines is not None:
            texts = [block.text for block in reply.content if isinstance(block, types.TextContent)]
            result = (reply.structuredContent or {}).get("result", {})
            texts.extend(value for value in result.values() if isinstance(value, str))
            for text in texts:
                lines = text.count("\n") + int(bool(text) and not text.endswith("\n"))
                if lines > self.max_text_lines:
                    return False
        body = reply.model_dump_json(by_alias=True, exclude_none=True)
        return len(body.encode("utf-8")) <= self.max_bytes


@dataclass
class _ToolCall:
    """An admitted MCP call survives HTTP disconnect until its outcome is journaled."""

    tool: Tool
    arguments: dict
    occurrence: str
    client: str
    broker: Broker
    transport: _SessionManager
    delivery: _Delivery | None
    page_limit: _PageLimit
    cycles: Any = None
    ticket: str | None = None
    caller: tuple[str, str] | None = None
    trace: RequestTrace | None = None
    stage: str | None = None
    page: Page | None = None

    async def run(self, request: Request, validators, continuation_validator, identifier_for, started: int):
        journal = self.broker.journal
        warning = None
        try:
            arguments = self.arguments if self.ticket is None and self.caller is None else None
            registered = await journal.run(journal.begin, self.occurrence, self.tool.name, arguments, started)
            if not registered:
                return _result(self.occurrence, fail("duplicate_occurrence", "This request was already registered."))
            self.trace = RequestTrace(journal, self.occurrence)
        except JournalError as exc:
            if self.tool.name != REQUEST_LOOKUP.name:
                return _result(self.occurrence, fail("journal_unavailable", str(exc)))
            warning = str(exc)
        if self.trace and self.delivery:
            await self.delivery.admitted(self.occurrence, request)

        try:
            # Serialize chat handoffs with calls already admitted for the preceding participant.
            async with self.cycles.chat_lock if self.caller is not None else nullcontext():
                outcome = await self._checked_operation(validators, continuation_validator, identifier_for)
            if self.page is not None and outcome.error and self.delivery:
                self.delivery.discard_page_assembly()
            if self.trace:
                self.stage = await self.trace.finish_broker(outcome, self.stage)
                warning = self.trace.warning or warning
            return self._reply(outcome, warning)
        finally:
            if self.delivery:
                self.delivery.discard_page_assembly()

    async def _checked_operation(self, validators, continuation_validator, identifier_for) -> Outcome:
        args, tool = self.arguments, self.tool
        try:
            if self.caller is not None and tool is not self.cycles.context_tool:
                self.cycles.check_turn(self.caller, self.ticket, tool.name)
            continuing = tool.is_continuation(args)
            validator = continuation_validator if continuing else validators[tool.name]
            invalid = validation_error(args, validator)
            role_edit = self.ticket is not None and tool is self.cycles.edit
            if invalid is None and not continuing and (tool is EDIT_BATCH or role_edit):
                batch = {**args, "session": self.cycles.session} if role_edit else args
                invalid = batch_validation_error(batch, validators, EDITORS)
            if invalid:
                self.stage = "received"
                if (tool is EDIT_BATCH or role_edit) and not continuing and invalid.error:
                    invalid.error["message"] += " No steps ran."
                    if role_edit:
                        invalid.error["message"] += " Correct the arguments and retry in this turn."
                return invalid
            if self.caller is not None and tool is self.cycles.context_tool:
                if self.trace:
                    await self.trace.stage("running")
                result = await self.cycles.context(self.caller, **args)
                self.stage = "finished"
                return ok(result)
            if continuing:
                return await self._continue_page(args["continuation"])
            if tool.name == REQUEST_LOOKUP.name:
                return await self._lookup(identifier_for)
            return await self._dispatch()
        except CommandNotSent as exc:
            return fail("command_not_sent", str(exc))
        except WorkerDisconnected as exc:
            return fail("worker_disconnected", str(exc))
        except JournalError as exc:
            return fail("journal_unavailable", str(exc))
        except ValueError as exc:
            return fail("invalid_request", str(exc))
        except Exception as exc:
            _LOG.exception("Unexpected failure while handling %r", self.occurrence)
            return fail("broker_failed", str(exc))

    async def _lookup(self, identifier_for) -> Outcome:
        target = self.arguments.get("occurrence_id")
        if target is None:
            target = identifier_for(self.client, self.arguments["request_id"])
        if target == self.occurrence:
            self.stage = "received"
            return fail("invalid_arguments", "A request cannot look itself up.")
        journal = self.broker.journal
        if self.trace:
            await self.trace.stage("running", warn_only=True)
        record = await journal.run(journal.diagnostic, target)
        if self.trace:
            if record is not None and record["session"] is not None:
                await self.trace.bind(record["session"], warn_only=True)
            await self.trace.stage("finished", warn_only=True)
        self.stage = "finished"
        return ok(record if record is not None else {"occurrence_id": target, "found": False})

    async def _dispatch(self) -> Outcome:
        command = dict(self.arguments)
        session = None if self.tool.name == DATABASE_OPEN.name else command.pop("session", None)
        if self.ticket is not None:
            session = self.cycles.session
            outcome = await self.cycles.dispatch(self.ticket, self.tool, command, self.trace)
        else:
            if session and self.cycles is not None and session == self.cycles.session:
                return fail("managed_opening", "This opening belongs to an active Cycles assignment.")
            outcome = await self.broker.call(session, self.tool.name, command, self.occurrence,
                                             trace=self.trace, paged=self.tool.paged)
        if not (self.tool.paged and outcome.status == "ok" and isinstance(outcome.result, PagedResult)):
            if (outcome.error or {}).get("code") != "edit_interrupted":
                self.stage = "finished"
            return outcome
        if not isinstance(session, str):
            self.stage = "finished"
            return fail("page_unavailable", "A database opening is required.")
        if self.trace:
            await self.trace.stage("running", warn_only=True)
        if not self.transport.is_live(self.client):
            self.stage = "running"
            return fail("page_unavailable", "The MCP session has ended.")
        page = await self.broker.pages.first(self.client, self.tool.name, self.occurrence,
                                             session, outcome.result, self.page_limit.max_bytes, self._fits_page)
        del outcome  # Waiting for the journal/HTTP must not pin the complete NDJSON snapshot.
        return await self._accept_page(page)

    async def _continue_page(self, cursor: dict) -> Outcome:
        if self.trace:
            await self.trace.stage("running")
        page = await self.broker.pages.continuation(self.client, self.tool.name, cursor["occurrence_id"],
                                                    int(cursor["cursor"]), trace=self.trace)
        return await self._accept_page(page)

    async def _accept_page(self, result: Page | Outcome) -> Outcome:
        if isinstance(result, Page):
            self.page = result
            if result.delivery is not None:
                if self.delivery is None:
                    self.broker.pages.finish_delivery(result.delivery, False)
                else:
                    self.delivery.begin_page_assembly(result.delivery)
        if self.trace:
            await self.trace.stage("finished", warn_only=True)
        self.stage = "finished"
        return result if isinstance(result, Outcome) else ok({"rows": result.rows})

    def _page_reply(self, page: Page, warning: str | None) -> types.CallToolResult:
        continuation = None
        if page.next_cursor is not None:
            origin = self.arguments.get("continuation", {}).get("occurrence_id", self.occurrence)
            continuation = {"occurrence_id": origin, "cursor": page.next_cursor}
        text = self.tool.page_text(page.rows, continuation) if self.tool.page_text else None
        if text is not None and page.remaining_pages is not None:
            text += f"\nremaining_pages: {page.remaining_pages}"
        result = self.tool.page_result(page.rows) if self.tool.page_result else {"rows": page.rows}
        return _result(self.occurrence, ok(result), warning=warning, continuation=continuation,
                       remaining_pages=page.remaining_pages, text=text)

    def _fits_page(self, rows: list, next_cursor: int | None, remaining_pages: int | None) -> bool:
        page = Page(rows, next_cursor, remaining_pages)
        return self.page_limit.fits(self._page_reply(page, self.trace.warning if self.trace else None))

    def _reply(self, outcome: Outcome, warning: str | None):
        if self.page is None or outcome.status != "ok":
            return _result(self.occurrence, outcome, stage=self.stage, warning=warning)
        reply = self._page_reply(self.page, warning)
        if self.delivery:
            self.delivery.handoff_page_to_http()
        return reply


def _published_tool(tool: Tool) -> types.Tool:
    description = tool.description
    if tool.name == EDIT_BATCH.name:
        description += " Supported tools: " + ", ".join(EDITORS) + "."
    if tool.paged:
        description += (" Split replies report remaining_pages after this page. "
                        "For more rows, call this tool with the returned continuation object.")
    return types.Tool(name=tool.name, inputSchema=_published_schema(tool), description=description)


def create_app(broker: Broker, *, cycles=None) -> Starlette:
    """Expose the supplied broker at /mcp."""
    server = Server("ida-mcp-extended")
    chat = cycles is not None and cycles.chat_mode
    tools = TOOLS
    validators = {name: prepare_validator(name, tool.schema) for name, tool in tools.items()}
    continuation_validator = prepare_validator("continuation", CONTINUATION)
    catalog = [_published_tool(tool) for tool in tools.values()]
    if cycles is not None:
        role_catalog = {name: _published_tool(tool) for name, tool in cycles.tools.items()}
        role_validators = {name: prepare_validator(name, tool.schema) for name, tool in cycles.tools.items()}
        role_validators.update((name, validators[name]) for name in EDITORS)
    occurrence_key = secrets.token_bytes(32)
    running: set[asyncio.Task] = set()

    def identifier_for(mcp_session: str, request_id: types.RequestId) -> str:
        numeric = json_integer(request_id)
        if numeric is not None:
            request_id = numeric
        identity = json.dumps([mcp_session, request_id], ensure_ascii=True).encode("ascii")
        return hashlib.blake2b(identity, key=occurrence_key, digest_size=24).hexdigest()

    @server.list_tools()
    async def list_tools():
        request = server.request_context.request
        if chat:
            return list(role_catalog.values())
        if cycles is not None and isinstance(request, Request) and request.scope.get("cycle_ticket"):
            return [role_catalog[name] for name in cycles.available()]
        return catalog

    @server.call_tool(validate_input=False)
    async def call_tool(name: str, arguments: dict):
        request = server.request_context.request
        if not isinstance(request, Request) or not (mcp_session := request.headers.get("mcp-session-id")):
            raise ValueError("An initialized MCP session is required.")
        ticket = cycles.ticket if chat else request.scope.get("cycle_ticket")
        assigned = chat or ticket is not None
        selected = cycles.tools if assigned else tools
        if name not in selected:
            raise ValueError("This tool is not in the published catalog.")
        identifier = identifier_for(mcp_session, server.request_context.request_id)
        started = time.time_ns()
        scope_delivery = request.scope.get("extended_delivery")
        delivery = scope_delivery if isinstance(scope_delivery, _Delivery) else None

        params = server.request_context.session.client_params
        page_limit = _PageLimit.for_client(params.clientInfo.name if params else "")
        call = _ToolCall(selected[name], arguments, identifier, mcp_session, broker, transport, delivery, page_limit,
                         cycles=cycles, ticket=ticket,
                         caller=cycles.caller(server.request_context.meta) if chat else None)
        schemas = role_validators if assigned else validators
        task = asyncio.create_task(call.run(request, schemas, continuation_validator, identifier_for, started))
        running.add(task)
        task.add_done_callback(running.discard)
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            if delivery is not None:
                await delivery.lost()
            raise

    transport = _SessionManager(
        app=server, json_response=True, stateless=False,
        security_settings=TransportSecuritySettings(
            allowed_hosts=["127.0.0.1", "localhost", "127.0.0.1:*", "localhost:*"],
        ),
    )

    @asynccontextmanager
    async def lifespan(_app):
        broker.discover_headless()
        watcher = asyncio.create_task(broker.watch_headless())
        try:
            try:
                await broker.journal.run(broker.journal.open)
            except JournalError:
                _LOG.exception("Could not initialize the request journal")
            async with transport.run():
                try:
                    yield
                finally:
                    broker.pages.clear()
        finally:
            watcher.cancel()
            with suppress(asyncio.CancelledError):
                await watcher
            # The MCP session tasks can end before work already admitted by the
            # broker. Let those shielded calls record their final outcome first.
            if running:
                await asyncio.gather(*running, return_exceptions=True)
            try:
                if cycles is not None:
                    await cycles.shutdown()
            finally:
                broker.release_headless()
                broker.pages.clear()
                try:
                    await broker.journal.close_async()
                except JournalError:
                    _LOG.exception("Could not close the request journal")

    endpoint = _Endpoint(transport, broker)
    return Starlette(routes=[Route("/mcp", cycles.wrap(endpoint) if cycles is not None else endpoint)],
                     lifespan=lifespan)


@contextmanager
def single_broker():
    if sys.platform != "win32":
        import fcntl

        path = Path(tempfile.gettempdir()) / f"ida-mcp-extended-{os.getuid()}.lock"
        fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise SystemExit("An IDA MCP Extended broker is already running for this user.")
            yield
        finally:
            os.close(fd)
        return
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateMutexW
    create.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    create.restype = wintypes.HANDLE
    close = kernel.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    close.restype = wintypes.BOOL
    already_exists = 183
    ctypes.set_last_error(0)
    handle = create(None, False, r"Global\IdaMcpExtendedBroker")
    error = ctypes.get_last_error()
    if not handle:
        raise ctypes.WinError(error)
    try:
        if error == already_exists:
            raise SystemExit("An IDA MCP Extended broker is already running on this machine.")
        yield
    finally:
        close(handle)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--discovery", type=Path)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--headless-python", type=Path, default=sys.executable)
    parser.add_argument("--gui-executable", type=Path)
    parser.add_argument("--startup-timeout", type=float, default=30)
    args = parser.parse_args()
    with single_broker():
        broker = Broker(args.workspace.resolve(), discovery=args.discovery.resolve() if args.discovery else None,
                        headless_python=args.headless_python,
                        gui_executable=args.gui_executable.resolve() if args.gui_executable else None,
                        startup_timeout=args.startup_timeout)
        uvicorn.run(create_app(broker), host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
