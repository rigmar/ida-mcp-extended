"""Select and dispatch to live IDB openings, reserving their files across async operations."""

import asyncio
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass
import json
import os
from pathlib import Path
import secrets
import sys

from ida_mcp_extended.lifecycle.process import HeadlessChild, WindowsProcess, launch_gui_process
from ida_mcp_extended.broker.pages import PageStore
from ida_mcp_extended.journal.requests import JournalError, RequestJournal, RequestTrace
from ida_mcp_extended.lifecycle.headless_control import RegisteredHeadlessProcess, read_headless
from ida_mcp_extended.lifecycle.owner import has_working_set, packed_file, path_key
from ida_mcp_extended.tools.database import DATABASE_CLOSE, DATABASE_OPEN, DATABASE_SAVE
from ida_mcp_extended.tools.catalog import TOOLS
from ida_mcp_extended.tools.registry import PRIVATE_READ
from ida_mcp_extended.transport.connection import CommandNotSent, WorkerConnection, WorkerDisconnected
from ida_mcp_extended.outcome import Outcome, error as fail, ok
from ida_mcp_extended.transport.protocol import WorkerEndpoint
from ida_mcp_extended.transport.results import PagedResult


_PACKAGE = Path(__file__).resolve().parents[1]
_COMPONENTS = (".id0", ".id1", ".id2", ".nam", ".til")


def _absolute(path: str | Path | None, *, idb: bool = False) -> Path:
    target = Path(path) if path is not None else Path()
    if not target.is_absolute() or (idb and target.suffix.lower() != ".i64"):
        raise ValueError("An absolute .i64 path is required." if idb else "An absolute path is required.")
    return target.resolve()


def _same_resource(first: Path, second: Path) -> bool:
    if path_key(first) == path_key(second):
        return True
    try:
        return first.samefile(second)
    except OSError:
        return False


@dataclass(frozen=True)
class _GUIRecord:
    endpoint: WorkerEndpoint
    pid: int
    path: Path
    launch: str | None = None

    @property
    def session(self) -> str:
        return self.endpoint.opening

    def describe(self) -> dict:
        return {"session": self.session, "path": str(self.path), "pid": self.pid,
                "backend": "gui", "state": "registered"}


@dataclass
class _Opening:
    connection: WorkerConnection
    process: WindowsProcess | HeadlessChild | RegisteredHeadlessProcess | None
    path: Path
    backend: str
    registration: Path | None = None
    registered_pid: int | None = None
    startup: asyncio.Task[None] | None = None
    metadata: dict | None = None
    attached: bool = False
    closing: bool = False

    @property
    def session(self) -> str:
        return self.connection.opening

    def is_live(self) -> bool:
        return ((self.process is None or self.process.returncode is None)
                 and (self.registration is None or self.registration.is_file()))

    def describe(self) -> dict:
        if self.metadata is not None:
            pid = self.metadata["pid"]
        else:
            pid = self.registered_pid if self.process is None else self.process.pid
        state = "selected" if self.attached else "unconfirmed"
        return {"session": self.session, "path": str(self.path), "pid": pid,
                "backend": self.backend, "state": "closing" if self.closing else state}


class Broker:
    """One session registry and one worker connection per live opening."""

    def __init__(
        self, workspace: str | Path, *, discovery: str | Path | None = None,
        headless_python: str | Path = sys.executable, gui_executable: str | Path | None = None,
        environment: Mapping[str, str] | None = None, startup_timeout: float = 30,
    ):
        self.workspace = _absolute(workspace)
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.journal = RequestJournal(self.workspace / "requests.sqlite3", deferred=True)
        self.discovery = _absolute(discovery) if discovery is not None else self.workspace / "gui"
        # A venv may use a symlink to its base interpreter. Keep the venv entry point.
        self.headless_python = Path(headless_python).absolute()
        self.gui_executable = _absolute(gui_executable) if gui_executable is not None else None
        self.environment = {**os.environ, **(environment or {}), "PYTHONDONTWRITEBYTECODE": "1"}
        self.startup_timeout = startup_timeout
        self._openings: dict[str, _Opening] = {}
        self._launching_headless: set[str] = set()
        # A None owner means the file is reserved by a startup in progress.
        self._reserved: dict[Path, _Opening | None] = {}
        self._unconfirmed_gui: dict[Path, asyncio.subprocess.Process] = {}
        self.pages = PageStore(self._opening_is_live, self._confirm_page_opening)

    def sessions(self) -> list[dict]:
        """List this broker's openings and advertised GUI candidates."""
        self._reap_closed()
        return [entry.describe() for entry in self._candidate_entries().values()]

    @staticmethod
    def _selectable(owner: _Opening) -> bool:
        return owner.is_live() and (owner.backend != "gui" or owner.attached or owner.startup is not None)

    def _candidate_entries(self) -> dict[str, _GUIRecord | _Opening]:
        entries: dict[str, _GUIRecord | _Opening] = {record.session: record for record in self._records()}
        entries.update((key, owner) for key, owner in self._openings.items() if self._selectable(owner))
        return entries

    def _candidates_at(self, path: Path):
        return [(key, entry) for key, entry in self._candidate_entries().items() if _same_resource(entry.path, path)]

    async def _select(self, arguments: dict, trace: RequestTrace | None) -> Outcome:
        session, path = arguments.get("session"), arguments.get("path")
        if (session is None) == (path is None):
            return fail("invalid_arguments", "Select by session or path.")
        self._reap_closed()
        if session is not None:
            owner = self._openings.get(session)
            if owner is not None and self._selectable(owner):
                return await self._attach(owner, trace)
        try:
            target = _absolute(path, idb=True) if path is not None else None
            if target is not None:
                matches = self._candidates_at(target)
                if len(matches) > 1:
                    matches = await self._available_candidates(matches)
                if len(matches) > 1:
                    return fail("ambiguous_opening", "More than one opening matches the path.",
                                sessions=[entry.describe() for _, entry in matches])
                entry = matches[0][1] if matches else None
            else:
                entry = self._candidate_entries().get(session)
        except CommandNotSent as exc:
            return fail("opening_unconfirmed", str(exc))
        except (OSError, ValueError, TypeError) as exc:
            return fail("invalid_path", str(exc))
        if isinstance(entry, _GUIRecord):
            entry = self._gui_owner(entry)
        if entry is None or not entry.is_live():
            return fail("opening_not_found", "The requested opening was not found.")
        return await self._attach(entry, trace)

    async def call(self, session: str | None, operation: str, arguments: dict, occurrence: str,
                   *, trace: RequestTrace | None = None, paged: bool = False) -> Outcome:
        if operation == DATABASE_OPEN.name:
            if trace is not None:
                await trace.stage("running")
            outcome = await self._open(arguments, trace)
            if trace is not None:
                await trace.stage("finished", warn_only=True)
            return outcome

        pending = self._openings.get(session)
        if pending and pending.backend == "idalib" and pending.registration and pending.startup:
            await asyncio.shield(pending.startup)
        owner = self._live(session) if session is not None else None
        if session is not None and trace is not None:
            await trace.bind(session)
        if owner is None:
            return fail("opening_not_found", "Select a live session.")
        if owner.closing:
            return fail("opening_closing", "This opening is closing.")
        if operation == DATABASE_SAVE.name:
            outcome = await self._save(owner, arguments, occurrence, trace)
        elif operation == DATABASE_CLOSE.name:
            outcome = await self._close(owner, arguments, occurrence, trace)
        elif (tool := TOOLS.get(operation)) is not None and tool.broker_call is not None:
            async def call_owner(owner_arguments: dict) -> Outcome:
                return await owner.connection.call(operation, owner_arguments, occurrence, trace=trace)

            outcome = await tool.broker_call(arguments, call_owner)
        else:
            outcome = await owner.connection.call(operation, arguments, occurrence, trace=trace)
        if outcome.status == "ok" and isinstance(outcome.result, PagedResult) and not paged:
            return fail("unexpected_paged_result", "The handler returned rows for a non-paged tool.")
        return outcome

    def _opening_is_live(self, opening: str) -> bool:
        owner = self._openings.get(opening)
        if owner is None:
            self.pages.close_opening(opening)
            return False
        if not owner.is_live():
            self._forget(owner)
            return False
        return True

    async def _confirm_page_opening(self, opening: str) -> bool:
        owner = self._openings.get(opening)
        if owner is not None and owner.backend == "gui" and owner.is_live():
            if not await owner.connection.verify_registration():
                self._forget(owner)
                return False
        return self._opening_is_live(opening)

    async def _open(self, arguments: dict, trace: RequestTrace | None) -> Outcome:
        source = arguments.get("source")
        if source == "session":
            if "session" not in arguments and "path" not in arguments:
                return ok({"sessions": self.sessions()})
            return await self._select(arguments, trace)
        if source not in ("binary", "idb"):
            return fail("invalid_arguments", "Select a binary, an IDB, or a session.")
        try:
            path = _absolute(arguments.get("path"), idb=source == "idb")
            working = path
            if source == "binary":
                working = (_absolute(arguments["idb_path"], idb=True) if "idb_path" in arguments
                           else path.with_suffix(".i64"))
        except (OSError, ValueError, TypeError) as exc:
            return fail("invalid_path", str(exc))
        return await self._open_file(source, path, working, arguments.get("backend", "idalib"), trace)

    async def _save(self, owner: _Opening, arguments: dict, occurrence: str,
                    trace: RequestTrace | None) -> Outcome:
        requested = arguments.get("path")
        try:
            target = owner.path if requested is None else _absolute(requested, idb=True)
        except (OSError, ValueError, TypeError) as exc:
            return fail("invalid_path", str(exc))
        command = {"path": str(target), "replace_existing": arguments.get("replace_existing", False)}
        if path_key(target) == path_key(owner.path):
            return await owner.connection.call(DATABASE_SAVE.name, command, occurrence, trace=trace)

        conflict = await self._conflict(target)
        metadata = owner.metadata
        original = metadata["image"]["input_path"] if metadata is not None else None
        if isinstance(original, str) and original and _same_resource(Path(original), target):
            conflict = {"path": str(target)}
        if conflict is not None or any(target.with_suffix(suffix).exists() for suffix in _COMPONENTS):
            return fail("file_conflict", "The save destination is in use.", conflict=conflict or {"path": str(target)})

        self._reserved[target] = owner
        release_path = True
        try:
            return await owner.connection.call(DATABASE_SAVE.name, command, occurrence, trace=trace)
        except WorkerDisconnected:
            # There is no confirmed end of the write. Keep this reservation while
            # its worker can still own the destination.
            release_path = False
            raise
        finally:
            if release_path:
                self._reserved.pop(target, None)

    async def _close(self, owner: _Opening, arguments: dict, occurrence: str,
                     trace: RequestTrace | None) -> Outcome:
        if owner.backend != "idalib":
            return fail("gui_close_required", "Close this opening in the GUI.")
        changes = arguments.get("changes")
        if changes not in ("save", "discard"):
            return fail("invalid_arguments", "Close requires an explicit save or discard.")
        owner.closing = True
        try:
            outcome = await owner.connection.call(DATABASE_CLOSE.name, {"changes": changes}, occurrence, trace=trace)
        except (CommandNotSent, JournalError):
            owner.closing = False
            raise
        if outcome.status == "ok":
            self._forget(owner)
        else:
            failure = outcome.error or {}
            # The worker applies "running" to errors from the handler itself.
            rejected_before_start = (failure.get("source") == "worker"
                                     and failure.get("stage") in ("received", "accepted")
                                     and failure.get("code") == "journal_unavailable")
            if rejected_before_start or failure.get("details", {}).get("session_live"):
                owner.closing = False
        return outcome

    def discover_headless(self):
        for record in (self.workspace / "headless").glob("*.json"):
            if record.stem in self._launching_headless:
                continue
            known = self._openings.get(record.stem)
            if known is not None:
                if known.is_live():
                    if (known.backend == "idalib" and not known.closing and known.startup is None
                            and not known.connection.controls_headless):
                        self._confirmation(known, None)
                    continue
                self._forget(known)
            try:
                endpoint, path, process = read_headless(record)
                if process.returncode is not None:
                    raise ProcessLookupError
            except ProcessLookupError:
                record.unlink(missing_ok=True)
                continue
            except OSError as exc:
                if getattr(exc, "winerror", None) == 87:
                    record.unlink(missing_ok=True)
                continue
            except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
                continue
            owner = _Opening(WorkerConnection(endpoint=endpoint), process, path, "idalib",
                             registration=record, registered_pid=process.pid)
            self._openings[owner.session] = owner
            self._confirmation(owner, None)

    async def watch_headless(self):
        # A worker can finish opening its IDB after the replacement broker starts.
        while True:
            await asyncio.sleep(1)
            self.discover_headless()

    def release_headless(self):
        for owner in list(self._openings.values()):
            if owner.backend == "idalib":
                self._forget(owner)

    def _records(self) -> list[_GUIRecord]:
        records = []
        for registration in sorted(self.discovery.glob("*.json")):
            try:
                fields = json.loads(registration.read_text(encoding="utf-8"))
                endpoint = WorkerEndpoint.from_registration(registration.stem, fields)
                pid = fields["pid"]
                if type(pid) is not int or pid <= 0:
                    continue
                path = _absolute(fields["path"], idb=True)
                records.append(_GUIRecord(endpoint, pid, path, fields.get("launch")))
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                continue
        return records

    async def _available_candidates(self, candidates: list[tuple[str, _GUIRecord | _Opening]]):
        matches = []
        for key, entry in candidates:
            if isinstance(entry, _GUIRecord):
                connection = WorkerConnection(endpoint=entry.endpoint)
            elif entry.backend == "gui":
                connection = entry.connection
            else:
                matches.append((key, entry))
                continue
            if await connection.verify_registration():
                matches.append((key, entry))
            elif isinstance(entry, _Opening):
                self._forget(entry)
        return matches

    async def _conflict(self, target: Path) -> dict | None:
        matches = await self._available_candidates(self._candidates_at(target))
        # A concurrent open or save may have reserved the path while probing a GUI.
        for path, owner in list(self._reserved.items()):
            if owner is not None and not owner.is_live():
                self._reserved.pop(path)
            elif _same_resource(path, target):
                return {"path": str(target)}
        for path, process in list(self._unconfirmed_gui.items()):
            if process.returncode is not None:
                self._unconfirmed_gui.pop(path)
            elif _same_resource(path, target):
                return {"path": str(target)}
        if matches:
            return {"path": str(target), "session": matches[0][0]}
        for owner in self._openings.values():
            if owner.is_live() and _same_resource(owner.path, target):
                return {"path": str(target), "session": owner.session}
        return None

    async def _open_file(self, source: str, path: Path, working: Path, backend: str,
                         trace: RequestTrace | None) -> Outcome:
        try:
            if source == "binary" and (path.suffix.lower() in (".idb", ".i64") or not path.is_file()):
                return fail("invalid_binary", "The input is not an available binary.")
            conflict = await self._conflict(working)
            if conflict is not None:
                message = f"Database path already in use: {working}."
                if "session" in conflict:
                    message += " Use database_open with source=session and the session ID or path to select it."
                if source == "binary":
                    message += " Use a new idb_path for a separate analysis."
                return fail("file_conflict", message, conflict=conflict)
            source_state = None
            if source == "idb":
                packed = packed_file(path)
                components = has_working_set(path)
                if not packed and (path.exists() or not components):
                    return fail("invalid_idb", "No working database or supported packed IDB was found.", path=str(path))
                if packed != components:
                    source_state = "packed" if packed else "working_set"
            else:
                # IDA's -o implies -c (create/overwrite). Only pass it a new output.
                if working.is_file() or has_working_set(working):
                    return fail("database_exists", f"Database already exists: {working}. "
                                "Open it with source=idb or specify a new idb_path.", path=str(working))
                if working.exists() or any(working.with_suffix(suffix).exists() for suffix in _COMPONENTS):
                    return fail("file_conflict", f"The database output path or its components are occupied: {working}.",
                                conflict={"path": str(working)})
                if not working.parent.is_dir():
                    return fail("invalid_path", f"Database directory does not exist: {working.parent}.", path=str(working))
            self._reserved[working] = None
            try:
                if backend == "gui":
                    result = await self._launch_gui(source, path, working, trace)
                else:
                    result = await self._launch_headless(source, path, working, trace)
            finally:
                self._reserved.pop(working, None)
            if result.status == "ok":
                result.result.update(source=source, source_path=str(path))
                if source_state is not None:
                    result.result["source_state"] = source_state
            return result
        except (OSError, ValueError) as exc:
            return fail("open_failed", str(exc), source_path=str(path))

    async def _launch_headless(self, source: str, path: Path, working: Path,
                               trace: RequestTrace | None) -> Outcome:
        connection = WorkerConnection()
        env = {**self.environment, **connection.worker_environment(),
               "PYTHONPATH": os.pathsep.join(filter(None, (str(_PACKAGE.parent), self.environment.get("PYTHONPATH"))))}
        env["EXTENDED_JOURNAL"] = str(self.journal.path)
        if trace is not None:
            await trace.stage("dispatching")
            env["EXTENDED_START_OCCURRENCE"] = trace.occurrence_id
        options = [str(self.headless_python), "-B", "-X", "utf8", "-m", "ida_mcp_extended.lifecycle.headless",
                   source, str(path), str(working)]
        log_path = self.workspace / (connection.opening + ".log")
        self._launching_headless.add(connection.opening)
        try:
            with log_path.open("xb") as log:
                process = await asyncio.to_thread(HeadlessChild, options, env=env, cwd=self.workspace,
                                                  stdout=log, stderr=log)
        finally:
            self._launching_headless.discard(connection.opening)
        owner = _Opening(connection, process, working, "idalib")
        self._openings[owner.session] = owner
        try:
            result = await self._attach(owner, None)
            if result.status == "ok" and trace is not None:
                await trace.bind(owner.session, warn_only=True)
            return result
        except (ConnectionError, ValueError) as exc:
            return fail("open_worker_failed", str(exc), path=str(working), worker_log=str(log_path))

    async def _launch_gui(self, source: str, path: Path, working: Path, trace: RequestTrace | None) -> Outcome:
        if self.gui_executable is None:
            return fail("gui_not_configured", "Configure a GUI executable for a new GUI opening.")
        nonce = secrets.token_urlsafe(24)
        env = {**self.environment, "EXTENDED_GUI_REGISTRY": str(self.discovery), "EXTENDED_GUI_LAUNCH": nonce}
        args = [str(self.gui_executable), "-S" + str((_PACKAGE / "lifecycle/gui_start.py"))]
        if source == "binary":
            args.append("-o" + str(working))
        args.append(str(path))
        process = await launch_gui_process(args, env=env, cwd=self.workspace)
        self._unconfirmed_gui[working] = process
        deadline = asyncio.get_running_loop().time() + self.startup_timeout
        while process.returncode in (None, 0) and asyncio.get_running_loop().time() < deadline:
            for record in self._records():
                if record.launch == nonce and path_key(record.path) == path_key(working):
                    try:
                        result = await self._attach(self._gui_owner(record), trace)
                    except (ConnectionError, ValueError) as exc:
                        return fail("open_gui_failed", str(exc), path=str(working))
                    self._unconfirmed_gui.pop(working, None)
                    return result
            await asyncio.sleep(.1)
        return fail("open_gui_failed", "The launched GUI did not register a confirmed opening.", path=str(working))

    def _gui_owner(self, record: _GUIRecord) -> _Opening:
        owner = self._openings.get(record.session)
        if owner is not None and owner.is_live():
            return owner
        if owner is not None:
            self._forget(owner)
        connection = WorkerConnection(endpoint=record.endpoint)
        registration = self.discovery / (record.session + ".json")
        owner = _Opening(connection, None, record.path, "gui", registration=registration, registered_pid=record.pid)
        self._openings[owner.session] = owner
        return owner

    def _reap_closed(self):
        for owner in list(self._openings.values()):
            if not owner.is_live():
                self._forget(owner)

    def _forget(self, owner: _Opening):
        if self._openings.get(owner.session) is owner:
            self._openings.pop(owner.session)
        if isinstance(owner.process, WindowsProcess):
            owner.process.close()
        if owner.backend == "idalib":
            owner.connection.release_headless()
        self.pages.close_opening(owner.session)

    async def _attach(self, owner: _Opening, trace: RequestTrace | None) -> Outcome:
        if owner.closing:
            return fail("opening_closing", "This opening is closing.")
        if trace is not None:
            await trace.bind(owner.session)
        try:
            await asyncio.shield(self._confirmation(owner, trace))
        except (OSError, ValueError, TypeError, KeyError) as exc:
            if owner.backend != "gui":
                raise
            return fail("opening_unconfirmed", str(exc) or "The GUI adapter did not confirm the requested opening.")
        metadata = owner.metadata
        if metadata is None or self._openings.get(owner.session) is not owner or not owner.is_live():
            return fail("opening_not_found", "This opening is no longer available.")
        if owner.closing:
            return fail("opening_closing", "This opening is closing.")
        result = deepcopy(metadata)
        result["session"] = result.pop("opening")
        result["backend"] = owner.backend
        return ok(result)

    @staticmethod
    def _observe_task(task: asyncio.Task):
        if not task.cancelled():
            task.exception()

    def _confirmation(self, owner: _Opening, trace: RequestTrace | None) -> asyncio.Task[None]:
        """Selection and rediscovery join the same in-flight identity check."""
        if owner.startup is None:
            owner.startup = asyncio.create_task(self._confirm(owner, trace))
            owner.startup.add_done_callback(self._observe_task)
        return owner.startup

    async def _confirm(self, owner: _Opening, trace: RequestTrace | None):
        occurrence = trace.occurrence_id if trace is not None else secrets.token_urlsafe(24)
        try:
            if owner.backend == "gui":
                if not await owner.connection.verify_registration(select_opening=True):
                    self._forget(owner)
                    return
                await owner.connection.attach_journal(self.journal.path)
            else:
                assert owner.process is not None
                await owner.connection.wait_until_ready(owner.process, self.startup_timeout)
                await owner.connection.claim_headless()
            outcome = await owner.connection.call(PRIVATE_READ, {}, occurrence, trace=trace)
            if outcome.status == "error":
                raise ValueError((outcome.error or {}).get("message", "The worker declined confirmation."))
            snapshot = outcome.result
            if (not isinstance(snapshot, dict) or snapshot.get("opening") != owner.session or not owner.is_live()
                    or path_key(snapshot["database"]["path"]) != path_key(owner.path)
                    or not isinstance(snapshot.get("pid"), int)
                    or (owner.registered_pid is not None and snapshot["pid"] != owner.registered_pid)):
                owner.attached = False
                owner.metadata = None
                raise ValueError("The live readback did not confirm the intended opening.")
            owner.metadata = snapshot
            owner.attached = True
        except (OSError, ValueError, TypeError, KeyError):
            if self._openings.get(owner.session) is owner and owner.registration is not None and owner.metadata is None:
                self._forget(owner)
            raise
        finally:
            owner.startup = None

    def _live(self, session: str) -> _Opening | None:
        owner = self._openings.get(session)
        if owner is None or not owner.attached or not owner.is_live():
            return None
        return owner
