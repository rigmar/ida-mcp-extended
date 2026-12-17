"""One ordered SQLite record per request, shared by the broker and IDA owners."""

import asyncio
from collections.abc import Awaitable, Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import dataclass
from functools import partial
import json
import os
from pathlib import Path
import sqlite3
from threading import Lock
import time
from typing import Any, TYPE_CHECKING, TypeVar

if TYPE_CHECKING:
    from ida_mcp_extended.outcome import Outcome


class JournalError(RuntimeError):
    """The request journal could not be read or written."""


_Result = TypeVar("_Result")

_REQUESTS = """
CREATE TABLE IF NOT EXISTS requests (
    occurrence TEXT PRIMARY KEY NOT NULL,
    started_ns INTEGER NOT NULL,
    operation TEXT NOT NULL,
    session TEXT,
    arguments TEXT,
    legacy_target TEXT,
    events TEXT NOT NULL
)
"""
_EVENT_FIELDS = ("timestamp_ns", "source", "pid", "kind", "stage", "status", "code", "message")


def _json(value: object) -> str:
    # ASCII escapes retain lone UTF-16 surrogates as JSON, including rejected input.
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False)


class RequestJournal:
    def __init__(self, path: Path, *, initialize: bool = True, deferred: bool = False):
        self.path = path
        self._initialize_on_open = initialize
        self._lock = Lock()
        self._db: sqlite3.Connection | None = None
        self._closed = False
        self._executor: ThreadPoolExecutor | None = None
        if initialize and not deferred:
            self.open()

    def open(self):
        with self._connect():
            pass

    def close(self):
        with self._lock:
            self._closed = True
            if self._db is not None:
                try:
                    self._db.close()
                except sqlite3.Error as error:
                    raise JournalError(f"Request journal: {error}") from error
                self._db = None

    def run(self, method: Callable[..., _Result], *args: Any, **kwargs: Any) -> Awaitable[_Result]:
        """Submit a complete broker-side operation without blocking its event loop."""
        if self._executor is None:
            self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="extended-journal")
        operation = partial(method, **kwargs) if kwargs else method
        return asyncio.get_running_loop().run_in_executor(self._executor, operation, *args)

    async def close_async(self):
        try:
            await self.run(self.close)
        finally:
            if self._executor is not None:
                self._executor.shutdown(wait=False)

    @contextmanager
    def _connect(self, *, diagnostic: bool = False) -> Iterator[sqlite3.Connection]:
        with self._lock:
            if self._closed:
                raise JournalError("The request journal is closed.")
            try:
                db = self._db
                if db is None and diagnostic:
                    # Preserve lookup when opening the writable connection fails.
                    with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=.2)) as reader:
                        reader.row_factory = sqlite3.Row
                        yield reader
                    return
                if db is None:
                    db = self._open_connection()
                    self._db = db
                yield db
            except sqlite3.Error as error:
                raise JournalError(f"Request journal: {error}") from error

    def _open_connection(self) -> sqlite3.Connection:
        create = self._initialize_on_open
        location = self.path if create else self.path.as_uri() + "?mode=rw"
        db = sqlite3.connect(location, uri=not create, isolation_level=None, timeout=.2, check_same_thread=False)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA foreign_keys=ON")
            if create:
                db.execute("PRAGMA journal_mode=WAL")
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    self._initialize(db)
        except BaseException:
            db.close()
            raise
        return db

    @staticmethod
    def _initialize(db: sqlite3.Connection):
        columns = {row["name"] for row in db.execute("PRAGMA table_info(requests)")}
        legacy = bool(columns) and "arguments" not in columns
        if legacy:
            db.execute("ALTER TABLE requests RENAME TO legacy_requests")
        db.execute(_REQUESTS)
        if columns and not legacy and "events" not in columns:
            # Keep historical events and IDs in place. Opening a large workspace
            # should not require rewriting its entire history.
            db.execute("ALTER TABLE requests ADD COLUMN events TEXT")
        if legacy:
            # The prior implementation stored filtered targets and result payloads.
            # Retain attribution, timing and the historical state as legacy evidence.
            db.execute("""
                INSERT INTO requests (occurrence, started_ns, operation, session, legacy_target, events)
                SELECT occurrence, started_ns, operation, session, target,
                       json_array(json_array(COALESCE(finished_ns,started_ns), 'legacy', NULL,
                                             'stage', 'legacy_record', NULL, status, reason))
                FROM legacy_requests
            """)

    def begin(self, occurrence_id: str, operation: str, arguments: dict | None, started_ns: int,
              *, source: str = "broker") -> bool:
        """A missing argument document selects technical diagnostics for this call."""
        received = [started_ns, source, os.getpid(), "stage", "received", None, None, None]
        with self._connect() as db:
            row = db.execute("""
                INSERT INTO requests (occurrence, started_ns, operation, arguments, events)
                VALUES (?, ?, ?, ?, ?) ON CONFLICT(occurrence) DO NOTHING
            """, (occurrence_id, started_ns, operation,
                  _json(arguments) if arguments is not None else None, _json([received])))
            return row.rowcount == 1

    @staticmethod
    def _event(db: sqlite3.Connection, occurrence_id: str, source: str, kind: str, stage: str,
               *, status: str | None = None,
               code: str | None = None, message: str | None = None):
        # Append inside SQLite. A worker may finish after a broker disconnect,
        # and either process could overwrite the other's observation with a read/modify/write.
        row = db.execute("""
            UPDATE requests SET events = json_insert(events, '$[#]',
                json_array(?, ?, ?, ?, ?, ?, ?, CASE WHEN arguments IS NOT NULL THEN ? END))
            WHERE occurrence = ? AND events IS NOT NULL
        """, (time.time_ns(), source, os.getpid(), kind, stage, status, _safe_text(code),
              _safe_text(message), occurrence_id))
        if row.rowcount != 1:
            raise JournalError("The request has no active journal record.")

    def record_stage(self, occurrence_id: str, stage: str, *, source: str = "broker"):
        with self._connect() as db:
            self._event(db, occurrence_id, source, "stage", stage)

    @staticmethod
    def _last_stage(db: sqlite3.Connection, occurrence_id: str, source: str) -> str:
        row = db.execute("SELECT events FROM requests WHERE occurrence = ?", (occurrence_id,)).fetchone()
        if row is None or row["events"] is None:
            raise JournalError("The request has no active journal record.")
        return next((e["stage"] for e in reversed(_events(row["events"]))
                     if e["source"] == source and e["kind"] == "stage"), "received")

    def record_outcome(self, occurrence_id: str, outcome: "Outcome", *, source: str = "broker",
                       stage: str | None = None) -> str:
        failure = outcome.error or {}
        with self._connect() as db:
            worker_stage = failure.get("stage")
            if source == "worker" and failure.get("source") == source and isinstance(worker_stage, str):
                recorded_stage = worker_stage
            elif stage is not None:
                recorded_stage = stage
            else:
                recorded_stage = self._last_stage(db, occurrence_id, source)
            self._event(db, occurrence_id, source, "outcome", recorded_stage,
                        status=outcome.status, code=failure.get("code"), message=failure.get("message"))
            return recorded_stage

    def record_delivery_error(self, occurrence_id: str, message: str):
        with self._connect() as db:
            stage = self._last_stage(db, occurrence_id, "broker")
            self._event(db, occurrence_id, "broker", "delivery_error", stage,
                        status="error", code="client_disconnected", message=message)

    def bind(self, occurrence_id: str, session: str):
        with self._connect() as db:
            db.execute("UPDATE requests SET session = ? WHERE occurrence = ? AND session IS NULL",
                       (session, occurrence_id))

    def diagnostic(self, occurrence_id: str) -> dict | None:
        with self._connect(diagnostic=True) as db:
            row = db.execute("SELECT * FROM requests WHERE occurrence = ?", (occurrence_id,)).fetchone()
            if row is None:
                return None
            if "events" in row.keys() and row["events"] is not None:
                events = _events(row["events"])
            else:
                events = [dict(event) for event in db.execute("""
                    SELECT event_id, timestamp_ns, source, pid, kind, stage, status, code, message
                    FROM request_events WHERE occurrence_id = ? ORDER BY event_id
                """, (occurrence_id,))]
        try:
            arguments = json.loads(row["arguments"]) if row["arguments"] is not None else None
            legacy_target = json.loads(row["legacy_target"]) if row["legacy_target"] is not None else None
        except json.JSONDecodeError as error:
            raise JournalError(f"Request journal: {error}") from error
        source = "worker" if row["operation"] == "headless_auto_close" else "broker"
        final = next((event for event in reversed(events)
                      if event["source"] == source and event["kind"] == "outcome"), None)
        return {
            "occurrence_id": row["occurrence"], "started_ns": row["started_ns"], "operation": row["operation"],
            "session": row["session"], "arguments": arguments, "legacy_target": legacy_target,
            "status": final["status"] if final is not None else None, "events": events,
        }


def _events(raw: str) -> list[dict]:
    try:
        return [dict(zip(_EVENT_FIELDS, values, strict=True), event_id=i)
                for i, values in enumerate(json.loads(raw), 1)]
    except (TypeError, ValueError) as error:
        raise JournalError(f"Invalid request events: {error}") from error


@dataclass
class RequestTrace:
    journal: RequestJournal
    occurrence_id: str
    warning: str | None = None

    async def _write(self, method: Callable[..., Any], *args: Any, warn_only: bool):
        try:
            await self.journal.run(method, self.occurrence_id, *args)
        except JournalError as exc:
            if not warn_only:
                raise
            self.warning = str(exc)

    async def stage(self, stage: str, *, warn_only: bool = False):
        await self._write(self.journal.record_stage, stage, warn_only=warn_only)

    async def bind(self, opening: str, *, warn_only: bool = False):
        await self._write(self.journal.bind, opening, warn_only=warn_only)

    async def finish_broker(self, outcome: "Outcome", stage: str | None) -> str | None:
        """Keep the operation's known result even if recording the outcome fails."""
        try:
            return await self.journal.run(self.journal.record_outcome, self.occurrence_id, outcome, stage=stage)
        except JournalError as exc:
            self.warning = str(exc)
            return stage

    def finish_worker(self, outcome: "Outcome") -> None:
        self.journal.record_stage(self.occurrence_id, "finished", source="worker")
        self.journal.record_outcome(self.occurrence_id, outcome, source="worker", stage="finished")


def _safe_text(text: str | None) -> str | None:
    return text.encode("utf-8", errors="backslashreplace").decode("utf-8") if isinstance(text, str) else None
