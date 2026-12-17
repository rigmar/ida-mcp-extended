"""Process entry point for one headless IDAlib opening."""

import argparse
from contextlib import nullcontext
import logging
import os
from pathlib import Path
import secrets
import time

from ida_mcp_extended.idb.image import enable_analysis
from ida_mcp_extended.journal.requests import JournalError, RequestJournal, RequestTrace
from ida_mcp_extended.lifecycle.headless_control import publish_headless
from ida_mcp_extended.lifecycle.owner import DatabaseOwner, has_working_set, path_key
from ida_mcp_extended.outcome import Outcome, error as fail, ok
from ida_mcp_extended.tools.database import DATABASE_CLOSE, DATABASE_SAVE
from ida_mcp_extended.tools.catalog import worker_operations
from ida_mcp_extended.transport.protocol import WorkerEndpoint
from ida_mcp_extended.transport.worker import WorkerHTTPServer


_LOG = logging.getLogger(__name__)


def _finish_worker(trace: RequestTrace | None, outcome: Outcome):
    if trace is not None:
        try:
            trace.finish_worker(outcome)
        except JournalError:
            _LOG.exception("Could not record the headless operation outcome")


def serve(source: str, input_path: Path, working_path: Path):
    journal_path = os.environ.get("EXTENDED_JOURNAL")
    journal = RequestJournal(Path(journal_path), initialize=False) if journal_path else None
    occurrence = os.environ.get("EXTENDED_START_OCCURRENCE")
    trace = RequestTrace(journal, occurrence) if journal is not None and occurrence else None
    try:
        _serve(source, input_path, working_path, journal, trace)
    finally:
        if journal is not None:
            journal.close()


class _HeadlessSession:
    """One live IDB and its listener; both an explicit close and an orphan close use close()."""

    def __init__(self, owner: DatabaseOwner, endpoint: WorkerEndpoint, journal: RequestJournal | None):
        self.owner = owner
        self.journal = journal
        self.close_started = False
        operations = {name: operation.handler for name, operation in worker_operations(owner).items()}
        operations[DATABASE_CLOSE.name] = self.close
        operations[DATABASE_SAVE.name] = self.save
        self.server = WorkerHTTPServer(operations, endpoint=endpoint, journal=journal,
                                       orphan_close=self.close_after_disconnect if journal is not None else None)

    def save(self, arguments: dict, occurrence: str) -> Outcome:
        try:
            saved = self.owner.save(arguments, occurrence)
        except Exception as exc:
            return fail("save_failed", str(exc) or "IDA raised an exception while saving.")
        if saved.status == "ok" and saved.result["destination"] == "working" and not saved.result["pack_mode_restored"]:
            return fail("pack_mode_not_restored", "The packed file was saved, but IDA did not restore the packing mode.",
                        path=saved.result["path"])
        return saved

    def close(self, arguments: dict, occurrence: str) -> Outcome:
        import idapro

        self.owner.require_opening()
        saved = None
        if arguments["changes"] == "save":
            save = self.save({}, occurrence)
            if save.error:
                self.owner.require_opening()
                return fail("close_save_failed", f"Save before close failed: {save.error['message']}",
                            save=save.wire(), close="not_started", session_live=True)
            saved = save.result
        elif arguments["changes"] != "discard":
            return fail("invalid_arguments", "Close requires save or discard.")

        self.close_started = True
        try:
            idapro.close_database(False)
        except Exception as exc:
            return fail("close_failed", str(exc), save=saved)
        finally:
            self.owner.invalidate()
            self.server.stop_after_reply()
        result = {"close": "confirmed", "save": saved}
        if arguments["changes"] == "discard" and has_working_set(self.owner.path):
            result["warning"] = ("Unpacked database components remain. Reopening this path may show "
                                 "changes that were not saved to the .i64 file.")
        return ok(result)

    def close_after_disconnect(self):
        journal = self.journal
        assert journal is not None
        occurrence = secrets.token_hex(24)
        arguments = {"session": self.owner.opening, "changes": "save", "path": str(self.owner.path),
                     "reason": "broker_disconnected"}
        try:
            journal.begin(occurrence, "headless_auto_close", arguments, time.time_ns(), source="worker")
            journal.bind(occurrence, self.owner.opening)
            journal.record_stage(occurrence, "running", source="worker")
        except JournalError:
            _LOG.exception("Could not register automatic close of %s", self.owner.path)
        try:
            outcome = self.close(arguments, occurrence)
        except Exception as exc:
            outcome = fail("close_failed", str(exc))
        if outcome.error:
            _LOG.error("Automatic close of %s failed: %s", self.owner.path, outcome.error)
        _finish_worker(RequestTrace(journal, occurrence), outcome)


def _serve(source: str, input_path: Path, working_path: Path,
           journal: RequestJournal | None, trace: RequestTrace | None):
    if trace is not None:
        trace.journal.record_stage(trace.occurrence_id, "accepted", source="worker")
        trace.journal.record_stage(trace.occurrence_id, "running", source="worker")
    try:
        import idapro
    except Exception as exc:
        _finish_worker(trace, fail("open_failed", str(exc)))
        raise
    opened = False
    endpoint = WorkerEndpoint.from_environment()
    owner = DatabaseOwner(endpoint.opening, expected_path=working_path)
    session = _HeadlessSession(owner, endpoint, journal)

    def open_idb():
        nonlocal opened
        try:
            options = f'-o"{working_path}"' if source == "binary" else None
            status = idapro.open_database(str(input_path), source == "binary", options, enable_history=False)
            if status != 0:
                raise RuntimeError(f"IDAlib open returned {status}.")
            opened = True
            owner.require_opening()
            enable_analysis()
            snapshot = owner.read({}, "startup").result
            if source == "binary" and path_key(snapshot["image"]["input_path"]) != path_key(input_path):
                raise RuntimeError("IDA loaded a different input image.")
        except Exception as exc:
            _finish_worker(trace, fail("open_failed", str(exc)))
            raise
        _finish_worker(trace, ok(snapshot))

    try:
        registration = (publish_headless(journal.path.parent / "headless", endpoint, owner.path)
                        if journal is not None else nullcontext())
        with session.server, registration:
            session.server.serve(prepare=open_idb)
    finally:
        if opened and not session.close_started:
            idapro.close_database(False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", choices=("binary", "idb"))
    parser.add_argument("input", type=Path)
    parser.add_argument("working", type=Path)
    options = parser.parse_args()
    serve(options.source, options.input, options.working)
