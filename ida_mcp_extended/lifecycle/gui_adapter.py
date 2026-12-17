"""Publish the current GUI database as an explicit adoption candidate.

In the IDAPython console, import start from ida_mcp_extended.lifecycle.gui_adapter
and call start(absolute_discovery_directory).
"""

import json
import os
from pathlib import Path
from threading import Thread

from ida_mcp_extended.lifecycle.owner import DatabaseOwner
from ida_mcp_extended.idb.decompilation import refresh_open_pseudocode
from ida_mcp_extended.idb.image import analysis_ready
from ida_mcp_extended.outcome import Outcome, error as fail
from ida_mcp_extended.tools.catalog import EDIT_BATCH, EDITORS, WorkerOperation, worker_operations
from ida_mcp_extended.tools.registry import PRIVATE_READ
from ida_mcp_extended.transport.protocol import WorkerEndpoint
from ida_mcp_extended.transport.worker import Operation, WorkerHTTPServer


_active = None


def start(directory: str | Path):
    """Run on the GUI thread after the current database is available."""
    import ida_idp
    import ida_kernwin

    global _active
    registry = Path(directory)
    if not registry.is_absolute():
        raise ValueError("The GUI discovery directory must be absolute.")
    if _active is not None:
        raise RuntimeError("The current GUI opening is already registered.")
    endpoint = WorkerEndpoint.create()
    owner = DatabaseOwner(endpoint.opening)

    def main_thread(name: str, operation: WorkerOperation) -> Operation:
        def execute(arguments: dict, occurrence: str) -> Outcome:
            access = operation.gui_access(arguments) if callable(operation.gui_access) else operation.gui_access
            declined = fail("gui_declined", "IDA declined the GUI callback.")
            result = declined

            def callback() -> int:
                nonlocal result
                try:
                    # Preserve modal-safe reads when the IDB is ready. Never
                    # run auto_wait under MFF_READ or retry an executed handler.
                    if access == "read" and name != PRIVATE_READ:
                        owner.require_opening()
                        if not analysis_ready():
                            return 1
                    result = operation.handler(arguments, occurrence)
                except Exception as error:
                    result = fail("gui_failed", str(error))
                return 0

            status = ida_kernwin.execute_sync(callback, modes[access])
            if status == 1 and access == "read":
                access = "write"
                status = ida_kernwin.execute_sync(callback, modes[access])
            if status != 0:
                return declined
            return result
        return execute

    registry.mkdir(parents=True, exist_ok=True)
    snapshot = owner.read({}, "register").result
    modes = {"read": ida_kernwin.MFF_READ, "write": ida_kernwin.MFF_WRITE}
    operations = {name: main_thread(name, operation)
                  for name, operation in worker_operations(owner).items()}
    server = WorkerHTTPServer(operations, endpoint=endpoint)
    filename = registry / (endpoint.opening + ".json")
    temporary = filename.with_suffix(".tmp")

    class UndoViews(ida_idp.IDP_Hooks):
        def ev_ending_undo(self, action_name, is_undo):
            action, _, occurrence = (action_name or "").partition(":")
            if owner.undo_in_progress or (occurrence and (action == EDIT_BATCH.name or action in EDITORS)):
                # The IDB must finish replaying before Hex-Rays rebuilds the view.
                ida_kernwin.execute_ui_requests([refresh_after_replay])
            return 0

    def refresh_after_replay():
        if _active is hooks and owner.check_static_opening() is None:
            refresh_open_pseudocode(owner)
        return False

    class OpeningHooks(ida_idp.IDB_Hooks):
        def closebase(self):
            global _active
            owner.invalidate()
            server.stop_after_reply()
            filename.unlink(missing_ok=True)
            undo_views.unhook()
            self.unhook()
            _active = None

    hooks = OpeningHooks()
    undo_views = UndoViews()

    def listen():
        with server:
            server.serve()

    try:
        if not hooks.hook() or not undo_views.hook():
            raise RuntimeError("IDA declined the database lifetime hook.")
        record = {
            "opening": endpoint.opening, "port": server.server_port, "token": endpoint.token,
            "pid": snapshot["pid"],
            "path": snapshot["database"]["path"], "launch": os.environ.get("EXTENDED_GUI_LAUNCH"),
        }
        descriptor = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            json.dump(record, file, ensure_ascii=True)
        temporary.replace(filename)
        Thread(target=listen, name="extended-gui-transport", daemon=True).start()
    except BaseException:
        undo_views.unhook()
        hooks.unhook()
        temporary.unlink(missing_ok=True)
        filename.unlink(missing_ok=True)
        server.server_close()
        raise
    _active = hooks
    return endpoint.opening
