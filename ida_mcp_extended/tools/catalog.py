"""One explicit composition of Extended's broker tools and native handlers."""

from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from types import MappingProxyType

from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.lifecycle.owner import DatabaseOwner
from ida_mcp_extended.outcome import Outcome, error, ok
from ida_mcp_extended.tools.database import BUILTIN_TOOLS
from ida_mcp_extended.tools.contracts.database import EDIT_BATCH as BATCH_SCHEMA, EDIT_UNDO as UNDO_SCHEMA
from ida_mcp_extended.tools.edits import edit_batch, edit_undo
from ida_mcp_extended.tools.function_edit import TOOL as FUNCTION_EDIT
from ida_mcp_extended.tools.local_edit import TOOL as LOCAL_EDIT
from ida_mcp_extended.tools.function_read import TOOL as FUNCTION_READ, function_snapshot
from ida_mcp_extended.tools.image_overview import TOOL as IMAGE_OVERVIEW
from ida_mcp_extended.tools.location_edit import TOOL as LOCATION_EDIT
from ida_mcp_extended.tools.location_read import TOOL as LOCATION_READ
from ida_mcp_extended.tools.object_search import TOOL as OBJECT_SEARCH
from ida_mcp_extended.tools.references_find import TOOL as REFERENCES_FIND
from ida_mcp_extended.tools.registry import GUIAccess, OwnerHandler, PRIVATE_BATCH, PRIVATE_READ, PRIVATE_SNAPSHOT, Tool, assemble
from ida_mcp_extended.tools.type_create import TOOL as TYPE_CREATE
from ida_mcp_extended.tools.type_edit import TOOL as TYPE_EDIT
from ida_mcp_extended.tools.type_read import TOOL as TYPE_READ
from ida_mcp_extended.tools.vtable_create import TOOL as VTABLE_CREATE
from ida_mcp_extended.tools.vtable_edit import TOOL as VTABLE_EDIT
from ida_mcp_extended.transport.results import materialize_rows


def _run_batch(owner: DatabaseOwner, arguments: dict, occurrence: str) -> Outcome:
    return edit_batch(EDITORS, owner, arguments, occurrence)


def _cycle_batch(owner: DatabaseOwner, arguments: dict, occurrence: str) -> Outcome:
    """Keep the original worker status. Only the coordinator receives the observations."""
    receipt: list[dict] = []
    outcome = edit_batch(EDITORS, owner, arguments, occurrence, receipt=receipt)
    if outcome.error is not None:
        return Outcome("error", error={**outcome.error, "receipt": receipt})
    return ok({"rows": list(outcome.result.rows), "receipt": receipt})


EDIT_BATCH = Tool(
    "edit_batch",
    "Apply edit steps in order in one opening. Stops at the first failure and reports confirmed edits. "
    "Each step takes the same arguments as a direct editor call, except session. "
    "Consecutive comments on one function use line numbers from before the first comment. "
    "See that editor's input schema for exact combinations of nested fields.",
    BATCH_SCHEMA, handler=_run_batch, paged=True,
)
EDIT_UNDO = Tool(
    "edit_undo",
    "Undo exactly one top group in this opening. Pass the original editor or edit_batch occurrence_id, "
    "including for a partially applied edit. Alternatively, force=true undoes whatever is on top at execution, "
    "including another user's work. It returns the IDA label only. Each new forced call undoes another group. "
    "Use request_lookup if the reply was lost.",
    UNDO_SCHEMA, handler=edit_undo,
)
READ_TOOLS = (IMAGE_OVERVIEW, FUNCTION_READ, LOCATION_READ, OBJECT_SEARCH, TYPE_READ, REFERENCES_FIND)
TOOLS = assemble(BUILTIN_TOOLS, (
    *READ_TOOLS, FUNCTION_EDIT, LOCAL_EDIT, EDIT_BATCH, EDIT_UNDO, LOCATION_EDIT,
    TYPE_CREATE, TYPE_EDIT, VTABLE_CREATE, VTABLE_EDIT,
))
EDITORS = MappingProxyType({name: tool.edit_step for name, tool in TOOLS.items() if tool.edit_step is not None})


WorkerHandler = Callable[[dict, str], Outcome]


@dataclass(frozen=True)
class WorkerOperation:
    handler: WorkerHandler
    gui_access: GUIAccess


def _run_subject(prepare: Callable[[], Outcome | None], owner: DatabaseOwner, handler: OwnerHandler,
                 arguments: dict, occurrence: str) -> Outcome:
    # GUI requests can wait for execute_sync while the current IDB changes.
    # Check inside the same owner-thread callback that runs the handler.
    if blocked := prepare():
        return blocked
    try:
        return materialize_rows(handler(owner, arguments, occurrence))
    except SelectionError as exc:
        return error(exc.code, str(exc), **exc.details)


def worker_operations(owner: DatabaseOwner) -> dict[str, WorkerOperation]:
    operations = {
        PRIVATE_READ: WorkerOperation(owner.read, "read"),
        PRIVATE_SNAPSHOT: WorkerOperation(partial(_run_subject, owner.prepare_read, owner, function_snapshot), "write"),
        PRIVATE_BATCH: WorkerOperation(partial(_run_subject, owner.check_static_opening, owner, _cycle_batch), "write"),
    }
    for tool in TOOLS.values():
        handler = tool.handler
        if handler is not None:
            if tool in BUILTIN_TOOLS:
                bound = partial(handler, owner)
            else:
                prepare = owner.prepare_read if tool in READ_TOOLS else owner.check_static_opening
                bound = partial(_run_subject, prepare, owner, handler)
            operations[tool.name] = WorkerOperation(bound, tool.gui_access)
    return operations
