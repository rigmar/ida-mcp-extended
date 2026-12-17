"""Edit the name or type of one local in fresh Hex-Rays pseudocode."""

from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.functions import resolve_function
from ida_mcp_extended.idb.locals import apply_local_edit
from ida_mcp_extended.outcome import Outcome, error, ok
from ida_mcp_extended.tools.contracts.functions import LOCAL_EDIT
from ida_mcp_extended.tools.edits import EditContext
from ida_mcp_extended.tools.registry import Editor


def local_edit(context: EditContext, arguments: dict) -> Outcome:
    addresses = context.addresses
    try:
        entry, _, name = resolve_function(addresses, arguments["function"], None, exact=True)
    except SelectionError as exc:
        return error(exc.code, str(exc), **exc.details)

    identity = addresses.entry_identity(entry, name)
    context.edited_functions.add(entry)
    try:
        edit = apply_local_edit(
            context.owner, addresses, identity, entry, arguments["local"], arguments.get("name"),
            arguments.get("type"), context.undo, observation=context.observation,
        )
    except SelectionError as exc:
        return error(exc.code, str(exc), function=identity, **exc.details)
    if isinstance(edit, Outcome):
        return edit

    result = {"function": identity}
    if edit.failure is None and edit.changed is not None:
        result["changed"] = edit.changed
    if edit.local is not None:
        result["local"] = edit.local
    if edit.other_locals:
        result["other_locals"] = edit.other_locals
    if edit.warnings:
        result["warnings"] = edit.warnings
    if edit.warnings_reason is not None:
        result["warnings_reason"] = edit.warnings_reason
    if edit.failure is not None:
        if edit.readback_mismatch is not None:
            result["readback_mismatch"] = edit.readback_mismatch
        code, message = edit.failure
        if edit.other_locals:
            message += " See other_locals for the changes observed in fresh pseudocode."
        return error(code, message, **result)
    return ok(result)


TOOL = Editor(
    "local_edit",
    "Set the saved name, object type, or both for one non-argument Hex-Rays local. "
    "Select by exact function name or entry address. Pass location and defea from function_read in local. Set the new name or type outside local. "
    "The return-value local supports renaming. Edit arguments and the return type through function_edit with prototype. "
    "A partial edit reports the fields confirmed in fresh pseudocode and the effective local. "
    "A type edit can also report changes to other used locals.",
    LOCAL_EDIT,
    step=local_edit,
)
