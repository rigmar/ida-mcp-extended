"""Create, delete or change one function definition."""

from __future__ import annotations

from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.address_types import apply_function_prototype
from ida_mcp_extended.idb.comments import edit_comment
from ida_mcp_extended.idb.frames import edit_frame
from ida_mcp_extended.idb.function_body import apply_function_body_edit, create_function, delete_function, function_definition
from ida_mcp_extended.idb.functions import referer_identities, resolve_function
from ida_mcp_extended.idb.names import set_global_name
from ida_mcp_extended.idb.receipts import record_change
from ida_mcp_extended.outcome import Outcome, error, ok
from ida_mcp_extended.tools.contracts.functions import FUNCTION_EDIT
from ida_mcp_extended.tools.edits import EditContext
from ida_mcp_extended.tools.registry import Editor


def function_edit(context: EditContext, arguments: dict) -> Outcome:
    addresses, undo = context.addresses, context.undo
    action = arguments.get("action")
    if action == "create":
        return _create(context, arguments)
    entry, end, name = resolve_function(addresses, arguments["function"], None, exact=True)
    if action == "delete":
        return _delete(context, entry, end, name)
    if "body" in arguments:
        return edit_body(context, entry, end, name, arguments["body"])
    identity = addresses.entry_identity(entry, name)
    context.edited_functions.add(entry)
    if "comment" in arguments or "append_comment" in arguments:
        return edit_comment(context.owner, addresses, entry, identity, arguments, undo, context.comments,
                            observation=context.observation)
    if "frame" in arguments:
        return edit_frame(identity, entry, arguments["frame"], undo, observation=context.observation)
    return _edit_signature_and_name(context, entry, identity, arguments)


def edit_body(
    context: EditContext, entry: int, end: int, name: str, arguments: dict,
) -> Outcome:
    addresses = context.addresses
    action = arguments["action"]
    result = {"function": addresses.entry_identity(entry, name), "changed": []}
    try:
        start = addresses.resolve_coordinate(arguments["start"]) if "start" in arguments else None
        stop = addresses.resolve_boundary(arguments["end"]) if "end" in arguments else None
        if start is not None and not 0 <= start < addresses.badaddr:
            raise SelectionError("invalid_body_range", "The start is outside IDA's address space.")
        edit = apply_function_body_edit(addresses, entry, end, name, action, start, stop, context.undo,
                                        observation=context.observation)
    except SelectionError as exc:
        return error(exc.code, str(exc), failed_field="body", **result, **exc.details)

    body = {"action": action}
    result["body"] = body
    if edit.changed is None:
        del result["changed"]
    elif edit.changed:
        result["changed"].append("body")
        result["changed"].extend(edit.cleared)
        if action == "set_start" and edit.entry != entry:
            result["former_entry"] = addresses.coordinate(entry)
    if action in ("set_start", "set_end"):
        if edit.end is None:
            result["input_function"] = result.pop("function")
        else:
            result["function"] = addresses.entry_identity(edit.entry, edit.name)
            body["end"] = addresses.extent(edit.entry, edit.end, start_coordinate=result["function"]["entry"])["end"]
    elif edit.tail is not None:
        tail = edit.tail
        body["extent"] = addresses.extent(tail.start, tail.end)
        try:
            referers = referer_identities(addresses, tail.referers)
        except SelectionError as exc:
            return error(*(edit.failure or (exc.code, str(exc))), failed_field="body", **result)
        body["owner"] = referers.pop(tail.referers.index(tail.primary))
        body["other_parents"] = referers
    elif edit.removed_tail is not None:
        body.update(removed=True, extent=addresses.extent(edit.removed_tail.start, edit.removed_tail.end))
    if edit.failure is not None:
        return error(*edit.failure, failed_field="body", **result)
    return ok(result)


def _create(context: EditContext, arguments: dict) -> Outcome:
    addresses = context.addresses
    try:
        entry = addresses.resolve_coordinate(arguments["function"])
        end = addresses.resolve_boundary(arguments["end"]) if "end" in arguments else None
        creation = create_function(addresses, entry, end, context.undo)
    except SelectionError as exc:
        return error(exc.code, str(exc), **exc.details)
    except Exception as exc:
        return error("function_edit_failed", str(exc) or "IDA could not prepare the function creation.", changed=[])

    result: dict = {}
    if creation.created is not None:
        result["changed"] = ["function"] if creation.created else []
    coordinate = addresses.coordinate(entry)
    if creation.created or creation.name is not None:
        identity = {"entry": coordinate}
        if creation.name is not None:
            identity["name"] = creation.name
        result["function"] = identity
    else:
        result["entry"] = coordinate
    if creation.end is not None:
        result["body"] = {"end": addresses.extent(entry, creation.end, start_coordinate=coordinate)["end"]}
    if creation.created and context.observation is not None:
        if creation.end is None:
            context.observation["unverified"] = True
        else:
            try:
                actual = function_definition(addresses, entry, creation.end, creation.name)
                record_change(context.observation, "definition", None, actual)
            except SelectionError as exc:
                context.observation["unverified"] = True
                return error(exc.code, str(exc), **result)
    if creation.failure is not None:
        return error(*creation.failure, **result)
    return ok(result)


def _delete(context: EditContext, entry: int, end: int, original_name: str) -> Outcome:
    addresses = context.addresses
    coordinate = addresses.coordinate(entry)
    previous = function_definition(addresses, entry, end, original_name) if context.observation is not None else None
    deletion = delete_function(entry, original_name, context.undo, previous=previous)
    if deletion.deleted:
        record_change(context.observation, "definition", previous, None)
        result = {"name": original_name, "former_entry": coordinate, "changed": ["function", *deletion.cleared]}
    else:
        result = {"input_function": {"name": original_name, "entry": coordinate}}
        if deletion.deleted is False:
            result["changed"] = []
    if deletion.failure is not None:
        code, message = deletion.failure
        if deletion.deleted:
            message += " The function definition was removed."
        return error(code, message, **result)
    return ok(result)


def _edit_signature_and_name(context: EditContext, entry: int, identity: dict, arguments: dict) -> Outcome:
    addresses, undo = context.addresses, context.undo
    original_name = identity["name"]
    result = {"function": identity, "changed": []}
    if "prototype" in arguments:
        label = f"Edit function {original_name}" if "name" in arguments else f"Set prototype of {original_name}"
        prototype_edit = apply_function_prototype(entry, original_name, arguments["prototype"], undo, label,
                                                  observation=context.observation)
        if prototype_edit.declaration is not None:
            result["prototype"] = prototype_edit.declaration
        if prototype_edit.changed:
            result["changed"].append("prototype")
        if prototype_edit.renamed_to is not None:
            result["function"]["name"] = prototype_edit.renamed_to
            result["changed"].append("name")
        if not prototype_edit.name_confirmed:
            result["input_function"] = result.pop("function")
        if (not prototype_edit.name_confirmed or prototype_edit.changed is None) and not result["changed"]:
            del result["changed"]
        if failure := prototype_edit.failure:
            return error(*failure, failed_field="prototype", **result)

    if "name" in arguments:
        rename = set_global_name(entry, arguments["name"], undo, function_name=original_name,
                                 observation=context.observation)
        if rename.changed:
            result["function"]["name"] = rename.name
            result["changed"].append("name")
        if not rename.name_confirmed:
            result["input_function"] = result.pop("function")
            if not result["changed"]:
                del result["changed"]
        if failure := rename.failure:
            if rename.occupied_ea is not None:
                result["occupied_address"] = addresses.coordinate(rename.occupied_ea)
            return error(*failure, failed_field="name", **result)
    return ok(result)


TOOL = Editor(
    "function_edit",
    "Select an existing function by exact name or entry address. Set its name, complete C prototype, or both. "
    "Set argument names, argument types and return type in prototype, a complete C function declaration "
    "with an optional final semicolon and no inline definitions. "
    "Renaming uses the name argument. The prototype is applied first and remains if the rename fails. "
    "Use comment to replace text, null to clear, or append_comment to add a new line. "
    "Select the function's regular comment (default), its repeatable comment with repeatable=true, "
    "or a line's trailing comment with pseudocode_line from function_read. "
    "Alternatively, create, update, or delete one member of the physical frame. Use function_read with view=frame "
    "for member offsets and free ranges. Change a member's width with its type, or move it with new_offset. "
    "A body edit changes one entry boundary or tail relationship. Use the start and exclusive end coordinates from "
    "function_read with view=chunks. Moving an entry clears the old prototype, name and function comments, "
    "then reanalyzes the function. Moving can discard saved Hex-Rays annotations. "
    "Use action=delete to remove the definition and clear its former name and prototype while retaining instructions. "
    "Use action=create with the entry instruction's address "
    "and optional exclusive end. The listing must already contain the entry instruction.",
    FUNCTION_EDIT,
    step=function_edit,
)
