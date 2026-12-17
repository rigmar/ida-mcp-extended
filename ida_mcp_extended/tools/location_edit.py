"""MCP edits to IDB listing markup and address properties."""

from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.address_types import set_address_type
from ida_mcp_extended.idb.addresses import ImageAddresses
from ida_mcp_extended.idb.calls import call_declaration, call_operand_at, set_call_prototype, target_call_type
from ida_mcp_extended.idb.data import select_data_item
from ida_mcp_extended.idb.data_markup import DataEdit, make_data
from ida_mcp_extended.idb.declarations import parse_function_prototype
from ida_mcp_extended.idb.decompilation import decompile_function
from ida_mcp_extended.idb.functions import resolve_function
from ida_mcp_extended.idb.markup import make_code, markup_extent, undefine
from ida_mcp_extended.idb.names import set_global_name
from ida_mcp_extended.idb.receipts import record_type
from ida_mcp_extended.outcome import Outcome, error, ok
from ida_mcp_extended.tools.contracts.locations import LOCATION_EDIT
from ida_mcp_extended.tools.edits import EditContext
from ida_mcp_extended.tools.registry import Editor


def location_edit(context: EditContext, arguments: dict) -> Outcome:
    action = arguments["action"]
    addresses, undo = context.addresses, context.undo
    if action == "set_type":
        return _set_type(context, arguments)
    start, end = _target(addresses, arguments)
    if action == "set_call_type":
        return _set_call_type(context, start, arguments)
    if action == "set_name":
        return _set_name(context, start, arguments["name"])
    if action == "undefine":
        cleared = undefine(addresses, start, end, undo, observation=context.observation)
        return _undefine_result(addresses, cleared)
    replace = None
    if "replace" in arguments:
        interval = arguments["replace"]
        replace = _range(addresses.resolve_boundary(interval["start"]),
                         addresses.resolve_boundary(interval["end"]), addresses.badaddr)
    if action == "make_data":
        edit = make_data(addresses, start, arguments["layout"], replace, undo, observation=context.observation)
        return _data_result(addresses, start, edit)
    if action == "make_code":
        code = make_code(addresses, start, end, replace, undo, observation=context.observation)
        return _code_result(addresses, code)
    return error("invalid_arguments", f"Unknown location edit action: {action}.")


def _range(start: int, end: int, badaddr: int) -> tuple[int, int]:
    if not 0 <= start < end <= badaddr:
        raise SelectionError("invalid_range", "Provide a nonempty half-open range within IDA's address space.")
    return start, end


def _data_result(addresses: ImageAddresses, input_ea: int, edit: DataEdit) -> Outcome:
    result = {}
    if edit.changed is not None:
        result["changed"] = ["markup"] if edit.changed else []
    if edit.unknown:
        result["unknown"] = [markup_extent(addresses, low, high) for low, high in edit.unknown]
    if edit.unverified:
        result["unverified"] = [markup_extent(addresses, low, high) for low, high in edit.unverified]
    failure = edit.failure
    stopped_at = edit.stopped_at
    if edit.item is not None:
        item = edit.item
        extent = markup_extent(addresses, item.head, item.end)
        try:
            card = item.card(extent["start"], input_ea=input_ea)
            card["end"] = extent["end"]
            if failure is None:
                return ok({**card, **result})
            result["data"] = card
        except Exception as exc:
            message = f"Could not read the data card at {item.head:#x}. {exc}".rstrip()
            failure = (failure[0], f"{failure[1]} {message}") if failure else ("data_card_unavailable", message)
            stopped_at = item.head if stopped_at is None else stopped_at
            result["extent"] = extent
    if failure is not None:
        return error(*failure, stopped_at=addresses.coordinate(stopped_at), **result, **edit.failure_details)
    return error("data_create_unconfirmed", "IDA did not confirm a data item.", **result)


def _set_name(context: EditContext, ea: int, requested: str) -> Outcome:
    addresses = context.addresses
    edit = set_global_name(ea, requested, context.undo, observation=context.observation)
    result: dict = {"address": addresses.coordinate(ea)}
    if edit.name_confirmed:
        result["name"] = edit.name
    if edit.changed is not None:
        result["changed"] = ["name"] if edit.changed else []
    if edit.occupied_ea is not None:
        result["occupied_address"] = addresses.coordinate(edit.occupied_ea)
    if edit.failure is not None:
        return error(*edit.failure, **result)
    return ok(result)


def _set_type(context: EditContext, arguments: dict) -> Outcome:
    addresses = context.addresses
    selection = select_data_item(addresses, arguments["address"], exact=True)
    item = selection.item
    address = selection.head_address(addresses)
    edit = set_address_type(item.head, arguments["type"], context.undo, observation=context.observation)
    result: dict = {"address": address}
    if edit.type_confirmed:
        result["type"] = edit.declaration
    if edit.changed is not None:
        result["changed"] = ["type"] if edit.changed else []
    if edit.failure is not None:
        if edit.declaration is not None and edit.explicit is not None:
            result["explicit"] = edit.explicit
        return error(*edit.failure, **result)
    return ok(result)


def _set_call_type(context: EditContext, ea: int, arguments: dict) -> Outcome:
    import ida_ida

    addresses = context.addresses
    address = addresses.coordinate(ea)
    slot = call_operand_at(addresses, ea, metapc=ida_ida.inf_get_procname() == "metapc")
    if slot is None:
        return error("invalid_target", "The target operand of this call could not be identified.", address=address)
    requested = None
    if arguments.get("from_target"):
        entry, _, name = resolve_function(addresses, arguments["address"], arguments.get("owner"))
        cfunc = decompile_function(context.owner, addresses, addresses.entry_identity(entry, name), entry)
        if isinstance(cfunc, Outcome):
            return cfunc
        requested = target_call_type(cfunc, ea)
        del cfunc
    elif arguments["prototype"] is not None:
        requested = parse_function_prototype(arguments["prototype"])
        if requested is None:
            return error("invalid_prototype", "Provide a single C function prototype.", address=address)

    edit = set_call_prototype(ea, slot, requested, context.undo, capture_previous=context.observation is not None)
    result: dict = {"address": address}
    if edit.changed is not None:
        result["changed"] = ["prototype"] if edit.changed else []
        try:
            result["prototype"] = call_declaration(edit.stored)
            if edit.changed and context.observation is not None:
                context.observation["operand"] = slot
                record_type(context.observation, "prototype", edit.previous, edit.previous is not None,
                            result["prototype"], edit.stored is not None)
        except Exception as exc:
            if context.observation is not None:
                context.observation["unverified"] = True
            code, reason = edit.failure or ("call_type_unconfirmed", "")
            return error(code, f"{reason} Could not render the stored call prototype. {exc}".strip(), **result)
    if edit.failure is not None:
        return error(*edit.failure, **result)
    return ok(result)


def _code_result(addresses, edit) -> Outcome:
    result: dict = {"instruction_count": edit.instruction_count}
    if edit.instruction_count:
        result["extent"] = markup_extent(addresses, edit.start, edit.end)
    if edit.changed is not None:
        result["changed"] = ["markup"] if edit.changed else []
    if edit.unknown:
        result["unknown"] = [markup_extent(addresses, start, end) for start, end in edit.unknown]
    if edit.unverified:
        result["unverified"] = [markup_extent(addresses, start, end) for start, end in edit.unverified]
    if edit.failure is not None:
        result["stopped_at"] = addresses.coordinate(edit.stopped_at)
        if edit.attempted_end is not None:
            result["attempted_end"] = markup_extent(addresses, edit.start, edit.attempted_end)["end"]
        return error(*edit.failure, **result, **edit.failure_details)
    return ok(result)


def _undefine_result(addresses, edit) -> Outcome:
    result = {"cleared": [markup_extent(addresses, low, high) for low, high in edit.cleared]}
    if edit.changed is not None:
        result["changed"] = ["markup"] if edit.changed else []
    if edit.failure is not None:
        result["stopped_at"] = addresses.coordinate(edit.stopped_at)
        if edit.unverified:
            result["unverified"] = [markup_extent(addresses, low, high) for low, high in edit.unverified]
        return error(*edit.failure, **result, **edit.failure_details)
    return ok(result)


def _target(addresses: ImageAddresses, arguments: dict):
    if "address" in arguments:
        return addresses.resolve_coordinate(arguments["address"]), None
    interval = arguments["range"]
    return _range(addresses.resolve_coordinate(interval["start"]),
                  addresses.resolve_boundary(interval["end"]), addresses.badaddr)


TOOL = Editor(
    "location_edit",
    "Choose one action per step. set_type changes the saved type. make_data changes the memory layout. "
    "Use action=make_code to mark one initialized instruction by address or a complete sequence by a half-open range. "
    "Use action=make_data with an address and a numeric, Local Types, or string layout. "
    "Use replace to permit removing whole conflicting items within its bounds. "
    "Use action=undefine to remove whole items by head address or half-open range. "
    "Use action=set_name with an exact address to set a global address name. "
    "Use action=set_type with a data head address and a C object type, or null to clear it. "
    "Use action=set_call_type at a call instruction: prototype sets a C signature, null clears it, "
    "or from_target=true copies the callee expression's type beneath its casts. "
    "Existing function entries are protected from markup replacement and removal.",
    LOCATION_EDIT,
    step=location_edit,
)
