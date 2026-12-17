"""Read bytes, a data item, operand annotations or a call site."""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING

from ida_mcp_extended.idb.addresses import ImageAddresses
from ida_mcp_extended.idb.calls import call_operand_at, calls_at_address, function_type, read_vtable_function, signature_declaration
from ida_mcp_extended.idb.data import select_data_item
from ida_mcp_extended.idb.decompilation import anchored_items, decompilation_warnings, decompile_function
from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.functions import resolve_function
from ida_mcp_extended.idb.listing import disassembly_text
from ida_mcp_extended.idb.memory import bytes_rows
from ida_mcp_extended.idb.operands import read_operand, read_operand_type
from ida_mcp_extended.input_numbers import json_integer
from ida_mcp_extended.lifecycle.owner import DatabaseOwner
from ida_mcp_extended.outcome import Outcome, error, ok
from ida_mcp_extended.tools.contracts.locations import LOCATION_READ
from ida_mcp_extended.tools.registry import Tool
from ida_mcp_extended.transport.results import ResultRows

if TYPE_CHECKING:
    import ida_hexrays


def location_read(owner: DatabaseOwner, arguments: dict, _occurrence: str) -> Outcome:
    kind = arguments["kind"]
    addresses = ImageAddresses()
    if kind == "data":
        data = select_data_item(addresses, arguments["address"])
        return ok(data.item.card(data.head_address(addresses), input_ea=data.input_ea))

    for field in ("size", "operand", "pseudocode_line"):
        # JSON Schema also accepts integral floats for type integer.
        if field not in arguments:
            continue
        value = arguments[field]
        if type(value) is int:
            continue
        integer = json_integer(value)
        if integer is None:
            return error("invalid_arguments", f"{field} must be an integer.")
        arguments = {**arguments, field: integer}

    if kind == "bytes":
        return ok(ResultRows(bytes_rows(addresses, arguments["address"], arguments["size"])))
    if kind == "operand":
        return read_operand(addresses, arguments)
    return read_call(owner, addresses, arguments)


def _has_explicit_prototype(ea: int, index: int | None) -> bool | None:
    if index is None:
        return None

    try:
        return function_type(read_operand_type(ea, index, require_readable=True)) is not None
    except RuntimeError:
        return None


def _calls_on_line(cfunc: ida_hexrays.cfuncptr_t, tagged: str) -> list[int]:
    import ida_hexrays

    indexes: set[int] = set()
    for item in anchored_items(cfunc, tagged):
        # A visible anchor may be on the callee or an argument, including a
        # nested call. Follow expression parents only, never statement ranges.
        while item is not None and item.is_expr():
            if item.op == ida_hexrays.cot_call:
                indexes.add(item.index)
            item = cfunc.body.find_parent_of(item)
    return sorted(indexes)


def _expression_row(addresses: ImageAddresses, cfunc: ida_hexrays.cfuncptr_t,
                    expr: ida_hexrays.cexpr_t, operand: int | None,
                    machine_reason: str | None = None) -> dict:
    import ida_lines

    args = expr.a
    effective_type = function_type(args.functype) if args is not None else None
    signature = signature_declaration(effective_type)
    row = {
        "kind": "call",
        "address": addresses.coordinate(expr.ea) if machine_reason is None else None,
        "text": ida_lines.tag_remove(expr.print1(cfunc.__deref__())),
        "effective_signature": signature,
        "has_explicit_prototype": _has_explicit_prototype(expr.ea, operand),
    }
    if machine_reason is not None:
        row["machine_reason"] = machine_reason
    if signature is None:
        row["signature_reason"] = "Hex-Rays did not expose a function signature for this call expression."

    target = expr.x
    target_type = function_type(target.type) if target is not None else None
    if effective_type is not None and target_type is not None and not effective_type.equals_to(target_type):
        target_signature = signature_declaration(target_type)
        if target_signature is not None:
            row["target_signature"] = target_signature
    try:
        vtable_function = read_vtable_function(addresses, target)
    except SelectionError as exc:
        row["vtable_function_reason"] = str(exc)
        if exc.details:
            row["vtable_function_details"] = exc.details
    else:
        if vtable_function is not None:
            row["vtable_function"] = addresses.coordinate(vtable_function)
    return row


def _instruction_row(addresses: ImageAddresses, ea: int, operand: int | None, reason: str) -> dict:
    return {"kind": "instruction", "address": addresses.coordinate(ea), "text": disassembly_text(ea),
            "effective_signature": None, "has_explicit_prototype": _has_explicit_prototype(ea, operand),
            "signature_reason": reason}


def read_call(owner: DatabaseOwner, addresses: ImageAddresses, arguments: dict) -> Outcome:
    import ida_funcs
    import ida_ida

    metapc = ida_ida.inf_get_procname() == "metapc"
    point = None
    operand = None
    header: dict
    try:
        if "address" in arguments:
            coordinate = arguments["address"]
            point = addresses.resolve_coordinate(coordinate)
            operand = call_operand_at(addresses, point, metapc=metapc)
            target = coordinate
        else:
            target = arguments["function"]
        entry, _, name = resolve_function(addresses, target, arguments.get("owner"))
    except SelectionError as exc:
        if (exc.code == "not_found" and point is not None
                and arguments.get("owner") is None
                and not ida_funcs.get_fchunk_info(ida_funcs.fchunk_info_t(), point)):
            header = {"kind": "location", "location_kind": "call", "function": None,
                      "selection": {"source": "address", "address": addresses.coordinate(point)},
                      "warnings": None, "call_count": 0}
            instruction = _instruction_row(addresses, point, operand, "No IDA function contains this instruction.")
            return ok(ResultRows([header, instruction]))
        return error(exc.code, str(exc), **exc.details)

    identity = addresses.entry_identity(entry, name)
    cfunc = decompile_function(owner, addresses, identity, entry)
    if isinstance(cfunc, Outcome):
        return cfunc

    if point is not None:
        calls = calls_at_address(cfunc, point)
        header = {"kind": "location", "location_kind": "call", "function": identity,
                  "selection": {"source": "address", "address": addresses.coordinate(point)},
                  "warnings": decompilation_warnings(cfunc, addresses), "call_count": int(len(calls) == 1)}
        if len(calls) == 1:
            row = _expression_row(addresses, cfunc, calls[0], operand)
        else:
            reason = ("Hex-Rays emitted multiple call expressions at this address."
                      if calls else "Hex-Rays did not emit a call expression at this instruction address.")
            row = _instruction_row(addresses, point, operand, reason)
        return ok(ResultRows([header, row]))

    import ida_hexrays
    import ida_lines

    pseudocode = cfunc.get_pseudocode()
    warnings = decompilation_warnings(cfunc, addresses)
    line = arguments["pseudocode_line"]
    selection = {"source": "pseudocode", "line": line, "total_lines": len(pseudocode)}
    if not 1 <= line <= len(pseudocode):
        return error("invalid_scope", "The pseudocode line is outside the available lines.",
                     function=identity, selection=selection, warnings=warnings)
    tagged = pseudocode[line - 1].line
    selection["text"] = ida_lines.tag_remove(tagged)
    indexes = _calls_on_line(cfunc, tagged)
    header = {"kind": "location", "location_kind": "call", "function": identity,
              "selection": selection, "warnings": warnings, "call_count": len(indexes)}
    rows = [header]

    call_sites = Counter(item.ea for item in cfunc.treeitems if item is not None and item.op == ida_hexrays.cot_call)
    for index in indexes:
        expr = cfunc.treeitems[index].cexpr
        ea = expr.ea
        operand = None
        machine_reason = None
        if not 0 <= ea < addresses.badaddr or not ida_funcs.function_contains(entry, ea):
            machine_reason = "The call expression has no exact instruction address in this function."
        elif call_sites[ea] != 1:
            machine_reason = "Multiple Hex-Rays call expressions share this address."
        else:
            try:
                operand = call_operand_at(addresses, ea, metapc=metapc)
            except SelectionError as exc:
                machine_reason = str(exc)
        rows.append(_expression_row(addresses, cfunc, expr, operand, machine_reason))
    return ok(ResultRows(rows))


TOOL = Tool(
    "location_read",
    "Read octets in a static IDB range, a data item card by address, saved operand annotations "
    "by instruction address and optional zero-based SDK slot, or one call site by instruction address or function and "
    "one-based pseudocode line. For a shared tail, pass the owning function entry address in owner. "
    "In the data card, size and offset_in_item are in physical 8-bit bytes, and has_data means "
    "at least one cell in the item is initialized in the IDB. "
    "Operand results give saved types, enum, offset, structure and stack bindings, and forced text by slot. "
    "An unannotated selection returns [].",
    LOCATION_READ,
    handler=location_read, gui_access=lambda arguments: "write" if arguments["kind"] == "call" else "read", paged=True,
)
