"""Decode a call instruction and read or set its call-site signature."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from ida_mcp_extended.idb import EditUndo, SelectionError
from ida_mcp_extended.idb.addresses import ImageAddresses
from ida_mcp_extended.idb.data import data_item_at
from ida_mcp_extended.idb.declarations import same_c_type
from ida_mcp_extended.idb.decompilation import find_expressions
from ida_mcp_extended.idb.functions import is_exact_function_entry, read_function_identity
from ida_mcp_extended.idb.image import identified_import
from ida_mcp_extended.idb.listing import decode_code_item, disassembly_text, iter_code_heads, iter_xrefs
from ida_mcp_extended.idb.local_types import read_udt_fields
from ida_mcp_extended.idb.operands import metapc_static_cell, operand_text, read_operand_type, register_name
from ida_mcp_extended.idb.vtables import Bindings, check_slots, read_slot, slot_type, table_address

if TYPE_CHECKING:
    import ida_hexrays
    import ida_typeinf


def call_target_operand(insn, *, metapc: bool) -> int | None:
    """Find the callee slot in a decoded instruction already identified as a call."""
    import ida_ua

    operands = insn.ops
    if metapc:
        return 0 if operands[0].type != ida_ua.o_void else None
    if (operands[0].type in (ida_ua.o_near, ida_ua.o_far, ida_ua.o_reg, ida_ua.o_mem)
            and operands[1].type == ida_ua.o_void):
        return 0
    return None


def call_operand_at(addresses: ImageAddresses, ea: int, *, metapc: bool) -> int | None:
    import ida_idp
    import ida_ua

    insn = ida_ua.insn_t()
    decode_code_item(addresses, ea, insn)
    if not ida_idp.is_call_insn(insn):
        raise SelectionError("invalid_target", "The instruction is not a machine call.",
                             address=addresses.coordinate(ea))
    return call_target_operand(insn, metapc=metapc)


def iter_call_instructions(addresses: ImageAddresses, chunks: list[tuple[int, int]]):
    """The decoded instruction is valid until the next iteration."""
    import ida_ida
    import ida_idp
    import ida_ua

    metapc = ida_ida.inf_get_procname() == "metapc"
    insn = ida_ua.insn_t()
    for start, end in chunks:
        for ea in iter_code_heads(start, end):
            decode_code_item(addresses, ea, insn, limit=end)
            if not ida_idp.is_call_insn(insn):
                continue
            yield insn, metapc


def direct_call_ea(insn, op, *, metapc: bool) -> int | None:
    import ida_ua

    if op.type == ida_ua.o_near or (op.type == ida_ua.o_far and not metapc):
        return ida_ua.map_code_ea(insn, op)
    return None


def _call_operand(insn, *, metapc: bool) -> tuple[int | None, str]:
    """Classify the target operand independently of the available destination evidence."""
    import ida_ua

    index = call_target_operand(insn, metapc=metapc)
    if index is not None:
        kind = insn.ops[index].type
        if kind in (ida_ua.o_near, ida_ua.o_far):
            return index, "direct"
        if kind == ida_ua.o_reg:
            return index, "register"
        if kind == ida_ua.o_mem or metapc and kind in (ida_ua.o_phrase, ida_ua.o_displ):
            return index, "memory"
    return None, "unresolved"


def _static_cell_ea(insn, op, *, metapc: bool) -> int | None:
    import ida_ua

    if op.type != ida_ua.o_mem or (metapc and not metapc_static_cell(insn, op)):
        return None
    return ida_ua.map_data_ea(insn, op)


def resolve_call(insn, *, metapc: bool, slots: set[int], check_import: bool) -> tuple[str, int | None]:
    """A direct operand takes precedence. Indirect evidence must identify one entry."""
    import ida_xref

    index, form = _call_operand(insn, metapc=metapc)
    if index is not None and form == "direct":
        direct = direct_call_ea(insn, insn.ops[index], metapc=metapc)
        if direct is not None:
            return form, direct
    targets = set(slots)
    flags = ida_xref.XREF_EA | ida_xref.XREF_NOFLOW | ida_xref.XREF_CODE
    for _, ref in iter_xrefs((insn.ea,), outgoing=True, flags=flags):
        if ref.type in (ida_xref.fl_CN, ida_xref.fl_CF) and is_exact_function_entry(ref.to):
            targets.add(ref.to)
    if len(targets) == 1:
        return form, targets.pop()
    if check_import and not targets and form == "memory" and index is not None:
        cell = _static_cell_ea(insn, insn.ops[index], metapc=metapc)
        if cell is not None and identified_import(cell):
            # The imported symbol is known. Its cell is not a function entry.
            return "import", None
    return form, None


def call_instruction(addresses: ImageAddresses, insn, *, metapc: bool) -> dict:
    operand, form = _call_operand(insn, metapc=metapc)
    row: dict = {"kind": "call", "address": addresses.coordinate(insn.ea), "text": disassembly_text(insn.ea),
                 "form": form}
    if operand is None:
        return row
    op = insn.ops[operand]

    shown = operand_text(insn.ea, operand)
    if shown is not None:
        row["operand"] = shown
    if form == "direct":
        ea = direct_call_ea(insn, op, metapc=metapc)
        if ea is None:
            row["target_reason"] = "IDA's generic address mapping does not resolve the x86 far call selector."
            return row
        coordinate = addresses.coordinate(ea)
        if coordinate is None:
            row["target_reason"] = "IDA did not resolve the direct code address."
            return row
        row["target"] = {"address": coordinate}
        if (identity := read_function_identity(addresses, ea, address=coordinate)) is not None:
            row["target"]["function"] = identity
    elif form == "register":
        if name := register_name(op):
            row["register"] = name
    elif metapc and (ea := _static_cell_ea(insn, op, metapc=metapc)) is not None:
        coordinate = addresses.coordinate(ea)
        if coordinate is not None:
            cell: dict = {"address": coordinate}
            item = data_item_at(ea)
            if item is not None:
                cell["data"] = item.identity(addresses, item.name())
            row["cell"] = cell
    return row


def function_type(tif: ida_typeinf.tinfo_t | None) -> ida_typeinf.tinfo_t | None:
    if tif is not None and tif.is_ptr():
        tif = tif.get_pointed_object()
    return tif if tif is not None and tif.is_func() else None


def signature_declaration(tif: ida_typeinf.tinfo_t | None) -> str | None:
    if tif is None:
        return None

    import ida_typeinf

    return ida_typeinf.print_tinfo("", 0, 0, ida_typeinf.PRTYPE_1LINE | ida_typeinf.PRTYPE_DEF, tif, "", "") or None


def calls_at_address(cfunc: ida_hexrays.cfuncptr_t, ea: int) -> list[ida_hexrays.cexpr_t]:
    """Find up to two call expressions to distinguish a unique site from ambiguity."""
    import ida_hexrays

    return find_expressions(cfunc, ida_hexrays.cot_call, ea=ea, limit=2)


def uncast_target(target: ida_hexrays.cexpr_t | None) -> ida_hexrays.cexpr_t | None:
    import ida_hexrays

    while target is not None and target.op == ida_hexrays.cot_cast:
        target = target.x
    return target


def read_vtable_function(addresses: ImageAddresses, target: ida_hexrays.cexpr_t | None) -> int | None:
    import ida_hexrays

    target = uncast_target(target)
    if target is None or target.op not in (ida_hexrays.cot_memref, ida_hexrays.cot_memptr):
        return None
    base = target.x
    if base is None or not slot_type(target.type):
        return None
    table_type = base.type
    if target.op == ida_hexrays.cot_memptr:
        if not table_type.is_ptr():
            return None
        table_type = table_type.get_pointed_object()
    return read_bound_slot(addresses, table_type, target.m, target.type.get_size())


def read_bound_slot(addresses, table_type, offset, width) -> int | None:
    """Use the same binding and physical cell checks for typed calls and audit candidates."""
    if table_type is None or not table_type.is_struct():
        return None
    name = table_type.get_type_name() or ""
    if not table_type.is_vftable() and not name.endswith("_vtbl"):
        return None
    ordinal = table_type.get_ordinal()
    if not ordinal:
        return None
    if width <= 0 or not 0 <= offset < table_type.get_size() or offset % width:
        return None
    bindings = Bindings.read(name, ordinal)
    table = table_address(ordinal)
    if not table_type.is_vftable():
        if bindings.slots is None and table is None:
            return None
        check_slots(read_udt_fields(table_type), table_type.get_size(), width)
    entry, conflict = read_slot(addresses, bindings, table, offset // width, width)
    if conflict:
        raise SelectionError("vtable_binding_conflict", "The saved target disagrees with the cell.", **conflict)
    return entry


def target_call_type(cfunc: ida_hexrays.cfuncptr_t, ea: int) -> ida_typeinf.tinfo_t:
    import ida_typeinf

    calls = calls_at_address(cfunc, ea)
    if len(calls) != 1:
        raise SelectionError("invalid_target", "Hex-Rays did not identify one call expression at this instruction.",
                             native_ea=hex(ea))
    target = uncast_target(calls[0].x)
    if target is None or function_type(target.type) is None:
        raise SelectionError("target_type_unavailable", "The call target has no callable type beneath its casts.",
                             native_ea=hex(ea))
    return ida_typeinf.tinfo_t(target.type)


@dataclass(frozen=True)
class CallTypeEdit:
    stored: ida_typeinf.tinfo_t | None = None
    changed: bool | None = None
    failure: tuple[str, str] | None = None
    previous: str | None = None


def call_declaration(tif: ida_typeinf.tinfo_t | None) -> str | None:
    func = function_type(tif)
    if func is None:
        return None
    return signature_declaration(func) or func.dstr()


def set_call_prototype(ea: int, slot: int, requested: ida_typeinf.tinfo_t | None, undo: EditUndo,
                       *, capture_previous: bool = False) -> CallTypeEdit:
    import ida_nalt

    try:
        before = read_operand_type(ea, slot, require_readable=True)
        if before is not None and function_type(before) is None:
            if requested is None:
                return CallTypeEdit(before, False)
            return CallTypeEdit(before, False, ("operand_type_conflict",
                                                f"The operand already has a non-function type: {before.dstr()}."))
        if same_c_type(before, requested):
            return CallTypeEdit(before, False)
        previous_text = call_declaration(before) if capture_previous else None
        undo.before_write(f"Set call type at {ea:#x}")
    except Exception as exc:
        raise SelectionError("call_type_unavailable", str(exc) or "Could not prepare the call edit.",
                             native_ea=hex(ea), changed=[]) from exc

    failure = None
    try:
        if requested is None:
            ida_nalt.del_op_tinfo(ea, slot)
        elif not ida_nalt.set_op_tinfo(ea, slot, requested):
            failure = ("call_type_rejected", "IDA rejected the call prototype.")
    except Exception as exc:
        failure = ("call_type_failed", str(exc) or "IDA could not edit the call prototype.")
    try:
        after = read_operand_type(ea, slot, require_readable=True)
        changed = not same_c_type(before, after)
        if failure is None and not same_c_type(requested, after):
            failure = ("call_type_unconfirmed", "IDA did not confirm the requested call prototype.")
        return CallTypeEdit(after, changed, failure, previous_text)
    except Exception as exc:
        reason = f"Could not confirm the stored call prototype. {exc}".rstrip()
        if failure is not None:
            return CallTypeEdit(failure=(failure[0], f"{failure[1]} {reason}"))
        return CallTypeEdit(failure=("call_type_unconfirmed", reason))
