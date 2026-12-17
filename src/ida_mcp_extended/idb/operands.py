"""Decoded operand values and the annotations stored on each operand."""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING, cast

from ida_mcp_extended.idb.addresses import ImageAddresses
from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.frames import frame_member_at, member_byte_offset, read_function_frame
from ida_mcp_extended.idb.functions import resolve_function
from ida_mcp_extended.idb.listing import decode_code_item, iter_code_heads, iter_segment_spans
from ida_mcp_extended.idb.local_types import describe_type_use_source
from ida_mcp_extended.outcome import Outcome, error, ok

if TYPE_CHECKING:
    import ida_typeinf
    import ida_ua


def metapc_static_cell(insn: ida_ua.insn_t, op: ida_ua.op_t) -> bool:
    """Check whether a metapc o_mem establishes a static memory address."""
    # SDK 940 intel.hpp: hasSIB = specflag1, sib = specflag2, REX = insnpref.
    # An o_mem SIB has no base. Index encoding 4 without REX.X means no index.
    # The generic data mapping does not receive an explicit segment override.
    rex_x = 0x02
    no_sib_index = 4
    has_index = op.specflag1 and (((op.specflag2 >> 3) & 7) != no_sib_index or insn.insnpref & rex_x)
    return insn.segpref == 0 and not has_index


def integer_immediate(op: ida_ua.op_t) -> tuple[int, int] | None:
    """Return the SDK dtype width in bits and the decoder's integer value."""
    import ida_ua

    if op.type != ida_ua.o_imm or ida_ua.is_floating_dtype(op.dtype) or op.dtype == ida_ua.dt_packreal:
        return None
    width = ida_ua.get_dtype_size(op.dtype) * 8
    if not 0 < width <= 64:
        return None
    return width, op.value64 if width == 64 else op.value


def iter_immediate_matches(
    addresses: ImageAddresses, start: int, end: int, value: int, width_bits: int | None,
) -> Iterator[dict]:
    import ida_ua

    insn = ida_ua.insn_t()
    for ea in _code_heads(start, end):
        decode_code_item(addresses, ea, insn)
        for index, op in enumerate(insn):
            immediate = integer_immediate(op)
            if immediate is None:
                continue
            width, raw = immediate
            if width_bits is not None and width != width_bits:
                continue
            if not -(1 << (width - 1)) <= value < (1 << width):
                continue
            mask = (1 << width) - 1
            normalized = raw & mask
            if normalized == (value & mask):
                yield {"kind": "immediate", "address": addresses.coordinate(ea), "operand": index,
                       "width_bits": width, "value": hex(normalized)}


def _code_heads(start: int, end: int) -> Iterator[int]:
    for first, stop in iter_segment_spans(start, end, exclude_debug=True):
        yield from iter_code_heads(first, stop)


def register_name(op: ida_ua.op_t) -> str | None:
    """Read the register spelling for the operand's decoded width."""
    import ida_idp
    import ida_ua

    size = ida_ua.get_dtype_size(op.dtype)
    return ida_idp.get_reg_name(op.reg, size) if size > 0 else None


def operand_text(ea: int, index: int, *, name_flags: int = 0) -> str | None:
    """Render one SDK operand slot and remove IDA's display tags."""
    import ida_lines
    import ida_ua

    text = ida_ua.print_operand(ea, index, name_flags)
    return ida_lines.tag_remove(text) if text else None


def read_operand_type(ea: int, index: int, *, require_readable: bool = False) -> ida_typeinf.tinfo_t | None:
    """Return a type explicitly stored at this instruction and operand slot."""
    import ida_nalt
    import ida_typeinf

    tif = ida_typeinf.tinfo_t()
    if ida_nalt.get_op_tinfo(tif, ea, index):
        return tif
    if require_readable and ((index == 0 and ida_nalt.has_ti0(ea)) or (index == 1 and ida_nalt.has_ti1(ea))):
        raise RuntimeError("IDA reports a stored operand type but could not read it.")
    return None


def _enum(ea: int, op: ida_ua.op_t, flags: int, badaddr: int) -> dict:
    import ida_bytes
    import ida_typeinf
    import ida_ua

    # IDA 9.4 returns the enum ID and the stored serial.
    tid, serial = cast(tuple[int, int], ida_bytes.get_enum_id(ea, op.n))
    if not 0 <= tid < badaddr:
        return {"reason": "IDA could not read the saved enum and serial."}
    definition = ida_typeinf.tinfo_t()
    if not definition.get_type_by_tid(tid) or not definition.is_enum():
        return {"reason": "IDA could not load the annotated enum definition."}

    result: dict = {"name": definition.get_type_name()}
    values = ida_ua.get_printable_immvals(ea, op.n, flags)
    if len(values) != 1:
        return result
    value = values[0]
    if definition.is_bitmask_enum():
        expression = ida_typeinf.get_enum_member_expr(definition, serial, value)
    else:
        # The expression formatter can fall back to another alias for ordinary enums.
        index, member = definition.get_edm_by_value(value, ida_typeinf.DEFMASK64, serial)
        if index < 0 or member is None:
            return result
        expression = member.name
    if expression:
        result["expression"] = expression
        if ida_bytes.is_invsign(ea, flags, op.n):
            result["inverted_sign"] = True
        if ida_bytes.is_bnot(ea, flags, op.n):
            result["bitwise_not"] = True
    return result


def _signed_address(value: int, badaddr: int) -> int:
    return value - (badaddr + 1) if value > badaddr // 2 else value


def _offset_operand_value(op: ida_ua.op_t, badaddr: int) -> int | None:
    import ida_ua

    if op.type == ida_ua.o_displ:
        return _signed_address(op.addr, badaddr)
    immediate = integer_immediate(op)
    return _signed_address(immediate[1], badaddr) if immediate is not None else None


def _offset(addresses: ImageAddresses, ea: int, op: ida_ua.op_t) -> dict:
    import ida_nalt
    import ida_offset

    info = ida_nalt.refinfo_t()
    if not ida_nalt.get_refinfo(info, ea, op.n):
        return {"reason": "IDA could not read the saved offset metadata."}
    result: dict = {}
    if info.tdelta:
        result["delta"] = hex(_signed_address(info.tdelta, addresses.badaddr))
    if (base := addresses.coordinate(info.base)) is not None:
        result["base"] = base
    if (stored := addresses.coordinate(info.target)) is not None:
        result["stored_target"] = stored
    if info.is_subtract():
        result["subtract"] = True
    if info.is_custom():
        result["custom"] = True
        return result

    value = _offset_operand_value(op, addresses.badaddr)
    if value is not None:
        # The reference's source is the operand field within the instruction.
        target = ida_offset.calc_target(ea + op.offb, value, info)
        if target != info.target and (coordinate := addresses.coordinate(target)) is not None:
            result["annotation_target"] = coordinate
    return result


def _structure_offset(ea: int, op: ida_ua.op_t, badaddr: int) -> dict:
    import ida_bytes
    import ida_typeinf

    path, delta = ida_bytes.get_stroff_path(ea, op.n) or (None, None)
    if not path or delta is None:
        return {"reason": "IDA could not read the saved structure-offset path."}

    root = ida_typeinf.get_tid_name(path[0])
    result: dict = {"owner": root} if root else {"reason": "IDA could not resolve the stored root type."}
    if delta:
        result["delta"] = hex(_signed_address(delta, badaddr))
    value = _offset_operand_value(op, badaddr)
    if value is not None:
        result["displacement"] = hex(value)
    # The first ID identifies the root. The remaining IDs record member
    # selections such as the active branch of a union.
    members = []
    for tid in path[1:]:
        description = describe_type_use_source(tid)
        if "field" not in description:
            result.setdefault("reason", "IDA could not resolve the complete stored member path.")
            break
        members.append({"owner": description["type"], "member": description["field"]})
    if members:
        result["path"] = members
    return result


def _stack(addresses: ImageAddresses, insn: ida_ua.insn_t, op: ida_ua.op_t, function: tuple[int, int, str]) -> dict:
    import ida_frame

    entry, _, name = function
    result: dict = {"function": name}
    frame = read_function_frame(entry)
    if frame is None:
        result["reason"] = "IDA could not confirm the layout of the selected function's frame."
        return result
    offset = ida_frame.calc_stkvar_struc_offset_ea(entry, insn, op.n)
    if not 0 <= offset < addresses.badaddr:
        result["reason"] = "IDA could not resolve this operand's offset in the selected frame."
        return result
    result["frame_offset"] = hex(offset)
    _, field = frame_member_at(frame, offset)
    if field is None:
        result["reason"] = "The frame offset does not identify a unique defined member."
        return result
    result["member"] = {"name": field.name, "type": str(field.type)}
    if (start := member_byte_offset(field)) is not None:
        result["member"]["offset"] = hex(start)
    result["member_bit_offset"] = offset * 8 - field.offset
    return result


def _original_operand(ea: int, op: ida_ua.op_t, forced: str, badaddr: int) -> dict:
    import ida_name
    import ida_ua

    forms = {ida_ua.o_reg: "register", ida_ua.o_imm: "immediate", ida_ua.o_mem: "memory", ida_ua.o_phrase: "phrase",
             ida_ua.o_displ: "displacement", ida_ua.o_near: "near", ida_ua.o_far: "far"}
    result = {"form": forms.get(op.type, "processor_specific")}
    if op.type == ida_ua.o_reg:
        if register := register_name(op):
            result["register"] = register
            return result
    elif (immediate := integer_immediate(op)) is not None:
        width, value = immediate
        result["value"] = hex(value & ((1 << width) - 1))
        return result

    text = operand_text(ea, op.n, name_flags=ida_name.GETN_NODUMMY)
    if text and text != forced:
        result["text"] = text
    elif op.type == ida_ua.o_displ:
        result["displacement"] = hex(_signed_address(op.addr, badaddr))
    return result


def read_operand(addresses: ImageAddresses, arguments: dict) -> Outcome:
    import ida_bytes
    import ida_ua

    ea = addresses.resolve_coordinate(arguments["address"])
    insn = ida_ua.insn_t()
    flags = decode_code_item(addresses, ea, insn, require_loaded=True)

    operands = insn.ops
    n = arguments.get("operand")
    if n is not None:
        if not 0 <= n < len(operands) or (op := operands[n]).type == ida_ua.o_void or op.n != n:
            return error("invalid_target", "The instruction does not have a decoded operand at this index.",
                         address=addresses.coordinate(ea), operand=n)
        slots = [op]
    else:
        slots = [op for index, op in enumerate(operands) if op.type != ida_ua.o_void and op.n == index]

    owner = arguments.get("owner")
    stack_slots = {op.n for op in slots if ida_bytes.is_stkvar(flags, op.n)}
    function = None
    stack_error = None
    if owner is not None or stack_slots:
        try:
            function = resolve_function(addresses, arguments["address"], owner)
        except SelectionError as exc:
            if owner is not None:
                return error(exc.code, str(exc), **exc.details)
            stack_error = {"code": exc.code, "reason": str(exc), **exc.details}

    entries = []
    for op in slots:
        index = op.n
        entry: dict = {"operand": index}
        annotation = read_operand_type(ea, index)
        if annotation is not None:
            entry["op_tinfo"] = str(annotation)
        if ida_bytes.is_enum(flags, index):
            entry["enum"] = _enum(ea, op, flags, addresses.badaddr)
        if ida_bytes.is_off(flags, index):
            entry["offset"] = _offset(addresses, ea, op)
        if ida_bytes.is_stroff(flags, index):
            entry["stroff"] = _structure_offset(ea, op, addresses.badaddr)
        if index in stack_slots:
            entry["stack"] = _stack(addresses, insn, op, function) if function is not None else stack_error
        if ida_bytes.is_forced_operand(ea, index):
            forced = ida_bytes.get_forced_operand(ea, index)
            if forced:
                entry["forced"] = {"text": forced, "original": _original_operand(ea, op, forced, addresses.badaddr)}
            else:
                entry["forced"] = {"reason": "IDA could not read the saved forced operand text."}
        if len(entry) > 1:
            if not op.shown():
                entry["hidden"] = True
            entries.append(entry)
    return ok(entries)
