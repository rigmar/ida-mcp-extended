"""Read the current Local Types definition without resolving any session-specific targets."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.local_types import read_udt_fields
from ida_mcp_extended.idb.ranges import gaps

if TYPE_CHECKING:
    import ida_typeinf


def read_local_type_card(name: str, ordinal: int, kind: str, tif: ida_typeinf.tinfo_t) -> list[dict]:
    import ida_typeinf

    header = {"kind": "local_type", "type_kind": kind, "name": name, "ordinal": ordinal}
    # In IDA 9.4 the first getter reads the one slot in either mode, and the second filters it.
    comment = tif.get_type_cmt()
    if comment is not None:
        header["comment"] = comment
        header["comment_kind"] = "repeatable" if tif.get_type_rptcmt() is not None else "regular"
    if kind == "typedef":
        return [header, *_read_declaration(header, tif)]
    if tif.is_forward_decl():
        header["forward"] = True
        return [header, *_read_declaration(header, tif)]

    size = tif.get_size()
    header["size_bytes"] = size if 0 <= size < ida_typeinf.BADSIZE else None
    if kind == "enum":
        return [header, *_read_enum_card(header, tif)]
    return [header, *_read_record_card(header, tif)]


def _read_record_card(header: dict, tif: ida_typeinf.tinfo_t) -> list[dict]:
    try:
        fields = read_udt_fields(tif, type=header["name"])
    except (SelectionError, RuntimeError, NotImplementedError) as exc:
        header.update(status="partial", reason=str(exc) or "IDA could not read the record layout.")
        return _read_declaration(header, tif)

    alignment = tif.get_alignment()
    packing_shift = fields.pack
    size = header["size_bytes"]
    header.update(model="cpp" if fields.is_cppobj() else "c", vtable_type=bool(fields.is_vftable()),
                  has_vtable=bool(tif.has_vftable()))
    header["layout"] = {
        "effective_alignment_bytes": alignment if alignment > 0 else None,
        # SDK 940 encodes explicit pragma packing as 1 + log2(bytes), with 0 unspecified.
        "packing_bytes": 1 << (packing_shift - 1) if 1 <= packing_shift <= 7 else None,
        "fixed_layout": bool(fields.is_fixed()),
        "unaligned": bool(fields.is_unaligned()),
    }
    members = [member_row(member) for member in fields if not member.is_method()]
    rows, gaps_complete = _with_gaps(members, size)
    if not gaps_complete:
        header.update(status="partial", reason="IDA did not confirm the uncovered intervals of this record.")
    return rows


def _read_enum_card(header: dict, tif: ida_typeinf.tinfo_t) -> list[dict]:
    signed = _read_enum_signedness(tif)
    header.update(signed=signed, bitmask=bool(tif.is_bitmask_enum()))
    reason = "IDA could not read the enumerators."
    try:
        values = _read_enum_values(tif, header["size_bytes"], signed)
    except (RuntimeError, NotImplementedError) as exc:
        reason = str(exc) or reason
    else:
        if values is not None:
            return values
    header.update(status="partial", reason=reason)
    return _read_declaration(header, tif)


def _read_enum_signedness(owner: ida_typeinf.tinfo_t) -> bool | None:
    import ida_typeinf

    sign = owner.get_sign()
    return {ida_typeinf.type_signed: True, ida_typeinf.type_unsigned: False}.get(sign)


def _value_bits(native: int, width: int | None) -> int:
    return native & ((1 << width) - 1) if width is not None else native


def _number_fields(native: int, width: int | None) -> dict:
    bits = _value_bits(native, width)
    fields = {"value_hex": hex(bits)}
    if bits != native:
        fields["raw_hex"] = hex(native)
    return fields


def _value_row(member: ida_typeinf.edm_t, width: int | None, signed: bool | None) -> dict:
    native = member.value
    bits = _value_bits(native, width)
    number = bits
    if signed is True and width is not None and bits >= 1 << (width - 1):
        number -= 1 << width
    return {"kind": "enum_value", "name": member.name, "value": str(number),
            "comment": member.cmt, **_number_fields(native, width)}


def _read_enum_values(owner: ida_typeinf.tinfo_t, size: int | None, signed: bool | None) -> list[dict] | None:
    import ida_typeinf

    details = ida_typeinf.enum_type_data_t()
    if not owner.get_enum_details(details):
        return None
    width = size * 8 if size is not None and 0 < size <= 8 else None
    if not details.is_bf():
        return [_value_row(member, width, signed) for member in details]

    if not details.is_valid_group_sizes():
        return None

    rows = []
    next_start = 0
    for group_index, (start, count) in enumerate(details.all_groups()):
        if start != next_start or not 1 <= count <= len(details) - start:
            return None
        next_start = start + count
        head = details[start]
        mask_bits = _number_fields(head.value, width)
        mask = {"name": head.name, "value_hex": mask_bits["value_hex"]}
        separate_mask = count > 1
        if separate_mask:
            rows.append({"kind": "enum_mask", "name": head.name, "comment": head.cmt,
                         "group_index": group_index, **mask_bits})
        # A native singleton can itself serve as the mask and constant.
        for index in range(start + int(separate_mask), next_start):
            rows.append({**_value_row(details[index], width, signed), "group_index": group_index, "mask": mask})
    return rows if next_start == len(details) else None


def _read_declaration(header: dict, tif: ida_typeinf.tinfo_t) -> list[dict]:
    import ida_typeinf

    name = header["name"]
    flags = (ida_typeinf.PRTYPE_MULTI | ida_typeinf.PRTYPE_TYPE | ida_typeinf.PRTYPE_DEF
             | ida_typeinf.PRTYPE_SEMI | ida_typeinf.PRTYPE_PRAGMA)
    try:
        text = ida_typeinf.print_tinfo("", 0, 0, flags, tif, name, "")
    except (RuntimeError, NotImplementedError):
        text = None
    if text and text.strip().removesuffix(";").strip() not in ("", name):
        return [{"kind": "declaration", "line": index, "text": line}
                for index, line in enumerate(text.splitlines(), 1)]

    try:
        display = tif.dstr()
    except (RuntimeError, NotImplementedError):
        display = None
    if display and display != name:
        header["display"] = display
    header.setdefault("status", "unavailable")
    header.setdefault("reason", "IDA could not print a declaration for the selected entry.")
    return []


def _member_role(member: ida_typeinf.udm_t) -> str:
    if member.is_gap():
        return "gap"
    if member.is_baseclass():
        return "base"
    return "vptr" if member.is_vftable() else "field"


def member_row(member: ida_typeinf.udm_t) -> dict:
    role = _member_role(member)
    row = {"kind": "member", "role": role, "name": member.name, "declared_type": member.type.dstr(),
           "bit_offset": member.offset, "bit_size": member.size, "comment": member.cmt}
    if role == "gap":
        row.update(is_gap=True, gap_source="ida")
    if role == "base":
        row["virtual_base"] = bool(member.is_virtbase())
    if member.is_bitfield():
        row["bit_width"] = member.size
    return row


def _with_gaps(members: list[dict], size: int | None) -> tuple[list[dict], bool]:
    """Insert uncovered intervals of the direct record, keeping native members in IDA order."""
    if size is None:
        return members, False
    spans = sorted((row["bit_offset"], row["bit_offset"] + row["bit_size"])
                   for row in members if row["bit_size"] > 0)
    if any(start < 0 or end > size * 8 for start, end in spans):
        return members, False
    uncovered = [{"kind": "gap", "role": "gap", "gap_source": "uncovered", "bit_offset": low, "bit_size": high - low}
                 for low, high in gaps(0, size * 8, spans)]
    if not uncovered:
        return members, True
    result = []
    pending = iter(uncovered)
    gap = next(pending, None)
    for row in members:
        while gap is not None and gap["bit_offset"] < row["bit_offset"]:
            result.append(gap)
            gap = next(pending, None)
        result.append(row)
    if gap is not None:
        result.extend([gap, *pending])
    return result, True
