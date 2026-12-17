"""Read a Local Types entry and render its current page for the MCP client."""

from __future__ import annotations

import json

from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.addresses import ImageAddresses
from ida_mcp_extended.idb.type_cards import read_local_type_card
from ida_mcp_extended.idb.local_types import local_type_kind, read_udt_fields, select_local_type
from ida_mcp_extended.idb.vtables import Bindings, check_slots, read_slot, table_address, unknown_slot
from ida_mcp_extended.lifecycle.owner import DatabaseOwner
from ida_mcp_extended.outcome import Outcome, ok
from ida_mcp_extended.tools.contracts.types import TYPE_READ
from ida_mcp_extended.tools.registry import Tool
from ida_mcp_extended.transport.results import ResultRows


def type_read(_owner: DatabaseOwner, arguments: dict, _occurrence: str) -> Outcome:
    import ida_typeinf

    til = ida_typeinf.get_idati()
    requested_ordinal = int(arguments["ordinal"]) if "ordinal" in arguments else None
    name, ordinal, tif = select_local_type(til, arguments)
    kind = local_type_kind(tif)
    if "kind" in arguments and arguments["kind"] != kind:
        return ok(ResultRows(()))
    rows = read_local_type_card(name, ordinal, kind, tif)
    if kind == "struct" and not tif.is_forward_decl() and (tif.is_vftable() or name.endswith("_vtbl")):
        try:
            _vtable_addresses(ImageAddresses(), name, ordinal, tif, rows)
        except (SelectionError, RuntimeError) as exc:
            rows[0].update(status="partial", reason=str(exc))
    if requested_ordinal is not None and requested_ordinal != ordinal:
        rows[0]["requested_ordinal"] = requested_ordinal
    return ok(ResultRows(rows))


def _vtable_addresses(addresses, name, ordinal, tif, rows):
    ea = table_address(ordinal)
    if ea is not None:
        rows[0]["vtable_address"] = addresses.coordinate(ea)
    bindings = Bindings.read(name, ordinal)
    if ea is None and bindings.slots is None:
        return
    width = unknown_slot().get_size()
    check_slots(read_udt_fields(tif), tif.get_size(), width)
    if bindings.slots and len(bindings.slots) > tif.get_size() // width:
        rows[0].update(status="partial", reason="The saved target vector extends past the declared slots.")
    for row in rows[1:]:
        if row["kind"] == "member":
            index = row["bit_offset"] // (width * 8)
            target, conflict = read_slot(addresses, bindings, ea, index, width)
            row["vtable_function"] = addresses.coordinate(target) if target is not None else None
            if conflict:
                row["binding_conflict"] = conflict
                rows[0].update(status="partial", reason="Saved slot bindings disagree with physical cells.")


def _position(bits: int, *, show_bit: bool = False) -> str:
    byte, bit = divmod(bits, 8)
    return f"+{byte:#x}:{bit}" if bit or show_bit else f"+{byte:#x}"


def _address_text(address: dict) -> str:
    kind, value = next(iter(address.items()))
    return f"{kind}:{value}"


def _text(value) -> str:
    if value is None or isinstance(value, bool):
        return json.dumps(value)
    return str(value).replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")


def _member_line(row: dict) -> str:
    role, offset, size = row["role"], row["bit_offset"], row["bit_size"]
    position = _position(offset, show_bit="bit_width" in row)
    width = f"{size // 8} B" if "bit_width" not in row and size % 8 == 0 else f"{size} bits"
    if role == "gap":
        return f"{position}..{_position(offset + size)} gap ({width})"
    name = _text(row["name"])
    label = f"{name} : " if name else ""
    if role == "base":
        role = "base (virtual)" if row["virtual_base"] else "base (nonvirtual)"
    line = f"{position} {role} {label}{_text(row['declared_type'])} ({width})"
    if "vtable_function" in row:
        target = row["vtable_function"]
        line += " -> " + (_address_text(target) if target else "unknown")
    if conflict := row.get("binding_conflict"):
        line += " (binding conflict: " + json.dumps(conflict, ensure_ascii=False) + ")"
    return line


def _header_lines(row: dict) -> list[str]:
    ordinal = f"#{row['ordinal']}"
    name = _text(row["name"])
    identity = f"{name} {ordinal}" if name else ordinal
    heading = f"{identity} {row['type_kind']}"
    if "requested_ordinal" in row:
        heading += f" (requested #{row['requested_ordinal']})"
    if row.get("forward"):
        heading += " (forward)"
    if "size_bytes" in row:
        size = row["size_bytes"]
        size_text = f"{size} B" if size is not None else "null"
        if "model" in row:
            model = "C++" if row["model"] == "cpp" else "C"
            heading += f" {model} size={size_text} vtable_type={_text(row['vtable_type'])} has_vtable={_text(row['has_vtable'])}"
        else:
            heading += f" size={size_text}"
            if "signed" in row:
                heading += f" signed={_text(row['signed'])} bitmask={_text(row['bitmask'])}"
    if address := row.get("vtable_address"):
        heading += " vtable_address=" + _address_text(address)
    if comment := row.get("comment"):
        heading += f"  // {_text(comment)}"
    lines = [heading]
    if display := row.get("display"):
        lines.append(f"display {_text(display)}")
    if layout := row.get("layout"):
        lines.append("layout " + " ".join(f"{key}={_text(value)}" for key, value in layout.items()))
    if reason := row.get("reason"):
        lines.append(f"{row['status']} {_text(reason)}")
    return lines


def _enum_line(row: dict) -> str:
    name = _text(row["name"])
    if row["kind"] == "enum_mask":
        return f"mask {name}={row['value_hex']}"
    return f"{name}={row['value']} ({row['value_hex']})"


def render_card_page(rows: list[dict], continuation: dict | None) -> str:
    lines = []
    if rows and rows[0]["kind"] == "enum_value" and (mask := rows[0].get("mask")):
        first = rows[0]
        if (first["name"], first["value_hex"]) != (mask["name"], mask["value_hex"]):
            lines.append(f"mask {_text(mask['name'])}={mask['value_hex']} (continued)")
    for row in rows:
        kind = row["kind"]
        if kind == "local_type":
            if lines:
                lines.append("")
            lines.extend(_header_lines(row))
        elif kind in ("member", "gap", "enum_value", "enum_mask"):
            line = _enum_line(row) if kind in ("enum_value", "enum_mask") else _member_line(row)
            if comment := row.get("comment"):
                line += f"  // {_text(comment)}"
            lines.append(line)
        elif kind == "declaration":
            lines.append(row["text"])
    if continuation is not None:
        lines.append("continuation " + json.dumps(continuation, separators=(",", ":")))
    return "\n".join(lines)


TOOL = Tool(
    "type_read",
    "Read a Local Types entry by exact case-sensitive name or by ordinal. With a name, optionally filter by the "
    "entry's kind: struct, union, enum, or typedef. Use object_search to list entries or find names by substring.",
    TYPE_READ,
    handler=type_read,
    gui_access="read",
    paged=True,
    page_text=render_card_page,
)
