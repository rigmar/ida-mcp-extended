"""Edit whole pointer slots or bind an existing local vtable to physical cells."""

from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.declarations import parse_object_type, same_c_type
from ida_mcp_extended.idb.functions import is_exact_function_entry
from ida_mcp_extended.idb.local_types import local_type_kind, read_udt_fields, select_local_type
from ida_mcp_extended.idb.structure_edits import rebuild_structure
from ida_mcp_extended.idb.type_definitions import TypeChange
from ida_mcp_extended.idb.vtables import (
    Bindings, TableWrite, byte_offset, check_address, check_slots, scan_table,
    slot_type, table_address, unknown_slot,
)
from ida_mcp_extended.outcome import ok
from ida_mcp_extended.tools.contracts.types import VTABLE_EDIT
from ida_mcp_extended.tools.registry import Editor


def _edit_fields(requests, members, width, slots, ea, addresses):
    import ida_name

    seen = set()
    changed = []
    for field in requests:
        offset = byte_offset(field["offset"])
        index, remainder = divmod(offset, width)
        if remainder or index >= len(members) or offset in seen:
            raise SelectionError("invalid_field_offset", "Select a distinct whole slot inside the table.", offset=offset)
        seen.add(offset)
        member = members[index]
        modified = False
        if "name" in field and field["name"] != member.name:
            name = field["name"]
            if ida_name.validate_name(name, ida_name.VNT_UDTMEM, ida_name.SN_CHECK) != name:
                raise SelectionError("invalid_field_name", "IDA does not accept this slot name.", name=name)
            member.name = name
            modified = True
        if "type" in field:
            typ = parse_object_type(field["type"])
            if not slot_type(typ, width):
                raise SelectionError("invalid_field_type", "Use a function pointer type or void *.", offset=offset)
            if not same_c_type(member.type, typ):
                member.type = typ
                modified = True
        if "comment" in field and field["comment"] != member.cmt:
            member.cmt = field["comment"]
            modified = True
        if "target" in field:
            if ea is not None:
                raise SelectionError("invalid_target", "A physically bound slot takes its target from the cell.",
                                     offset=offset)
            rva = None
            if field["target"] is not None:
                target = addresses.resolve_coordinate(field["target"])
                if not is_exact_function_entry(target):
                    raise SelectionError("invalid_target", "Select the exact function entry.", offset=offset)
                rva = target - addresses.base
            slots[index] = rva
        if modified:
            changed.append({"offset": offset, "name": member.name, "type": member.type.dstr(), "comment": member.cmt})
    if len({member.name for member in members}) != len(members):
        raise SelectionError("field_name_conflict", "Two vtable slots have the same name.")
    return changed


def _physical_slots(addresses, ea, width, count, old_slots, *, exact_size):
    entries, stop = scan_table(ea, width)
    counts = {"declared_slots": count, "recognized_slots": len(entries), "scan_stop": stop}
    targets = [target for target, _ in entries[:count]]
    conflicts = [{"offset": index * width, "saved_function": addresses.coordinate(addresses.base + saved),
                  "cell_function": addresses.coordinate(target)}
                 for index, (saved, target) in enumerate(zip(old_slots, targets))
                 if saved is not None and addresses.base + saved != target]
    if conflicts:
        raise SelectionError("vtable_binding_conflict", "The physical cells disagree with saved slot targets.",
                             conflicts=conflicts, changed=[], **counts)
    if len(entries) < count or (exact_size and len(entries) != count):
        raise SelectionError("vtable_size_conflict", "Declared and recognized slot counts differ.", changed=[], **counts)
    return [target - addresses.base for target in targets], stop


def vtable_edit(context, args):
    import ida_typeinf as ti

    name, ordinal, source = select_local_type(ti.get_idati(), args)
    if (local_type_kind(source) != "struct" or source.is_forward_decl()
            or not (source.is_vftable() or name.endswith("_vtbl"))):
        raise SelectionError("invalid_target", "Select a defined vtable structure.", name=name, ordinal=ordinal)
    layout = read_udt_fields(source)
    placeholder = unknown_slot()
    width = placeholder.get_size()
    check_slots(layout, source.get_size(), width)
    count = len(layout)
    before = Bindings.read(name, ordinal)
    old_slots = before.padded(count)
    ea = table_address(ordinal)
    addresses = context.addresses
    old_size = source.get_size()
    size = int(args.get("size", old_size))
    new_count, remainder = divmod(size, width)
    if remainder or not new_count:
        raise SelectionError("invalid_layout", "Vtable size must be a positive multiple of the pointer width.")
    slots = old_slots[:new_count]
    members = [ti.udm_t(layout[i]) for i in range(min(new_count, count))]
    stop = None
    late_bind = "address" in args
    if late_bind or (ea is not None and new_count > count):
        if late_bind:
            ea = addresses.resolve_coordinate(args["address"])
        check_address(ordinal, ea)
        slots, stop = _physical_slots(addresses, ea, width, new_count, old_slots, exact_size=late_bind)
    else:
        slots.extend([None] * (new_count - len(slots)))
    for index in range(count, new_count):
        offset = index * width
        members.append(ti.udm_t(f"slot_{offset:X}", placeholder, offset * 8))
    rows = _edit_fields(args.get("fields", ()), members, width, slots, ea, addresses)
    changes = []
    if rows:
        changes.append("fields")
    if size != old_size:
        changes.append("size")
    if not layout.is_vftable():
        layout.set_vftable(True)
        changes.append("vftable")
    change = None
    if changes:
        candidate = rebuild_structure(source, layout, members, size, source.get_alignment(), source.get_type_cmt())
        change = TypeChange(name, "struct", candidate, ordinal, changes, rows, source.get_alignment())
    with TableWrite(context, name=name, ordinal=ordinal, slot_count=new_count) as write:
        if change is not None:
            stored = write.definition(change, "definition")
            if rows:
                write.result["fields"] = stored.get("fields", [])
        if late_bind:
            write.bind_address(ordinal, ea, addresses)
            write.result["scan_stop"] = stop
        update_slots = slots != old_slots and (before.slots is not None or any(s is not None for s in slots))
        if late_bind or update_slots:
            write.bindings(before, slots, width=width)
    return ok(write.result)


TOOL = Editor("vtable_edit", "Edit vtable slots by byte offset (name, function pointer type, comment, or an "
              "exact target address/null for an unlocated table), resize its tail in bytes, or supply the physical "
              "address separately to bind an existing definition. Conflicting targets are reported before writing.",
              VTABLE_EDIT, step=vtable_edit)
