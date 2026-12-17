"""Create one local vtable definition and connect it to its owning object."""

from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.declarations import definition_tokens, parse_declaration
from ida_mcp_extended.idb.local_types import local_type_kind, read_local_type_entry, read_udt_fields
from ida_mcp_extended.idb.structure_edits import prepare_structure
from ida_mcp_extended.idb.type_definitions import TypeChange, structure_slot
from ida_mcp_extended.idb.vtables import (
    Bindings, TableWrite, byte_offset, check_address, check_slots, effective_table, pointer_to, scan_table,
    scanned_layout, table_address, table_name, unknown_slot,
)
from ida_mcp_extended.outcome import ok
from ida_mcp_extended.tools.contracts.types import VTABLE_CREATE
from ida_mcp_extended.tools.registry import Editor


def _declared_layout(source, width):
    import ida_typeinf as ti

    text, tokens = definition_tokens(source)
    if tokens[0] != "struct" or tokens.count("{") != 1 or tokens[-1] != "}":
        raise SelectionError("invalid_declaration", "Provide a single struct definition with pointer slots.")
    name, tif = parse_declaration(text, ti.PT_TYP)
    if name is None or not tif.is_struct() or tif.is_typeref() or tif.is_forward_decl():
        raise SelectionError("invalid_declaration", "IDA did not parse a vtable structure definition.")
    layout = read_udt_fields(tif)
    check_slots(layout, tif.get_size(), width)
    return layout


def _owner_field(owner, offset, width):
    """Return an edit for a direct pointer; an inherited pointer needs no member write."""
    import ida_typeinf as ti

    if offset + width > owner.get_size():
        raise SelectionError("field_outside_structure", "The vptr must fit inside the existing object.", offset=offset)
    existing = None
    for member in read_udt_fields(owner):
        if member.offset >= (offset + width) * 8 or member.offset + member.size <= offset * 8:
            continue
        if member.is_baseclass():
            if (member.offset <= offset * 8 and (offset + width) * 8 <= member.offset + member.size
                    and effective_table(owner, offset) is not None):
                return None
            raise SelectionError("base_member", "A base occupies this range without a vptr here.", offset=offset)
        if member.is_vftable() and member.offset == offset * 8 and member.size == width * 8 and member.type.is_ptr():
            existing = member.name
    name = existing or ti.VTBL_MEMNAME + (f"_{offset:X}" if offset else "")
    return {"offset": offset, "name": name, "vptr": True, "force": existing is not None}


def vtable_create(context, args):
    import ida_typeinf as ti

    til = ti.get_idati()
    owner_name = args["object"]
    owner_ordinal, owner = read_local_type_entry(til, owner_name)
    if context.observation is not None:
        context.observation["object_ordinal"] = owner_ordinal
    if local_type_kind(owner) != "struct" or owner.is_forward_decl() or owner.is_vftable():
        raise SelectionError("invalid_target", "Select a defined object structure.", name=owner_name)
    offset = byte_offset(args.get("offset", 0))
    name = table_name(owner_name, offset)
    ordinal = structure_slot(til, name, conflict="The vtable name is occupied. Use vtable_edit for a defined table.")
    if Bindings.read(name, ordinal).slots is not None or ordinal is not None and table_address(ordinal) is not None:
        raise SelectionError("vtable_binding_conflict", "The destination already has vtable bindings.", name=name)

    ptr = unknown_slot()
    width = ptr.get_size()
    field = _owner_field(owner, offset, width)
    if field is not None:
        # Check geometry, protected members and name collisions before publishing the table.
        prepare_structure(owner_name, owner_ordinal, owner, {"cppobj": True, "fields": [{**field, "type": ptr}]})
    ea = None
    if "address" in args:
        ea = context.addresses.resolve_coordinate(args["address"])
        check_address(ordinal, ea)
        entries, stop = scan_table(ea, width)
        layout = scanned_layout(entries, width)
    else:
        layout = _declared_layout(args["declaration"], width)
    count = len(layout)
    layout.set_vftable(True)
    value = ti.tinfo_t()
    if not value.create_udt(layout, ti.BTF_STRUCT):
        raise SelectionError("invalid_layout", "IDA could not build the vtable definition.")
    check_slots(read_udt_fields(value), value.get_size(), width)
    with TableWrite(context, name=name, object=owner_name, offset=offset, slot_count=count) as write:
        result = write.definition(TypeChange(name, "struct", value, ordinal, ["definition"]), "definition")
        ordinal = result["ordinal"]
        write.result["ordinal"] = ordinal
        _, table = read_local_type_entry(til, name)
        before = Bindings.read(name, ordinal)
        if before.slots is not None or table_address(ordinal) is not None:
            raise SelectionError("vtable_binding_conflict", "The allocated ordinal already contains bindings.")
        if field is not None:
            args = {"cppobj": True, "fields": [{**field, "type": pointer_to(table)}]}
            write.definition(prepare_structure(owner_name, owner_ordinal, owner, args), "vptr")
        actual = effective_table(owner, offset)
        if actual is None or actual.get_ordinal() != ordinal:
            raise SelectionError("vptr_unconfirmed", "IDA did not select the new table at the requested object offset.")
        if ea is not None:
            write.bind_address(ordinal, ea, context.addresses)
            write.bindings(before, [target - context.addresses.base for target, _ in entries], width=width)
            write.result["scan_stop"] = stop
    return ok(write.result)


TOOL = Editor("vtable_create", "Create an object's local vtable at byte offset (default 0). Supply exactly one "
              "source: the address of its first method cell, or a struct declaration with pointer slots.",
              VTABLE_CREATE, step=vtable_create)
