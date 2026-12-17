"""Edit a local structure and keep its own vtable type names in sync."""

from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.local_types import local_type_kind, read_local_type_ordinal, read_udt_fields, select_local_type
from ida_mcp_extended.idb.structure_edits import prepare_structure
from ida_mcp_extended.idb.type_definitions import TypeChange, publish, require_free_name
from ida_mcp_extended.idb.vtables import (
    Bindings, TableWrite, check_slots, effective_table, pointer_offsets, table_address, table_name, unknown_slot,
)
from ida_mcp_extended.outcome import error, ok
from ida_mcp_extended.tools.contracts.types import TYPE_EDIT
from ida_mcp_extended.tools.registry import Editor


def type_edit(context, args):
    import ida_typeinf as ti

    til = ti.get_idati()
    name, ordinal, source = select_local_type(til, args)
    if local_type_kind(source) != "struct" or source.is_forward_decl():
        raise SelectionError("invalid_target", "Select a defined structure in Local Types.", name=name, ordinal=ordinal)
    new_name = args.get("new_name", name)
    if source.is_vftable():
        raise SelectionError("invalid_target", "Use vtable_edit for this table.", name=name, ordinal=ordinal)
    if name.endswith("_vtbl"):
        # Allow a pre-existing ordinary structure to leave the reserved namespace.
        if new_name == name or table_address(ordinal) is not None or Bindings.read(name, ordinal).slots is not None:
            raise SelectionError("invalid_target", "Use vtable_edit for this table.", name=name, ordinal=ordinal)
        try:
            check_slots(read_udt_fields(source), source.get_size(), unknown_slot().get_size())
        except SelectionError as exc:
            if exc.code != "invalid_layout":
                raise
        else:
            raise SelectionError("invalid_target", "Use vtable_edit for this table.", name=name, ordinal=ordinal)
    if new_name != name:
        if new_name.endswith("_vtbl"):
            raise SelectionError("invalid_target", "Names ending in _vtbl are reserved for vtable_create.")
        require_free_name(til, new_name, owner=ordinal)
    try:
        change = prepare_structure(name, ordinal, source, args)
    except SelectionError as exc:
        if exc.code != "field_conflict":
            raise
        confirmations = ", ".join(
            f"fields[{item['field_index']}].force=true" if "field_index" in item else "top-level force=true for size"
            for item in exc.details["conflicts"]
        )
        return error(exc.code, f"{exc} Review the losses before confirming with {confirmations}.", **exc.details)
    offsets = sorted(set(pointer_offsets(source))) if new_name != name else []
    if not offsets:
        return publish(change, context.undo, observation=context.observation)
    return _rename_class(context, name, source, change, offsets)


def _rename_class(context, name, source, change, offsets):
    import ida_typeinf as ti

    til = ti.get_idati()
    new_name, ordinal = change.name, change.ordinal
    expected, tables = {}, []
    for offset in offsets:
        # A new canonical name can override an inherited table even when we rename no table.
        new = table_name(new_name, offset)
        require_free_name(til, new)
        if Bindings.read(new, None).named is not None:
            raise SelectionError("vtable_binding_conflict", "The destination vtable name has legacy bindings.",
                                 name=new)
        table = effective_table(source, offset)
        if table is None:
            continue
        number = table.get_ordinal()
        expected[offset] = number
        old = table_name(name, offset)
        if table.get_type_name() == old:
            if not number or ti.get_type_ordinal(til, old) != number:
                raise SelectionError("target_unavailable", "Could not identify the local vtable to rename.", name=old)
            tables.append((offset, TypeChange(new, "struct", table, number, ["name"]), Bindings.read(old, number)))
    with TableWrite(context, name=name, ordinal=ordinal) as write:
        write.result.update(write.definition(TypeChange(new_name, "struct", source, ordinal, ["name"]), "name"))
        for offset, rename, bindings in tables:
            if bindings.named is not None:
                write.bindings(bindings, bindings.slots)
            write.definition(rename, "vtables")
            write.result.setdefault("renamed_vtables", []).append(
                {"offset": offset, "name": rename.name, "ordinal": rename.ordinal})
        # Verify the rename while all original vptrs still exist. A field edit can remove them.
        _, _, renamed = read_local_type_ordinal(til, ordinal)
        for offset, number in expected.items():
            actual = effective_table(renamed, offset)
            if actual is None or actual.get_ordinal() != number:
                raise SelectionError("vptr_unconfirmed", "IDA did not retain the selected table.", offset=offset)
        change.changed.remove("name")
        if change.changed:
            renamed_parts = list(write.result["changed"])
            stored = write.definition(change, "definition")
            write.result.update(stored, changed=renamed_parts + stored["changed"])
    return ok(write.result)


TOOL = Editor(
    "type_edit",
    "Edit a local structure by name or ordinal. Resize and edit fields together. Each fields item has "
    "a byte offset and one or more of name, type, vptr or comment. Only use reset=true to discard a field. "
    "bit selects an existing bitfield. Overlapping edits are rejected. After reviewing conflicts, use "
    "fields[i].force=true for edit i (zero-based) and top-level force=true only for shrinking the structure. "
    "Renaming a class also renames its own canonical vtable types.",
    TYPE_EDIT, step=type_edit,
)
