"""Create a structure template or publish a single enum, union or typedef declaration."""

import re

from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.declarations import definition_tokens, parse_declaration
from ida_mcp_extended.idb.local_types import local_type_kind, read_local_type_entry, read_local_type_ordinal, read_udt_fields
from ida_mcp_extended.idb.type_definitions import (
    TypeChange, alignment_code, assemble_layout, destination_slot, publish, structure_slot,
)
from ida_mcp_extended.idb.type_templates import template_fields, template_width
from ida_mcp_extended.outcome import Outcome
from ida_mcp_extended.tools.contracts.types import TYPE_CREATE
from ida_mcp_extended.tools.edits import EditContext
from ida_mcp_extended.tools.registry import Editor


def type_create(context: EditContext, args: dict) -> Outcome:
    import ida_typeinf as ti

    til = ti.get_idati()
    kind = args["kind"]
    if kind == "struct":
        name = args["name"]
        if name.endswith("_vtbl"):
            raise SelectionError("invalid_target", "Use vtable_create for a vtable structure.", name=name)
        ordinal = structure_slot(til, name, conflict="This Local Types name is already in use.")
        value = _structure_template(til, args)
        change = TypeChange(name, kind, value, ordinal, ["definition"], alignment=int(args["alignment"]))
        return publish(change, context.undo, observation=context.observation)

    name, value = _declaration(kind, args["declaration"])
    ordinal = destination_slot(til, name)
    if ordinal is not None:
        _, _, original = read_local_type_ordinal(til, ordinal)
        old_kind = local_type_kind(original)
        if not args.get("replace") or old_kind == "struct":
            raise SelectionError("type_conflict", "This Local Types name is occupied.", name=name,
                                 ordinal=ordinal, kind=old_kind)
        if value.is_typeref() and value.get_ordinal() == ordinal:
            raise SelectionError("invalid_declaration", "A replacement typedef cannot point to its own slot.",
                                 name=name, ordinal=ordinal)
    return publish(TypeChange(name, kind, value, ordinal, ["definition"]), context.undo,
                   observation=context.observation)


def _structure_template(til, args):
    import ida_typeinf as ti

    size = int(args["size"])
    alignment = int(args["alignment"])
    width = template_width(args)
    sda = alignment_code(alignment)
    parents = args.get("parents", [])
    cpp = args.get("cppobj", bool(parents))
    if parents and not cpp:
        raise SelectionError("invalid_layout", "Base classes require cppobj.")
    bases = []
    if parents:
        layout = ti.udt_type_data_t()
        layout.taudt_bits |= ti.TAUDT_CPPOBJ
        for index, name in enumerate(parents):
            _, parent = read_local_type_entry(til, name)
            if local_type_kind(parent) != "struct" or parent.is_forward_decl():
                raise SelectionError("invalid_parent", "A base must be a defined local structure.", parent=name)
            member = ti.udm_t(f"baseclass_{index}", parent, 0)
            member.set_baseclass()
            layout.push_back(member)
        base_layout = ti.tinfo_t()
        if not base_layout.create_udt(layout, ti.BTF_STRUCT):
            raise SelectionError("invalid_layout", "IDA could not lay out the base classes.")
        bases = [ti.udm_t(m) for m in read_udt_fields(base_layout)]
        if len(bases) != len(parents) or any(not m.is_baseclass() or m.type.get_type_name() != name
                                            for m, name in zip(bases, parents)):
            raise SelectionError("invalid_layout", "IDA did not confirm the requested base classes in order.")

    members = []
    cursor = 0
    for member in bases:
        start = member.offset // 8
        end = (member.offset + member.size) // 8
        if member.offset % 8 or member.size % 8 or not cursor <= start <= end <= size:
            raise SelectionError("invalid_layout", "The base classes do not fit the requested template.", size=size)
        members.extend(template_fields(cursor, start, width))
        members.append(member)
        cursor = end
    members.extend(template_fields(cursor, size, width))
    layout = ti.udt_type_data_t()
    layout.set_fixed()
    layout.total_size = size
    layout.sda = sda
    if cpp:
        layout.taudt_bits |= ti.TAUDT_CPPOBJ
    return assemble_layout(layout, members, size=size, alignment=alignment)


def _declaration(kind, source):
    import ida_typeinf as ti

    source, tokens = definition_tokens(source)

    alias = tokens[0] == "typedef"
    if kind == "typedef":
        if not alias or "{" in tokens:
            raise SelectionError("invalid_declaration", "Provide a typedef for an existing type or a C type expression.")
        text = source[len("typedef"):].strip()
        flags = ti.PT_VAR
    else:
        body = tokens[1:] if alias else tokens
        if not body or body[0] != kind or "{" not in body or "}" not in body:
            raise SelectionError("invalid_declaration", f"Provide one named {kind} definition.")
        # Local Types entries other than the requested one are outside this operation.
        first = body.index("{")
        last = len(body) - 1 - body[::-1].index("}")
        inner = body[first + 1:last]
        if re.search(r"\b(?:struct|class|union|enum)\s+[\w:]+[^;{}]*\{", " ".join(inner)):
            raise SelectionError("invalid_declaration", "Nested named definitions require their own type_create.")
        if alias:
            # PT_VAR may import an unnamed auxiliary UDT for this spelling. Parse
            # the equivalent named definition to keep exactly one Local Types entry.
            if len(body[last + 1:]) != 1 or not body[-1].isidentifier():
                raise SelectionError("invalid_declaration", "Use one enum or union name after the closing brace.")
            name = body[-1]
            head = body[1:first]
            if head not in ([], [name]):
                raise SelectionError("invalid_declaration", "Declare the tag and any additional typedef separately.")
            text = f"{kind} {name} " + source[source.index("{"):source.rindex("}") + 1]
        else:
            if last != len(body) - 1:
                raise SelectionError("invalid_declaration", "The definition ends at its closing brace.")
            text = source
        flags = ti.PT_TYP

    name, value = parse_declaration(text, flags)
    if not name or (kind == "enum" and not value.is_enum()) or (kind == "union" and not value.is_union()):
        raise SelectionError("invalid_declaration", f"IDA did not parse a named {kind}.")
    if kind != "typedef" and not re.search(r"(?<![\w:])" + re.escape(name) + r"(?!\w|::)", text.partition("{")[0]):
        raise SelectionError("invalid_declaration", "IDA returned a different name from the outer definition.")
    if kind != "typedef" and (value.is_typeref() or value.is_forward_decl()):
        raise SelectionError("invalid_declaration", f"Provide the definition of the new {kind}.")
    if kind != "typedef" and value.get_size() == ti.BADSIZE:
        raise SelectionError("invalid_declaration", "IDA could not resolve the complete definition. "
                             "Declare its member types separately.", name=name)
    return name, value


TOOL = Editor(
    "type_create",
    "For kind=struct provide name, size and alignment. Use type_edit.fields for known members and leave "
    "unknown parts as template fields. Only enum, union and typedef take a declaration. "
    "A forward-declared struct is completed on its existing ordinal. Defined structs require type_edit. "
    "parents are ordered local base classes. replace updates an existing enum, union or typedef on the same ordinal.",
    TYPE_CREATE, step=type_create,
)
