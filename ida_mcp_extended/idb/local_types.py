"""Select Local Types slots, read their members and find references to them in the IDB."""

from collections.abc import Callable, Iterator
import re
from typing import TYPE_CHECKING

from ida_mcp_extended.idb import SelectionError

if TYPE_CHECKING:
    from ida_typeinf import til_t, tinfo_t, udm_t, udt_type_data_t


LOCAL_NAME_INVALID_CHARACTERS = r"[\u0000\uD800-\uDFFF]"
MAX_LOCAL_TYPE_ORDINAL = 0xFFFFFFFE
LOCAL_TYPE_KINDS = ("struct", "union", "enum", "typedef")


def _read_numbered_type(til: "til_t", ordinal: int) -> "tinfo_t | None":
    import ida_typeinf

    tif = ida_typeinf.tinfo_t()
    return tif if tif.get_numbered_type(til, ordinal, ida_typeinf.BTF_TYPEDEF, False) else None


def named_local_ordinal(til: "til_t", name: str) -> int | None:
    import ida_typeinf

    if ida_typeinf.get_named_type64(til, name, ida_typeinf.NTF_TYPE | ida_typeinf.NTF_NOBASE) is None:
        return None
    ordinal = ida_typeinf.get_type_ordinal(til, name)
    if (ordinal <= 0 or ida_typeinf.get_alias_target(til, ordinal) != ordinal
            or ida_typeinf.get_numbered_type_name(til, ordinal) != name):
        raise SelectionError("target_unavailable", "IDA did not confirm the exact Local Types slot.", type=name)
    return ordinal


def read_local_type_entry(til: "til_t", type_name: str, **selection: str) -> "tuple[int, tinfo_t]":
    """Select the exact own slot, independently of the resolved kind or library of its target."""
    ordinal = named_local_ordinal(til, type_name)
    if ordinal is None:
        raise SelectionError("type_not_found", "No Local Types entry has the exact name.", type=type_name, **selection)
    tif = _read_numbered_type(til, ordinal)
    if tif is None:
        raise SelectionError("target_unavailable", "IDA could not read the selected Local Types entry.",
                             type=type_name, **selection)
    return ordinal, tif


def _ordinal_limit(til: "til_t") -> int:
    import ida_typeinf

    limit = ida_typeinf.get_ordinal_limit(til)
    if not 0 <= limit <= MAX_LOCAL_TYPE_ORDINAL:
        raise RuntimeError("IDA did not provide a valid Local Types ordinal limit.")
    return limit


def read_local_type_ordinal(til: "til_t", ordinal: int) -> "tuple[str, int, tinfo_t]":
    """Resolve an existing Local Types slot, including a confirmed ordinal redirect."""
    import ida_typeinf

    limit = _ordinal_limit(til)
    target = ida_typeinf.get_alias_target(til, ordinal) if 0 < ordinal < limit else 0
    # tinfo_t.get_numbered_type(resolve=False) can manufacture a reference to a deleted slot.
    if not 0 < target < limit or ida_typeinf.get_numbered_type(til, target) is None:
        raise SelectionError("type_not_found", "No Local Types entry exists at the requested ordinal.",
                             ordinal=ordinal)
    tif = _read_numbered_type(til, target)
    if tif is None:
        raise SelectionError("target_unavailable", "IDA could not read the selected Local Types entry.",
                             ordinal=ordinal, resolved_ordinal=target)
    return ida_typeinf.get_numbered_type_name(til, target) or "", target, tif


def select_local_type(til: "til_t", arguments: dict) -> "tuple[str, int, tinfo_t]":
    if "ordinal" in arguments:
        return read_local_type_ordinal(til, int(arguments["ordinal"]))
    name = arguments["name"]
    ordinal, tif = read_local_type_entry(til, name)
    return name, ordinal, tif


def _resolve_local_type(til: "til_t", type_name: str, **selection: str) -> "tinfo_t":
    _, tif = read_local_type_entry(til, type_name, **selection)
    if tif.is_from_subtil() or tif.get_type_name() != type_name:
        raise SelectionError("target_unavailable", "IDA could not read the selected Local Types entry.",
                             type=type_name, **selection)
    return tif


def _definition_owner(til: "til_t", type_name: str, owner: "tinfo_t", **selection: str) -> "tuple[str, tinfo_t]":
    details = {"type": type_name, **selection}

    owner_name = type_name
    if owner.is_typedef():
        if owner.get_realtype() and not (owner.is_udt() or owner.is_forward_decl()):
            raise SelectionError("invalid_target", "The typedef does not name a structure or union.", **details)
        final_name, final_ordinal = owner.get_final_type_name(), owner.get_final_ordinal()
        # A typedef has its own slot. Accept only a separately confirmed local definition.
        if (not final_name or final_name == type_name or not final_ordinal
                or named_local_ordinal(til, final_name) != final_ordinal):
            raise SelectionError("target_unavailable", "IDA did not confirm a local owner for the typedef.", **details)
        owner_name = final_name
        details["owner_type"] = owner_name
        owner = _read_numbered_type(til, final_ordinal)
        if (owner is None or owner.is_from_subtil() or owner.is_typedef()
                or owner.get_type_name() != owner_name):
            raise SelectionError("target_unavailable", "IDA did not confirm the typedef's Local Types owner.", **details)

    if owner.is_forward_decl():
        raise SelectionError("target_unavailable", "The local type is a forward declaration.", **details)
    if not owner.is_udt():
        raise SelectionError("invalid_target", "The selected local type must be a structure or union.", **details)
    return owner_name, owner


def read_udt_fields(owner: "tinfo_t", **details: str) -> "udt_type_data_t":
    import ida_typeinf

    fields = ida_typeinf.udt_type_data_t()
    if not owner.get_udt_details(fields):
        raise SelectionError("target_unavailable", "IDA could not read the local member layout.", **details)
    return fields


def local_member_id(owner: "tinfo_t", index: int) -> int | None:
    import ida_idaapi

    mid = owner.get_udm_tid(index)
    return mid if 0 <= mid < ida_idaapi.BADADDR else None


def _member_endpoint(owner_name: str, member: "udm_t", mid: int) -> dict:
    return {"type": owner_name, "field": member.name, "bit_offset": member.offset, "mid": hex(mid)}


def read_local_reference_targets(
    type_name: str, field_name: str | None, *, include_type: bool,
) -> tuple[dict[int, dict], int | None]:
    """Resolve member targets and, when requested, the selected type's own ID."""
    import ida_typeinf

    selection = {} if field_name is None else {"field": field_name}
    til = ida_typeinf.get_idati()
    selected = _resolve_local_type(til, type_name, **selection)
    tid = _local_type_id(selected, type_name) if include_type else None
    if field_name is None and (selected.is_forward_decl() or not selected.is_udt()):
        return {}, tid

    owner_name, owner = _definition_owner(til, type_name, selected, **selection)
    fields = read_udt_fields(owner, type=type_name, **selection)
    if field_name is None:
        indices = range(len(fields))
    else:
        details = {"type": type_name, **selection}
        if owner_name != type_name:
            details["owner_type"] = owner_name
        indices = [index for index, member in enumerate(fields) if member.name == field_name]
        if not indices:
            raise SelectionError("field_not_found", "No direct member has the exact name.", **details)
        if len(indices) != 1:
            raise SelectionError("target_unavailable", "The exact member name is ambiguous in this type.", **details)

    targets = {}
    for index in indices:
        member = fields[index]
        mid = local_member_id(owner, index)
        if mid is None and field_name is None and member.is_gap():
            continue
        if mid is None or mid in targets:
            details = {"type": type_name, "field": member.name, "member_index": index}
            if owner_name != type_name:
                details["owner_type"] = owner_name
            raise SelectionError("target_unavailable", "IDA did not provide a distinct existing member ID.", **details)
        targets[mid] = _member_endpoint(owner_name, member, mid)
    return targets, tid


def _local_type_id(tif: "tinfo_t", type_name: str) -> int:
    import ida_idaapi

    tid = tif.get_tid()
    if not 0 <= tid < ida_idaapi.BADADDR:
        raise SelectionError("target_unavailable", "IDA did not provide an existing type ID.", type=type_name)
    return tid


def describe_type_use_source(tid: int) -> dict:
    """Identify a source supplied by the native XREF_TID cursor."""
    import ida_typeinf

    owner = ida_typeinf.tinfo_t()
    member = ida_typeinf.udm_t()
    index = owner.get_udm_by_tid(member, tid)
    if not owner.empty() and (name := owner.get_type_name()):
        # A whole type can populate the owner without returning a member index.
        if index < 0 and owner.get_tid() == tid:
            return {"type": name, "tid": hex(tid)}
        if index >= 0 and local_member_id(owner, index) == tid:
            return _member_endpoint(name, member, tid)
    return {"tid": hex(tid), "reason": "IDA did not confirm the source type or member name."}


def local_ordinals(til, tif, names: dict) -> set[int]:
    """Include the named reference and the resolved Local Types slot."""
    if not tif.is_typeref() or tif.is_from_subtil():
        return set()
    ordinal = tif.get_ordinal()
    if not ordinal and (name := tif.get_type_name()):
        if name not in names:
            names[name] = named_local_ordinal(til, name)
        ordinal = names[name]
    return {n for n in (ordinal, tif.get_final_ordinal()) if n}


def enclosing_ordinals(til, ordinal: int) -> set[int]:
    """Collect containing definitions before a size change can erase an embedding."""
    from collections import defaultdict

    parents = defaultdict(set)
    names = {}
    for _, number, owner in _iter_local_type_definitions(til):
        if owner.is_typedef() or owner.is_forward_decl() or not owner.is_udt():
            continue
        layout = read_udt_fields(owner)
        for field in layout:
            typ = field.type
            while typ is not None:
                for child in local_ordinals(til, typ, names):
                    parents[child].add(number)
                if not typ.is_array():
                    break
                typ = typ.get_ptrarr_object()
    reached = {ordinal}
    pending = [ordinal]
    while pending:
        for parent in parents.get(pending.pop(), ()):
            if parent not in reached:
                reached.add(parent)
                pending.append(parent)
    reached.remove(ordinal)
    return reached


def signature_types(tif: "tinfo_t") -> list["tinfo_t"] | None:
    """Copy the return and argument types before releasing the details vector."""
    import ida_typeinf

    signature = ida_typeinf.func_type_data_t()
    if not tif.get_func_details(signature, ida_typeinf.GTD_NO_ARGLOCS):
        return None
    result = [ida_typeinf.tinfo_t(signature.rettype)]
    result.extend(ida_typeinf.tinfo_t(argument.type) for argument in signature)
    return result


def _uses_declared_type(til: "til_t", declared: "tinfo_t", tid: int) -> bool:
    pending = [declared]
    visited = set()
    while pending:
        tif = pending.pop()
        if tif.is_typeref():
            if tif.is_from_subtil():
                continue
            if tif.get_tid() == tid:
                return True
            if name := tif.get_type_name():
                if name in visited:
                    continue
                visited.add(name)
            if next_name := tif.get_next_type_name():
                if next_name not in visited:
                    ordinal = named_local_ordinal(til, next_name)
                    if ordinal is not None:
                        next_type = _read_numbered_type(til, ordinal)
                        if next_type is not None:
                            pending.append(next_type)
                continue

        # Inspect the declaration's wrappers without opening the layout of a nested UDT.
        if tif.is_ptr() or tif.is_array():
            pending.append(tif.get_ptrarr_object())
        elif tif.is_func():
            pending.extend(signature_types(tif) or ())
    return False


def iter_declared_type_uses(tid: int) -> Iterator[tuple[int | None, dict, str | None]]:
    """Find declarations in the current TIL that reference the exact target TID."""
    import ida_idaapi
    import ida_typeinf

    til = ida_typeinf.get_idati()
    for name, _, owner in _iter_local_type_definitions(til):
        if owner.is_typedef():
            source_tid = owner.get_tid()
            if source_tid != tid and _uses_declared_type(til, owner, tid):
                existing_tid = source_tid if 0 <= source_tid < ida_idaapi.BADADDR else None
                source = {"type": name}
                if existing_tid is not None:
                    source["tid"] = hex(existing_tid)
                flags = ida_typeinf.PRTYPE_TYPE | ida_typeinf.PRTYPE_DEF | ida_typeinf.PRTYPE_SEMI
                declaration = ida_typeinf.print_tinfo("", 0, 0, flags, owner, name, "")
                yield existing_tid, source, declaration or None
        elif owner.is_udt() and not owner.is_forward_decl():
            fields = ida_typeinf.udt_type_data_t()
            if not owner.get_udt_details(fields):
                raise SelectionError("source_unavailable", "IDA could not read a local member layout.", type=name)
            for index, member in enumerate(fields):
                if not member.is_gap() and _uses_declared_type(til, member.type, tid):
                    mid = local_member_id(owner, index)
                    if mid is not None:
                        source = _member_endpoint(name, member, mid)
                    else:
                        source = {"type": name, "field": member.name, "bit_offset": member.offset,
                                  "member_index": index}
                    yield mid, source, member.type.dstr()


def local_type_kind(tif: "tinfo_t") -> str:
    import ida_typeinf

    # Every numbered tinfo is a reference. Check whether the entry itself is a typedef
    # before asking the SDK for the kind of its resolved definition.
    if tif.is_typedef():
        return "typedef"

    code = tif.get_forward_type() or tif.get_realtype()
    if ida_typeinf.is_type_struct(code):
        return "struct"
    if ida_typeinf.is_type_union(code):
        return "union"
    if ida_typeinf.is_type_enum(code):
        return "enum"
    return "typedef"


def _iter_local_type_definitions(
    til: "til_t", name_matches: Callable[[str], bool] | None = None,
) -> "Iterator[tuple[str, int, tinfo_t]]":
    import ida_typeinf

    limit = _ordinal_limit(til)

    for ordinal in range(1, limit):
        name = ida_typeinf.get_numbered_type_name(til, ordinal)
        if name is None:
            continue
        target = ida_typeinf.get_alias_target(til, ordinal)
        if target == 0:
            raise RuntimeError(f"IDA could not determine the alias target of Local Types ordinal {ordinal}.")
        # An ordinal redirect can return the destination's name. It is not a second entry.
        if target != ordinal:
            continue
        if name_matches is not None and not name_matches(name):
            continue
        tif = _read_numbered_type(til, ordinal)
        if tif is None:
            raise RuntimeError(f"IDA could not read the Local Types entry at ordinal {ordinal}.")
        yield name, ordinal, tif


def iter_local_type_entries(*, name_matches: Callable[[str], bool] | None = None) -> Iterator[tuple[str, int, str]]:
    """Yield the SDK name, ordinal, and kind of each named local type."""
    import ida_typeinf

    for name, ordinal, tif in _iter_local_type_definitions(ida_typeinf.get_idati(), name_matches):
        yield name, ordinal, local_type_kind(tif)


def find_local_type_entry(name: str) -> tuple[str, int, str] | None:
    """Look up one exact name from the search tool's general string input."""
    import ida_typeinf

    # SDK names cannot contain these characters, but the search schema accepts them.
    if re.search(LOCAL_NAME_INVALID_CHARACTERS, name):
        return None
    try:
        ordinal, tif = read_local_type_entry(ida_typeinf.get_idati(), name)
    except SelectionError as exc:
        if exc.code == "type_not_found":
            return None
        raise
    return name, ordinal, local_type_kind(tif)
