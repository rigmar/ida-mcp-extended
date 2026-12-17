"""Build Local Types definitions off-slot, then publish and verify the numbered entry."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from ida_mcp_extended.idb import EditUndo, SelectionError
from ida_mcp_extended.idb.declarations import same_c_type
from ida_mcp_extended.idb.local_types import local_type_kind, named_local_ordinal, read_local_type_ordinal, read_udt_fields
from ida_mcp_extended.idb.type_receipts import capture_definitions, compare_definitions
from ida_mcp_extended.outcome import Outcome, error, ok

if TYPE_CHECKING:
    import ida_typeinf


def destination_slot(til, name: str) -> int | None:
    import ida_name
    import ida_typeinf

    if not ida_name.is_valid_typename(name):
        raise SelectionError("invalid_type_name", "IDA does not accept this type name.", name=name)
    occupied = named_local_ordinal(til, name)
    if occupied is None and ida_typeinf.get_named_type64(til, name, ida_typeinf.NTF_TYPE) is not None:
        raise SelectionError("type_conflict", "This name belongs to a base type library and has no local slot.",
                             name=name, source_library="base")
    return occupied


def require_free_name(til, name: str, *, owner: int | None = None) -> None:
    occupied = destination_slot(til, name)
    if occupied is not None and occupied != owner:
        raise SelectionError("type_conflict", "This Local Types name is already in use.", name=name, ordinal=occupied)


def structure_slot(til, name: str, *, conflict: str) -> int | None:
    """Only a forward declaration of the structure itself can be completed in place."""
    ordinal = destination_slot(til, name)
    if ordinal is not None:
        _, _, existing = read_local_type_ordinal(til, ordinal)
        if local_type_kind(existing) != "struct" or not existing.is_forward_decl():
            raise SelectionError("type_conflict", conflict, name=name, ordinal=ordinal)
    return ordinal


@dataclass
class TypeChange:
    name: str
    kind: str
    value: ida_typeinf.tinfo_t
    ordinal: int | None
    changed: list[str]
    fields: list[dict] | None = None
    alignment: int | None = None
    affected_ranges: list[dict] | None = None


def _identity(name, ordinal, tif) -> dict:
    import ida_typeinf

    size = tif.get_size()
    result = {"name": name, "ordinal": ordinal, "kind": local_type_kind(tif),
              "size_bytes": size if 0 <= size < ida_typeinf.BADSIZE else None}
    if result["kind"] == "struct":
        result["alignment"] = tif.get_alignment()
    return result


def _encoded(raw):
    return raw[0], raw[1] or None, raw[3] or None


def _comment(tif):
    text = tif.get_type_cmt() or None
    return text, bool(text and tif.get_type_rptcmt() is None)


def copy_structure_metadata(source, candidate, comment: str | None = None):
    import ida_typeinf as ti

    attrs = ti.type_attrs_t()
    if source.get_attrs(attrs) and len(attrs) and not candidate.set_attrs(attrs):
        raise SelectionError("invalid_layout", "IDA could not preserve the structure's attributes.")
    previous, regular = _comment(source)
    text = previous if comment is None else comment
    if text and candidate.set_type_cmt(text, regular) != ti.TERR_OK:
        raise SelectionError("invalid_comment", "IDA could not set the type comment.")


def publish(change: TypeChange, undo: EditUndo, *, observation=None) -> Outcome:
    import ida_typeinf as ti

    til = ti.get_idati()
    ordinal = change.ordinal
    previous = None
    old_name = None
    original = None
    if ordinal is not None:
        previous = ti.get_numbered_type(til, ordinal)
        if previous is None:
            raise SelectionError("type_not_found", "The requested Local Types slot disappeared.", ordinal=ordinal)
        old_name, _, original = read_local_type_ordinal(til, ordinal)
        if not change.changed:
            return ok({**_identity(old_name, ordinal, original), "changed": []})
        if change.kind == "struct" and original.is_forward_decl():
            copy_structure_metadata(original, change.value)

    # The setter can turn its argument into a reference to the published slot.
    # Capture the intended definition before calling it.
    rename_only = change.changed == ["name"] and previous is not None
    expected = _encoded(previous) if rename_only else change.value.serialize()
    if not expected:
        raise SelectionError("invalid_type", "IDA could not serialize the requested type.")
    expected_comment = _comment(change.value)
    expected_size = change.value.get_size()
    if (previous is not None and old_name == change.name and _encoded(previous) == expected
            and _comment(original) == expected_comment and local_type_kind(original) == change.kind):
        return ok({**_identity(old_name, ordinal, original), "changed": []})
    if observation is not None:
        old = capture_definitions(til, (old_name, ordinal, original), change)
    failure = None
    try:
        undo.before_write(f"{'Create' if ordinal is None else 'Edit'} local type {change.name}")
    except Exception as exc:
        return error("type_write_failed", str(exc) or "Could not prepare Undo.", name=change.name, changed=[])
    try:
        if rename_only:
            code = original.rename_type(change.name)
        elif ordinal is None:
            code = change.value.set_named_type(til, change.name, ti.NTF_TYPE | ti.NTF_NOBASE)
        else:
            code = change.value.set_numbered_type(til, ordinal, ti.NTF_TYPE | ti.NTF_REPLACE, change.name)
        if code != ti.TERR_OK:
            failure = ti.tinfo_errstr(code)
    except Exception as exc:
        failure = str(exc) or "The Local Types write raised an exception."

    try:
        if ordinal is None:
            ordinal = named_local_ordinal(til, change.name)
            if ordinal is None:
                return error("type_write_failed", failure or "IDA did not create the type.",
                             name=change.name, changed=[])
        name, resolved, stored = read_local_type_ordinal(til, ordinal)
        actual = _identity(name, resolved, stored)
        raw = ti.get_numbered_type(til, ordinal)
        if raw is None:
            raise RuntimeError("The numbered definition is unreadable.")
        modified = previous != raw or old_name != actual["name"]
        if observation is not None and modified:
            compare_definitions(observation, til, old, name, resolved, stored)
        if "cppobj" in change.changed or "vftable" in change.changed:
            layout = read_udt_fields(stored)
            if "cppobj" in change.changed:
                actual["cppobj"] = layout.is_cppobj()
            if "vftable" in change.changed:
                actual["vftable"] = layout.is_vftable()
        if "comment" in change.changed:
            actual["comment"] = stored.get_type_cmt() or ""
        confirmed = (_encoded(raw) == expected and _comment(stored) == expected_comment
                     and name == change.name and resolved == ordinal
                     and actual["kind"] == change.kind
                     and stored.get_size() == expected_size
                     and (change.alignment is None or actual["alignment"] == change.alignment))
    except Exception as exc:
        if observation is not None:
            observation["unverified"] = True
        reason = "Could not read the edited Local Types slot: " + str(exc)
        return error("type_write_unconfirmed", f"{failure}. {reason}" if failure else reason, ordinal=ordinal)

    changed = change.changed if confirmed else ["definition"]
    result = {**actual, "changed": changed if modified else []}
    if change.fields and confirmed:
        result["fields"] = change.fields
    if change.affected_ranges and confirmed:
        result["affected_ranges"] = change.affected_ranges
    if failure or not confirmed:
        return error("type_write_failed" if failure else "type_write_unconfirmed",
                     failure or "The stored definition differs from the requested one.", **result)
    return ok(result)


def alignment_code(alignment):
    if alignment < 1 or alignment > 16384 or alignment & (alignment - 1):
        raise SelectionError("invalid_alignment", "Use a power-of-two alignment from 1 to 16384 bytes.")
    return alignment.bit_length()


def assemble_layout(layout, members, *, size, alignment):
    """Build off-slot. IDA consumes layout; verify its effective geometry before publishing."""
    import ida_typeinf as ti

    fixed = layout.is_fixed()
    wanted_flags = layout.taudt_bits
    wanted_pack = layout.pack

    def build():
        # create_udt consumes the vector. Keep the requested offsets available
        # if the natural layout needs explicit SDK padding inside an ABI hole.
        data = ti.udt_type_data_t()
        data.taudt_bits, data.pack, data.sda = wanted_flags, wanted_pack, layout.sda
        data.total_size, data.unpadded_size, data.effalign = size, layout.unpadded_size, layout.effalign
        for member in members:
            data.push_back(member)
        candidate = ti.tinfo_t()
        if not candidate.create_udt(data, ti.BTF_STRUCT):
            raise SelectionError("invalid_layout", "IDA could not represent the requested structure.")
        return candidate

    candidate = build()
    actual = read_udt_fields(candidate)
    if not fixed and (len(actual) != len(members) or any(m.offset != n.offset for m, n in zip(actual, members))):
        candidate = build()
        if not candidate.calc_udt_aligns(ti.SUDT_GAPS):
            raise SelectionError("invalid_layout", "IDA could not place the members at the specified offsets.")
        actual = read_udt_fields(candidate)
    if actual.taudt_bits != wanted_flags or actual.pack != wanted_pack:
        raise SelectionError("invalid_layout", "IDA changed the requested structure flags or packing.")
    # A detached UDT can report natural alignment even with an explicit sda.
    # Check the declaration here and effective alignment on the published slot.
    expected = 1 << (actual.sda - 1) if actual.sda else candidate.get_alignment()
    if candidate.get_size() != size or (alignment is not None and (size % alignment or expected != alignment)):
        raise SelectionError("invalid_layout", "IDA produced a different size or alignment.",
                             size=candidate.get_size(), alignment=expected)
    explicit_gaps = {member.offset for member in members if member.is_gap()}
    observed_members = [m for m in actual if not m.is_gap() or m.offset in explicit_gaps]
    if len(observed_members) != len(members) or any(
        observed.offset != wanted.offset or observed.size != wanted.size or observed.name != wanted.name
        or observed.tafld_bits != wanted.tafld_bits or observed.cmt != wanted.cmt
        or not same_c_type(observed.type, wanted.type)
        for observed, wanted in zip(observed_members, members)
    ):
        raise SelectionError("invalid_layout", "IDA did not preserve the requested member layout.")
    return candidate
