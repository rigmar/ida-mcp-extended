"""Plan point edits against the original members of one Local Types structure."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from dataclasses import dataclass
from typing import TYPE_CHECKING

from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.declarations import parse_object_type, same_c_type
from ida_mcp_extended.idb.local_types import read_udt_fields
from ida_mcp_extended.idb.ranges import gaps, merge_intervals
from ida_mcp_extended.idb.type_templates import protected_properties, template_fields, template_name, template_width
from ida_mcp_extended.idb.type_definitions import (
    TypeChange, alignment_code, assemble_layout, copy_structure_metadata,
)

if TYPE_CHECKING:
    import ida_typeinf


def prepare_structure(name, ordinal, source, args) -> TypeChange:
    import ida_typeinf as ti

    new_name = args.get("new_name", name)
    if set(args) <= {"session", "name", "ordinal", "new_name"}:
        changes = ["name"] if new_name != name else []
        return TypeChange(new_name, "struct", source, ordinal, changes)
    layout = read_udt_fields(source, type=name)
    old_size = source.get_size()
    size = int(args.get("size", old_size))
    old_alignment = source.get_alignment()
    alignment: int | None = int(args.get("alignment", old_alignment))
    sda = alignment_code(alignment)
    rows, ranges = [], []
    members = layout
    if args.get("fields") or size != old_size:
        fields = [ti.udm_t(member) for member in layout]
        # An empty UDT can have sizeof 1 but zero bytes of layout to preserve.
        extent = old_size if fields else layout.total_size
        members, rows, ranges = _edit_members(args, fields, extent, size, template_width(args))
    changes = []
    if rows:
        changes.append("fields")
    if size != old_size:
        changes.append("size")
        layout.total_size = size
    first_layout = len(layout) == 0 and len(members) > 0 and not layout.sda
    if "alignment" in args and (alignment != old_alignment or first_layout):
        changes.append("alignment")
        layout.sda = sda
    elif first_layout:
        alignment = None  # IDA derives the alignment from the first members.
    if "cppobj" in args and layout.is_cppobj() != args["cppobj"]:
        changes.append("cppobj")
        if args["cppobj"]:
            layout.taudt_bits |= ti.TAUDT_CPPOBJ
        else:
            layout.taudt_bits &= ~ti.TAUDT_CPPOBJ

    old_comment = source.get_type_cmt() or ""
    comment = args.get("comment", old_comment)
    if comment != old_comment:
        changes.append("comment")
    if new_name != name:
        changes.append("name")
    if not changes:
        return TypeChange(name, "struct", source, ordinal, [])

    candidate = rebuild_structure(source, layout, members, size, alignment, comment)
    if alignment is None:
        alignment = candidate.get_alignment()
        if alignment != old_alignment:
            changes.append("alignment")
    return TypeChange(new_name, "struct", candidate, ordinal, changes, rows, alignment, ranges)


def rebuild_structure(source, layout, members, size, alignment, comment):
    import ida_typeinf as ti

    candidate = assemble_layout(layout, members, size=size, alignment=alignment)
    methods = ti.udtmembervec_t()
    if source.get_methods(methods) and not candidate.set_methods(methods):
        raise SelectionError("invalid_layout", "IDA could not preserve the structure's methods.")
    copy_structure_metadata(source, candidate, comment)
    return candidate


def _describe(member):
    row = {"name": member.name, "type": member.type.dstr(), "offset": member.offset // 8}
    if member.is_bitfield() or member.offset % 8 or member.size % 8:
        row.update(bit=member.offset % 8, bit_width=member.size)
    else:
        row["size"] = member.size // 8
    if member.cmt:
        row["comment"] = member.cmt
    if member.is_vftable():
        row["vptr"] = True
    return row


class _Members:
    """Find all fields touching a bit range, including overlapping members and bitfields."""

    def __init__(self, members):
        self.items = members
        self.starts = [member.offset for member in members]
        self.high_water = []
        end = 0
        for member in members:
            end = max(end, member.offset + member.size)
            self.high_water.append(end)

    def within(self, start, end):
        first = bisect_right(self.high_water, start)
        last = bisect_left(self.starts, end)
        return [i for i in range(first, last)
                if self.items[i].offset + self.items[i].size > start and self.items[i].size > 0]


@dataclass
class _Patch:
    index: int
    start: int
    end: int
    original: int | None
    member: ida_typeinf.udm_t | None
    force: bool
    changed: bool

    def result_row(self, request: dict) -> dict:
        if self.member is None:
            return {"reset": True, "offset": self.start // 8, "size": (self.end - self.start) // 8}
        row = _describe(self.member)
        if "vptr" in request:
            row["vptr"] = self.member.is_vftable()
        if "comment" in request:
            row["comment"] = self.member.cmt
        return row


def _choose(members, offset, bit):
    start = offset * 8
    indices = members.within(start, start + 8)
    if bit is not None:
        start += int(bit)
        matches = [i for i in indices if members.items[i].is_bitfield() and members.starts[i] == start]
        if len(matches) != 1:
            raise SelectionError("field_not_found", "Select the exact start of a bitfield.", bit_offset=start)
        return start, matches[0]
    if len(indices) > 1:
        raise SelectionError("ambiguous_field", "Select a field by its exact byte and bit position.",
                             offset=offset, fields=[_describe(members.items[i]) for i in indices])
    if indices:
        index = indices[0]
        if members.items[index].is_bitfield():
            if members.starts[index] // 8 != offset:
                raise SelectionError("invalid_field_offset", "Select the starting byte of the bitfield.",
                                     field=_describe(members.items[index]))
            return members.starts[index], index
        if members.starts[index] == start:
            return start, index
    return start, None


def _field_type(source, original):
    import ida_typeinf as ti

    typ = source if isinstance(source, ti.tinfo_t) else parse_object_type(source)
    if typ is None:
        raise SelectionError("invalid_field_type", "Provide a fixed-size C object type.", type=source)
    if original is not None and original.is_bitfield():
        width = original.size
        value = ti.tinfo_t()
        if (not typ.is_integral() or typ.get_size() not in (1, 2, 4, 8) or width > typ.get_size() * 8
                or not value.create_bitfield(ti.bitfield_type_data_t(typ.get_size(), width, typ.is_unsigned()))):
            raise SelectionError("invalid_field_type", "Use an integer type that fits the existing bit width.")
        return value, width
    return typ, typ.get_size() * 8


def _patch(index, args, members, width):
    import ida_name
    import ida_typeinf as ti

    pos = args["offset"]
    offset = int(pos, 16) if isinstance(pos, str) else int(pos)
    start, selected = _choose(members, offset, args.get("bit"))
    old = members.items[selected] if selected is not None else None
    if old is not None and old.is_baseclass():
        raise SelectionError("base_member", "Edit inherited members on their defining base type.", field=_describe(old))
    if args.get("reset"):
        if old is None:
            raise SelectionError("field_not_found", "Reset an existing field at its starting offset.", offset=offset)
        end = ((start + old.size + 7) // 8) * 8
        standard_width = width if old.size >= width * 8 else 1
        changed = old.is_gap() or bool(protected_properties(old)) or old.size != standard_width * 8
        start = start // 8 * 8
        if old.is_bitfield():
            # A neighbouring bitfield can cross the byte boundary. Include the
            # complete storage that will become whole template bytes.
            while True:
                neighbours = members.within(start, end)
                low = min(members.starts[i] for i in neighbours) // 8 * 8
                high = max(members.starts[i] + members.items[i].size for i in neighbours)
                bounds = low, (high + 7) // 8 * 8
                if bounds == (start, end):
                    break
                start, end = bounds
        return _Patch(index, start, end, selected, None, args.get("force", False), changed)

    new = ti.udm_t(old) if old is not None and not old.is_gap() else ti.udm_t()
    if "type" in args:
        new.type, new.size = _field_type(args["type"], old)
    elif old is None or old.is_gap():
        raise SelectionError("field_type_required", "Set a type when placing a field in a gap or inside another field.",
                             offset=offset)
    new.offset = start
    new.name = args.get("name", new.name or template_name(offset))
    if "name" in args and (old is None or old.name != new.name):
        if ida_name.validate_name(new.name, ida_name.VNT_UDTMEM, ida_name.SN_CHECK) != new.name:
            raise SelectionError("invalid_field_name", "IDA does not accept this member name.", name=new.name)
    if "comment" in args:
        new.cmt = args["comment"]
    if "vptr" in args:
        new.set_vftable(args["vptr"])
    changed = (old is None or old.is_gap() or new.name != old.name or new.cmt != old.cmt
               or new.tafld_bits != old.tafld_bits or new.size != old.size or not same_c_type(new.type, old.type))
    return _Patch(index, start, start + new.size, selected, new, args.get("force", False), changed)


def _fill_remainders(members, intervals, width):
    """Fill just the vacated spans and new tail, keeping pre-existing gaps elsewhere."""
    ordered = sorted(members, key=lambda member: member.offset)
    if not intervals:
        return ordered
    used = _Members(ordered)
    for start, end in merge_intervals(intervals):
        occupied = ((used.starts[i], used.starts[i] + used.items[i].size) for i in used.within(start, end))
        for low, high in gaps(start, end, occupied):
            # Do not fill a byte still shared with a bitfield.
            first, stop = (low + 7) // 8, high // 8
            if first >= stop:
                continue
            # Finish a split template field in bytes, keeping the following slots in place.
            offset_in_slot = (first - start // 8) % width
            if offset_in_slot:
                boundary = min(stop, first + width - offset_in_slot)
                members.extend(template_fields(first, boundary, 1))
                first = boundary
            if first < stop:
                members.extend(template_fields(first, stop, width))
    return sorted(members, key=lambda member: member.offset)


def _plan_patches(requests, members, size, width):
    """Resolve every requested position against the original layout, before applying any edit."""
    edits = []
    for index, field in enumerate(requests):
        patch = _patch(index, field, members, width)
        if patch.end > size * 8 or patch.start >= size * 8:
            raise SelectionError("field_outside_structure", "The requested field exceeds the target structure size.",
                                 field_index=index, bit_offset=patch.start, bit_end=patch.end, size=size)
        edits.append(patch)
    ordered = sorted(edits, key=lambda patch: patch.start)
    for a, b in zip(ordered, ordered[1:]):
        if b.start < a.end:
            raise SelectionError("overlapping_edits", "Two requested field edits overlap.",
                                 field_indices=[a.index, b.index], bit_offset=b.start, bit_end=min(a.end, b.end))
    return edits


def _check_replacement_names(members, replacements):
    # A simultaneous rename can free a name used by another edit in this request.
    names = {member.name for member in replacements}
    seen = {}
    for member in members:
        if member.name not in names:
            continue
        if member.name in seen:
            raise SelectionError("field_name_conflict", "Another member has the same requested name.",
                                 name=member.name, bit_offsets=[seen[member.name], member.offset])
        seen[member.name] = member.offset


def _edit_members(args, fields, old_size, size, width):
    members = _Members(fields)
    edits = _plan_patches(args.get("fields", ()), members, size, width)
    removed = set()
    refill = []
    geometry = []
    replacements = []
    conflicts = []

    def remove(indices, forced, selector):
        protected = []
        for i in indices:
            old = members.items[i]
            if not forced and (reasons := protected_properties(old)):
                protected.append({**_describe(old), "protected": reasons})
            removed.add(i)
            refill.append((old.offset, min(size * 8, old.offset + old.size)))
        if protected:
            conflicts.append({**selector, "fields": protected})

    if size < old_size:
        geometry.append((size * 8, old_size * 8))
        cut = [i for i, m in enumerate(members.items) if m.offset + m.size > size * 8 or m.offset > size * 8]
        geometry.extend((members.starts[i], size * 8) for i in cut if members.starts[i] < size * 8)
        remove(cut, args.get("force", False), {"property": "size"})
    elif size > old_size:
        refill.append((old_size * 8, size * 8))
        geometry.append((old_size * 8, size * 8))

    rows = []
    for patch in edits:
        if not patch.changed:
            continue
        indices = members.within(patch.start, patch.end)
        for i in indices:
            if members.items[i].is_baseclass():
                raise SelectionError("base_member", "Edit inherited fields on their defining base type.",
                                     field=_describe(members.items[i]), field_index=patch.index)
        remove(indices, patch.force, {"field_index": patch.index})
        if (patch.member is None or patch.original is None or len(indices) != 1
                or members.items[patch.original].size != patch.end - patch.start):
            geometry.append((patch.start, patch.end))
            geometry.extend((members.starts[i], members.starts[i] + members.items[i].size) for i in indices)
        if patch.member is not None:
            replacements.append(patch.member)
        rows.append(patch.result_row(args["fields"][patch.index]))
    if conflicts:
        raise SelectionError("field_conflict", "These edits affect protected fields.", conflicts=conflicts)
    keep = [m for i, m in enumerate(members.items) if i not in removed]
    result = _fill_remainders([*keep, *replacements], refill, width)
    if replacements:
        _check_replacement_names(result, replacements)
    ranges = [{"bit_offset": start, "bit_end": end} for start, end in merge_intervals(geometry)]
    return result, rows, ranges
