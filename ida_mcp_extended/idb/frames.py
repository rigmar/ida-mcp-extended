"""Read and edit the physical frame of one function."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from ida_mcp_extended.idb import EditUndo
from ida_mcp_extended.idb.declarations import parse_object_type, same_c_type
from ida_mcp_extended.idb.receipts import record_change
from ida_mcp_extended.input_numbers import json_integer
from ida_mcp_extended.outcome import Outcome, error, ok
from ida_mcp_extended.transport.results import ResultRows

if TYPE_CHECKING:
    import ida_typeinf


_BITS_PER_BYTE = 8
MAX_FRAME_OFFSET = ((1 << 64) - 1) // _BITS_PER_BYTE


def read_function_frame(entry: int) -> ida_typeinf.tinfo_t | None:
    import ida_frame
    import ida_typeinf

    frame = ida_typeinf.tinfo_t()
    if ida_frame.get_func_frame_ea(frame, entry) and frame.is_frame() and frame.get_frame_func() == entry:
        return frame
    return None


def frame_member_at(frame: ida_typeinf.tinfo_t, offset: int) -> tuple[int, ida_typeinf.udm_t | None]:
    """Return a defined member containing the frame byte offset, never a gap."""
    if 0 <= offset <= MAX_FRAME_OFFSET:
        bit_offset = offset * _BITS_PER_BYTE
        index, member = frame.get_udm_by_offset(bit_offset)
        if (index >= 0 and member is not None and not member.is_gap()
                and member.offset <= bit_offset < member.offset + member.size):
            return index, member
    return -1, None


@dataclass
class FrameLayout:
    type: ida_typeinf.tinfo_t
    members: ida_typeinf.udt_type_data_t
    parts: dict[str, tuple[int, int]]


def read_frame_layout(entry: int) -> FrameLayout | None:
    import ida_frame
    import ida_range
    import ida_typeinf

    frame = read_function_frame(entry)
    if frame is None:
        return None
    data = ida_typeinf.udt_type_data_t()
    if not frame.get_udt_details(data):
        return None
    parts = {}
    for name, part in (
        ("locals", ida_frame.FPC_LVARS), ("saved_registers", ida_frame.FPC_SAVREGS),
        ("return_address", ida_frame.FPC_RETADDR), ("arguments", ida_frame.FPC_ARGS),
    ):
        bounds = ida_range.range_t()
        if not ida_frame.get_frame_part_ea(bounds, entry, part):
            return None
        start, end = bounds.start_ea, bounds.end_ea
        if not 0 <= start <= end <= MAX_FRAME_OFFSET:
            return None
        parts[name] = (start, end)
    return FrameLayout(frame, data, parts)


def member_byte_offset(member: ida_typeinf.udm_t) -> int | None:
    return member.offset // _BITS_PER_BYTE if member.offset % _BITS_PER_BYTE == 0 else None


def member_byte_size(member: ida_typeinf.udm_t) -> int | None:
    return member.size // _BITS_PER_BYTE if member.size % _BITS_PER_BYTE == 0 else None


def _intersects(member: ida_typeinf.udm_t, start: int, end: int) -> bool:
    return member.offset < end * _BITS_PER_BYTE and start * _BITS_PER_BYTE < member.offset + member.size


def _writable_span(entry: int, layout: FrameLayout, start: int, end: int) -> bool:
    import ida_frame
    import ida_idaapi

    if not 0 <= start < end <= min(ida_idaapi.BADADDR, MAX_FRAME_OFFSET):
        return False
    local_start, local_end = layout.parts["locals"]
    if local_start <= start and end <= local_end:
        return True
    for part in ("saved_registers", "return_address"):
        low, high = layout.parts[part]
        if low < high and start < high and low < end:
            return False
    # IDA may extend the argument area and knows which side the architecture uses.
    return ida_frame.is_funcarg_off_ea(entry, start) and ida_frame.is_funcarg_off_ea(entry, end - 1)


@dataclass
class FrameMemberEdit:
    member: ida_typeinf.udm_t | None = None
    changed: bool | None = False
    removed: bool = False
    failure: tuple[str, str] | None = None
    removed_member: ida_typeinf.udm_t | None = None


def _validate_destination(
    entry: int, layout: FrameLayout, original: ida_typeinf.udm_t | None, desired: ida_typeinf.udm_t,
    *, validate_name: bool,
) -> tuple[str, str] | None:
    import ida_name

    start, size = desired.offset // _BITS_PER_BYTE, desired.size // _BITS_PER_BYTE
    if not _writable_span(entry, layout, start, start + size):
        return "invalid_frame_range", "The member must fit in the frame's local or argument area."
    if validate_name and ida_name.validate_name(desired.name, ida_name.VNT_UDTMEM, ida_name.SN_CHECK) != desired.name:
        return "frame_name_rejected", "IDA does not accept this member name."
    for other in layout.members:
        if other.is_gap() or (original is not None and other.offset == original.offset):
            continue
        if _intersects(other, start, start + size):
            return "frame_overlap", "The requested range overlaps another member."
        if other.name == desired.name:
            return "frame_name_conflict", "Another member has the requested name."
    return None


def _same_member(left: ida_typeinf.udm_t, right: ida_typeinf.udm_t) -> bool:
    return (left.offset == right.offset and left.size == right.size and left.name == right.name
            and same_c_type(left.type, right.type))


def _write_frame_member(
    entry: int, frame: ida_typeinf.tinfo_t, index: int, original: ida_typeinf.udm_t | None,
    desired: ida_typeinf.udm_t | None,
) -> bool:
    import ida_frame
    import ida_typeinf

    if original is None:
        return ida_frame.add_frame_member_ea(
            entry, desired.name, desired.offset // _BITS_PER_BYTE, desired.type, None, ida_typeinf.ETF_NO_ARRAY,
        )

    start = original.offset // _BITS_PER_BYTE
    end = start + original.size // _BITS_PER_BYTE
    if desired is None:
        return ida_frame.delete_frame_members_ea(entry, start, end)

    if desired.offset != original.offset:
        # The owned copy carries the selected member's attributes into the new slot.
        if not ida_frame.delete_frame_members_ea(entry, start, end):
            return False
        fresh = read_function_frame(entry)
        return fresh is not None and fresh.add_udm(desired, ida_typeinf.ETF_NO_ARRAY) == ida_typeinf.TERR_OK

    if original.size != desired.size or not same_c_type(original.type, desired.type):
        if not ida_frame.set_frame_member_type_ea(entry, start, desired.type, None, ida_typeinf.ETF_NO_ARRAY):
            return False
        if desired.name != original.name:
            # Retyping can change UDT indices. Find the exact head again before renaming.
            frame = read_function_frame(entry)
            if frame is None:
                return False
            index, current = frame_member_at(frame, start)
            if current is None or member_byte_offset(current) != start:
                return False
    return desired.name == original.name or frame.rename_udm(index, desired.name, 0) == ida_typeinf.TERR_OK


def _observe_frame_edit(
    entry: int, offset: int, original: ida_typeinf.udm_t | None, desired: ida_typeinf.udm_t | None,
    accepted: bool, failure: tuple[str, str] | None,
) -> FrameMemberEdit:
    destination = desired.offset // _BITS_PER_BYTE if desired is not None else offset
    try:
        fresh = read_function_frame(entry)
        if fresh is None:
            return FrameMemberEdit(changed=None, failure=(
                "frame_unconfirmed", "IDA did not confirm the frame after editing.",
            ))
        _, previous = frame_member_at(fresh, offset)
        _, actual = frame_member_at(fresh, destination) if destination != offset else (-1, previous)
        removed = original is not None and (previous is None or member_byte_offset(previous) != offset)
        changed = removed or (actual is not None and (original is None or not _same_member(actual, original)))
        confirmed = removed if desired is None else (
            actual is not None and _same_member(actual, desired) and (destination == offset or removed)
        )
    except Exception as exc:
        return FrameMemberEdit(changed=None, failure=(
            "frame_unconfirmed", f"IDA could not read back the frame after editing. {exc}".rstrip(),
        ))
    if failure is None:
        if not accepted:
            failure = ("frame_edit_rejected", "IDA rejected the requested frame member edit.")
        elif not confirmed:
            failure = ("frame_edit_unconfirmed", "IDA did not confirm the requested frame member edit.")
    removed_member = original if removed and destination != offset and failure is not None else None
    return FrameMemberEdit(actual if actual is not None else previous, changed, removed, failure, removed_member)


def apply_frame_member_edit(
    entry: int, function_name: str, action: str, offset: int, requested_name: str | None,
    requested_type: ida_typeinf.tinfo_t | None, new_offset: int | None, undo: EditUndo,
    *, observation: dict | None = None,
) -> FrameMemberEdit:
    import ida_typeinf

    layout = read_frame_layout(entry)
    if layout is None:
        return FrameMemberEdit(failure=("frame_unavailable", "IDA could not confirm the function frame layout."))

    index, original = -1, None
    if action != "create":
        index, member = frame_member_at(layout.type, offset)
        if member is None:
            return FrameMemberEdit(failure=("frame_member_not_found", "No defined frame member contains this offset."))
        original = ida_typeinf.udm_t(member)
        if member_byte_offset(original) != offset:
            return FrameMemberEdit(original, failure=(
                "invalid_frame_offset", "Select the member by its exact starting offset.",
            ))
        size = member_byte_size(original)
        if (original.is_special_member() or size is None
                or not _writable_span(entry, layout, offset, offset + size)):
            return FrameMemberEdit(original, failure=(
                "protected_frame_member", "This member cannot be safely edited as a byte-aligned local or argument.",
            ))

    desired = None
    if action != "delete":
        desired = ida_typeinf.udm_t(original) if original is not None else ida_typeinf.udm_t()
        desired.offset = (offset if new_offset is None else new_offset) * _BITS_PER_BYTE
        if requested_name is not None:
            desired.name = requested_name
        if requested_type is not None:
            size = requested_type.get_size()
            if not 0 < size <= MAX_FRAME_OFFSET:
                return FrameMemberEdit(original, failure=("invalid_frame_type", "Provide a fixed-size object type."))
            bits = size * _BITS_PER_BYTE
            if original is None or original.size != bits or not same_c_type(original.type, requested_type):
                desired.type = requested_type
                desired.size = bits
        failure = _validate_destination(entry, layout, original, desired, validate_name=requested_name is not None)
        if failure is not None:
            return FrameMemberEdit(original, failure=failure)
        if original is not None and _same_member(original, desired):
            return FrameMemberEdit(original)

    accepted = False
    failure = None
    before = _member_row(original) if observation is not None and original is not None else None
    try:
        undo.before_write(f"{action.capitalize()} frame member in {function_name}")
        accepted = _write_frame_member(entry, layout.type, index, original, desired)
    except Exception as exc:
        failure = ("frame_edit_failed", str(exc) or "The frame edit could not be completed.")
    edit = _observe_frame_edit(entry, offset, original, desired, accepted, failure)
    if observation is not None and edit.changed:
        after = _member_row(edit.member) if edit.member is not None else None
        record_change(observation, "frame", before, after)
    return edit


def _member_row(member: ida_typeinf.udm_t) -> dict:
    row = {"name": member.name, "type": member.type.dstr(), "special": bool(member.is_special_member())}
    offset, size = member_byte_offset(member), member_byte_size(member)
    if offset is not None and size is not None:
        row.update(offset=hex(offset), size=size)
    else:
        row.update(bit_offset=hex(member.offset), bit_size=member.size)
    return row


def read_frame(identity: dict, entry: int) -> Outcome:
    layout = read_frame_layout(entry)
    if layout is None:
        return error("frame_unavailable", "IDA could not confirm the function frame layout.", **identity)
    rows = [{"kind": "function", "view": "frame", **identity, "parts": {
        part: {"start": hex(start), "end": hex(end)} for part, (start, end) in layout.parts.items()
    }}]
    members = sorted((member for member in layout.members if not member.is_gap()), key=lambda member: member.offset)
    writable = sorted((layout.parts["locals"], layout.parts["arguments"]))

    def add_gaps(start: int, end: int):
        for low, high in writable:
            low, high = max(start, low), min(end, high)
            if low < high:
                rows.append({"kind": "gap", "offset": hex(low), "size": high - low})

    previous_end = 0
    for member in members:
        add_gaps(previous_end, member.offset // 8)
        rows.append({"kind": "member", **_member_row(member)})
        previous_end = max(previous_end, (member.offset + member.size + 7) // 8)
    add_gaps(previous_end, max(end for _, end in writable))
    return ok(ResultRows(rows))


def _offset(value: str | int) -> int:
    number = int(value, 16) if isinstance(value, str) else json_integer(value)
    if number is None or not 0 <= number <= MAX_FRAME_OFFSET:
        raise ValueError("The frame offset is outside IDA's byte offset range.")
    return number


def edit_frame(identity: dict, entry: int, arguments: dict, undo: EditUndo, *, observation=None) -> Outcome:
    action = arguments["action"]
    result = {"function": identity, "changed": []}
    try:
        offset = _offset(arguments["offset"])
        destination = _offset(arguments["new_offset"]) if "new_offset" in arguments else None
    except ValueError as exc:
        return error("invalid_frame_offset", str(exc), failed_field="frame", **result)
    frame = {"action": action, "offset": hex(offset)}
    result["frame"] = frame
    tif = None
    if "type" in arguments:
        tif = parse_object_type(arguments["type"])
        if tif is None:
            return error("invalid_frame_type", "Provide one fixed-size C object type IDA can parse.",
                         failed_field="frame", **result)
    edit = apply_frame_member_edit(entry, identity["name"], action, offset, arguments.get("name"), tif, destination, undo,
                                   observation=observation)
    if edit.member is not None:
        frame["member"] = _member_row(edit.member)
    if edit.removed and (action == "delete" or edit.failure is not None):
        frame["removed"] = True
    if edit.removed_member is not None:
        previous = _member_row(edit.removed_member)
        if edit.removed_member.cmt:
            previous["comment"] = edit.removed_member.cmt
        frame["removed_member"] = previous
    if edit.changed is None:
        del result["changed"]
    elif edit.changed:
        result["changed"].append("frame")
    if edit.failure is not None:
        return error(*edit.failure, failed_field="frame", **result)
    return ok(result)
