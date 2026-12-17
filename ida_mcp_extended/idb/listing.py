"""Walk IDB segments, instructions and their native cross-references."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING

from ida_mcp_extended.idb import SelectionError

if TYPE_CHECKING:
    from ida_mcp_extended.idb.addresses import ImageAddresses
    import ida_segment
    import ida_ua
    import ida_xref


class SegmentWalkError(SelectionError):
    def __init__(self, ea: int, *, stalled: bool = False):
        self.ea = ea
        self.stalled = stalled
        message = (f"IDA segment iteration did not advance at {ea:#x}." if stalled
                   else f"IDA could not read segment boundaries at {ea:#x}.")
        super().__init__("source_unavailable", message, native_ea=hex(ea))


def iter_segment_info(
    start: int = 0, end: int | None = None, *, fields: int = 0,
) -> "Iterator[tuple[int, int, ida_segment.segment_info_t]]":
    """Yield clipped bounds and native metadata, reusing the descriptor between iterations."""
    import ida_segment
    from ida_idaapi import BADADDR

    end = BADADDR if end is None else min(end, BADADDR)
    if start >= end:
        return
    if start <= 0:
        ea = ida_segment.get_first_segment_ea()
    else:
        ea = ida_segment.get_segment_ea(start)
        if ea == BADADDR:
            ea = ida_segment.get_next_segment_ea(start)
    info = ida_segment.segment_info_t()
    while ea < end:
        if not ida_segment.get_segment_info(info, ea, fields) or not ea < info.end_ea:
            raise SegmentWalkError(ea)
        yield max(start, ea), min(end, info.end_ea), info
        if info.end_ea >= end:
            return
        following = ida_segment.get_next_segment_ea(ea)
        if following <= ea:
            raise SegmentWalkError(ea, stalled=True)
        ea = following


def iter_segment_spans(
    start: int = 0, end: int | None = None, *, exclude_debug: bool = False,
) -> Iterator[tuple[int, int]]:
    """Yield the clipped address pairs for the selected segments."""
    import ida_segment

    for first, stop, info in iter_segment_info(start, end):
        if not exclude_debug or not info.get_flags() & ida_segment.SFL_DEBUG:
            yield first, stop


def first_segment_gap(start: int, end: int) -> int | None:
    """Find the first address outside IDB segments in a half-open range."""
    for low, high in iter_segment_spans(start, end):
        if low > start:
            break
        start = high
    return start if start < end else None


def iter_item_heads(start: int, end: int) -> Iterator[tuple[int, int]]:
    import ida_bytes

    ea = start
    while ea < end:
        flags = ida_bytes.get_flags(ea)
        if ida_bytes.is_head(flags):
            yield ea, flags
        following = ida_bytes.next_head(ea, end)
        if following <= ea:
            raise ValueError(f"IDA item iteration did not advance at {ea:#x}.")
        ea = following


def iter_code_heads(start: int, end: int) -> Iterator[int]:
    import ida_bytes

    for ea, flags in iter_item_heads(start, end):
        if ida_bytes.is_code(flags):
            yield ea


def code_head_flags(ea: int, badaddr: int) -> int | None:
    """Read flags only at the exact head of a mapped instruction."""
    import ida_bytes

    if not 0 <= ea < badaddr or not ida_bytes.is_mapped(ea) or ida_bytes.get_item_head(ea) != ea:
        return None
    flags = ida_bytes.get_flags(ea)
    return flags if ida_bytes.is_code(flags) else None


def decode_instruction(addresses: "ImageAddresses", ea: int, insn: "ida_ua.insn_t") -> int:
    """Return the end of a freshly decoded instruction in IDA address units."""
    import ida_ua

    try:
        size = ida_ua.decode_insn(insn, ea)
    except Exception as exc:
        message = f"IDA could not decode the instruction at {ea:#x}. {exc}".rstrip()
        raise SelectionError("source_unavailable", message, address=addresses.coordinate(ea)) from exc
    if size <= 0:
        raise SelectionError("source_unavailable", f"IDA could not decode the instruction at {ea:#x}.",
                             address=addresses.coordinate(ea))
    if size != insn.size or insn.ea != ea or ea + size > addresses.badaddr:
        raise SelectionError("source_unavailable", f"IDA returned invalid instruction bounds at {ea:#x}.",
                             address=addresses.coordinate(ea))
    return ea + size


def decode_code_item(
    addresses: "ImageAddresses", ea: int, insn: "ida_ua.insn_t", *, limit: int | None = None,
    require_loaded: bool = False,
) -> int:
    """Confirm a fresh decode against the defined code item before rendering."""
    import ida_bytes

    flags = code_head_flags(ea, addresses.badaddr)
    if flags is None:
        raise SelectionError("invalid_target", f"{ea:#x} is not the head of a defined instruction.",
                             address=addresses.coordinate(ea))
    end = ida_bytes.get_item_end(ea)
    if decode_instruction(addresses, ea, insn) != end:
        raise SelectionError("source_unavailable", f"The fresh decode at {ea:#x} does not match the defined instruction boundaries.",
                             address=addresses.coordinate(ea))
    if limit is not None and end > limit:
        raise SelectionError("source_unavailable", f"The decoded instruction at {ea:#x} crosses the function chunk boundary.",
                             address=addresses.coordinate(ea))
    if require_loaded and not all(ida_bytes.is_loaded(point) for point in range(ea, end)):
        raise SelectionError("source_unavailable", f"The instruction at {ea:#x} includes bytes unavailable in the IDB.",
                             address=addresses.coordinate(ea))
    return flags


def disassembly_text(ea: int, *, multiline: bool = False) -> str | None:
    import ida_lines

    flags = ida_lines.GENDSM_MULTI_LINE if multiline else 0
    text = ida_lines.generate_disasm_line(ea, flags)
    return ida_lines.tag_remove(text) if text else None


def iter_xrefs(points: Iterable[int], *, outgoing: bool, flags: int) -> Iterator[tuple[int, ida_xref.xrefblk_t]]:
    """Yield the queried endpoint and current cursor, valid until the next iteration."""
    import ida_xref

    cursor = ida_xref.xrefblk_t()
    first, following = (cursor.first_from, cursor.next_from) if outgoing else (cursor.first_to, cursor.next_to)
    for point in points:
        more = first(point, flags)
        while more:
            yield point, cursor
            more = following()
