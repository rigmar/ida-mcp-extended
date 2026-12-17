"""Read IDB cross-references and call instructions in the selected database."""

from collections.abc import Iterable, Iterator
from functools import lru_cache

from ida_mcp_extended.idb.addresses import ImageAddresses
from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.calls import call_instruction, iter_call_instructions
from ida_mcp_extended.idb.data import data_item_at, select_data_item
from ida_mcp_extended.idb.functions import (
    chunk_ranges, read_function_identity, referer_identities, resolve_function, tail_members,
)
from ida_mcp_extended.idb.listing import disassembly_text, iter_item_heads, iter_xrefs
from ida_mcp_extended.idb.local_types import describe_type_use_source, iter_declared_type_uses, read_local_reference_targets
from ida_mcp_extended.lifecycle.owner import DatabaseOwner
from ida_mcp_extended.outcome import Outcome, ok
from ida_mcp_extended.tools.contracts.objects import references_find_contract
from ida_mcp_extended.tools.registry import Tool
from ida_mcp_extended.transport.results import ResultRows


_CODE_TYPES = ("fl_U", "fl_USobsolete", "fl_CF", "fl_CN", "fl_JF", "fl_JN", "fl_F")
_DATA_TYPES = ("dr_U", "dr_O", "dr_W", "dr_R", "dr_T", "dr_I", "dr_S")
_XREF_TYPES = {
    "call": ("fl_CF", "fl_CN"), "jump": ("fl_JF", "fl_JN"), "flow": ("fl_F",),
    "offset": ("dr_O",), "read": ("dr_R",), "write": ("dr_W",),
}
def references_find(_owner: DatabaseOwner, arguments: dict, _occurrence: str) -> Outcome:
    addresses = ImageAddresses()
    if "function" in arguments:
        entry, end, _ = resolve_function(addresses, arguments["function"], arguments.get("owner"))
        chunks = chunk_ranges(addresses, entry, end)
        return ok(ResultRows(call_instruction(addresses, insn, metapc=metapc)
                             for insn, metapc in iter_call_instructions(addresses, chunks)))

    outgoing = "from" in arguments
    mode = arguments.get("filter", "non_flow")
    selector = arguments["from" if outgoing else "to"]
    if not outgoing and "type" in selector:
        type_name, field_name = selector["type"], selector.get("field")
        include_type = field_name is None and mode in ("non_flow", "all")
        targets, tid = read_local_reference_targets(type_name, field_name, include_type=include_type)
        return ok(ResultRows(_type_reference_rows(addresses, targets, mode, type_name, tid)))
    points = _xref_points(addresses, selector, outgoing, mode)
    return ok(ResultRows(_xref_rows(addresses, points, outgoing, mode)))


def _data_xref_targets(start: int, end: int) -> Iterator[int]:
    import ida_bytes

    ea = start
    if ida_bytes.has_xref(ida_bytes.get_flags(ea)):
        yield ea
    while ea < end:
        following = ida_bytes.next_that(ea, end, ida_bytes.has_xref)
        if following >= end:
            break
        if following <= ea:
            raise ValueError(f"IDA xref target iteration did not advance at {ea:#x}.")
        yield following
        ea = following


def _xref_points(addresses: ImageAddresses, selector: dict, outgoing: bool, mode: str) -> Iterable[int]:
    import ida_bytes

    if "function" in selector:
        entry, end, _ = resolve_function(addresses, selector["function"], None, exact=True)
        if not outgoing:
            return (entry,)
        chunks = chunk_ranges(addresses, entry, end)
        return (ea for start, end in chunks for ea, _ in iter_item_heads(start, end))
    if "data" in selector:
        item = select_data_item(addresses, selector["data"], exact=True).item
        # Ordinary flow is stored separately from the flag for incoming
        # cross-references. Outgoing queries must also inspect every address.
        if outgoing or mode in ("all", "flow"):
            return range(item.head, item.end)
        return _data_xref_targets(item.head, item.end)
    ea = addresses.resolve_coordinate(selector)
    if not ida_bytes.is_mapped(ea):
        raise SelectionError("invalid_target", "The coordinate must identify a mapped IDB address.",
                             address=addresses.coordinate(ea))
    return (ea,)


def _endpoint(addresses: ImageAddresses, ea: int, *, instruction: bool = False) -> dict:
    import ida_funcs

    address = addresses.coordinate(ea)
    row = {"address": address}
    item = data_item_at(ea)
    if item is not None:
        row["data"] = {**item.identity(addresses, item.name()), "offset": item.octet_offset(ea)}
    elif instruction:
        chunk = ida_funcs.fchunk_info_t()
        if ida_funcs.get_fchunk_info(chunk, ea) and chunk.start_ea <= ea < chunk.end_ea:
            if chunk.is_entry():
                identity = read_function_identity(addresses, chunk.start_ea, address=address if chunk.start_ea == ea else None)
                if identity is not None:
                    row["function"] = identity
            elif chunk.is_tail():
                try:
                    referers, _ = tail_members(addresses, chunk.start_ea, chunk.end_ea)
                    identities = referer_identities(addresses, sorted(referers))
                except SelectionError as exc:
                    row["function_reason"] = str(exc)
                else:
                    if len(identities) == 1:
                        row["function"] = identities[0]
                    else:
                        row["functions"] = identities
    else:
        identity = read_function_identity(addresses, ea, address=address)
        if identity is not None:
            row["function"] = identity
    return row


def _walk_xrefs(points: Iterable[int], outgoing: bool, flags: int, badaddr: int) -> Iterator[tuple[int, int, dict]]:
    import ida_xref

    type_names = {
        True: {getattr(ida_xref, name): name for name in _CODE_TYPES},
        False: {getattr(ida_xref, name): name for name in _DATA_TYPES},
    }
    for point, cursor in iter_xrefs(points, outgoing=outgoing, flags=flags):
        frm, to = cursor.frm, cursor.to
        if (frm if outgoing else to) == point and 0 <= frm < badaddr and 0 <= to < badaddr:
            iscode, native_type = bool(cursor.iscode), int(cursor.type)
            yield frm, to, {"iscode": iscode, "type": native_type,
                            "type_name": type_names[iscode].get(native_type), "user": bool(cursor.user)}


def _xref_rows(addresses: ImageAddresses, points: Iterable[int], outgoing: bool, mode: str,
               *, field_targets: dict[int, dict] | None = None) -> Iterator[dict]:
    import ida_bytes
    import ida_xref

    wanted = _XREF_TYPES.get(mode)
    flags = ida_xref.XREF_EA
    if field_targets is not None or mode not in ("all", "flow"):
        flags |= ida_xref.XREF_NOFLOW
    if mode in ("call", "jump", "flow", "code"):
        flags |= ida_xref.XREF_CODE
    if mode in ("read", "write", "offset", "data"):
        flags |= ida_xref.XREF_DATA

    @lru_cache
    def source(ea: int) -> dict:
        code = ida_bytes.is_code(ida_bytes.get_flags(ea))
        details = _endpoint(addresses, ea, instruction=code)
        if code:
            text = disassembly_text(ea)
            if text:
                details["text"] = text
        return details

    @lru_cache
    def target(ea: int) -> dict:
        return field_targets[ea] if field_targets is not None else _endpoint(addresses, ea)

    for frm, to, metadata in _walk_xrefs(points, outgoing, flags, addresses.badaddr):
        iscode = metadata["iscode"]
        matches_class = (mode != "code" or iscode) and (mode != "data" or not iscode)
        if matches_class and (wanted is None or metadata["type_name"] in wanted):
            yield {"kind": "xref", "from": source(frm), "to": target(to), **metadata}


def _type_use_rows(type_name: str, tid: int) -> Iterator[dict]:
    import ida_idaapi
    import ida_xref

    target = {"type": type_name, "tid": hex(tid)}
    flags = ida_xref.XREF_TID | ida_xref.XREF_NOFLOW
    native = {}
    for source, _, metadata in _walk_xrefs((tid,), False, flags, ida_idaapi.BADADDR):
        native[source] = metadata
    for source_id, source, declared_type in iter_declared_type_uses(tid):
        metadata = native.pop(source_id, None)
        if metadata is None:
            row = {"kind": "type_use", "to": target, "evidence": ["declaration"], "from": source}
        else:
            row = {"kind": "type_use", "from": source, "to": target, "evidence": ["xref", "declaration"], **metadata}
        if declared_type is not None:
            row["declared_type"] = declared_type
        yield row
    for source_id, metadata in native.items():
        yield {"kind": "type_use", "from": describe_type_use_source(source_id), "to": target,
               "evidence": ["xref"], **metadata}


def _type_reference_rows(addresses: ImageAddresses, targets: dict[int, dict], mode: str,
                         type_name: str, tid: int | None) -> Iterator[dict]:
    if targets:
        yield from _xref_rows(addresses, targets, False, mode, field_targets=targets)
    if tid is not None:
        yield from _type_use_rows(type_name, tid)


TOOL = Tool(
    "references_find",
    "Choose one of from (outgoing references), to (incoming references), or function (decoded call instructions). "
    "In from or to, a bare coordinate selects one address. Wrap it in data for a whole item by head, "
    "or function for all outgoing chunks or the exact incoming entry. "
    "Use to.type for field references and uses in Local Types definitions. Add to.field for one member.",
    references_find_contract(_XREF_TYPES),
    handler=references_find, gui_access="read", paged=True,
)
