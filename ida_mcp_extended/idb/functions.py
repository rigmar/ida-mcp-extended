"""Select functions by name or address and read their entries and chunks."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import TYPE_CHECKING

from ida_mcp_extended.idb import SelectionError

if TYPE_CHECKING:
    from ida_mcp_extended.idb.addresses import ImageAddresses


def is_exact_function_entry(ea: int) -> bool:
    import ida_funcs
    import ida_idaapi

    return 0 <= ea < ida_idaapi.BADADDR and ida_funcs.get_func_start(ea) == ea


def read_exact_function_entry(ea: int) -> tuple[int, str | None] | None:
    """Return the entry chunk's end and requested name, or None without a confirmed entry."""
    import ida_funcs
    import ida_idaapi

    if not 0 <= ea < ida_idaapi.BADADDR:
        return None
    info = ida_funcs.func_entry_info_t()
    if not ida_funcs.get_func_entry_info(info, ea, ida_funcs.GFI_NAME) or info.start_ea != ea:
        return None
    name = info.get_name() if info.has(ida_funcs.GFI_NAME) else None
    return info.end_ea, name


def read_function_identity(
    addresses: "ImageAddresses", ea: int, *, address: dict[str, str] | None = None,
) -> dict | None:
    info = read_exact_function_entry(ea)
    if info is None:
        return None
    return addresses.entry_identity(ea, info[1] or "", address=address)


def iter_function_entries(name_matches: Callable[[str], bool]) -> Iterator[tuple[int, str, int]]:
    """Yield matching entries in SDK order, with their sizes including all chunks."""
    import ida_funcs
    import ida_idaapi

    info = ida_funcs.func_entry_info_t()
    for index in range(ida_funcs.get_func_qty()):
        if (not ida_funcs.get_func_entry_info_by_num(info, index, ida_funcs.GFI_NAME)
                or not 0 <= info.start_ea < ida_idaapi.BADADDR):
            raise RuntimeError(f"IDA could not read function entry at catalog index {index}.")
        name = info.get_name() if info.has(ida_funcs.GFI_NAME) else None
        if not name:
            raise RuntimeError(f"IDA could not read the name of the function at {hex(info.start_ea)}.")
        if name_matches(name):
            size = ida_funcs.calc_func_size_ea(info.start_ea)
            if size == 0:
                raise SelectionError("source_unavailable", f"IDA could not read the size of function {name}.")
            yield info.start_ea, name, size


def tail_members(addresses: ImageAddresses, start: int, end: int) -> tuple[list[int], int]:
    import ida_bytes
    import ida_funcs
    import ida_idaapi

    unavailable = "IDA could not confirm the referring functions of this tail."
    tail = ida_funcs.func_tail_info_t()
    if not ida_funcs.get_func_tail_info(tail, start) or (tail.start_ea, tail.end_ea) != (start, end):
        raise SelectionError("source_unavailable", unavailable, tail=addresses.extent(start, end))
    count = ida_funcs.get_tail_referer_qty(start)
    referers = [ida_funcs.get_tail_referer(start, index) for index in range(count)]
    primary = tail.get_owner()
    if (len(set(referers)) != count or primary not in referers
            or any(not 0 <= ea < ida_idaapi.BADADDR or not ida_bytes.is_mapped(ea)
                   or not is_exact_function_entry(ea) for ea in referers)):
        raise SelectionError("source_unavailable", unavailable, tail=addresses.extent(start, end))
    return referers, primary


def referer_identities(addresses: ImageAddresses, referers: list[int]) -> list[dict]:
    candidates = []
    for ea in referers:
        identity = read_function_identity(addresses, ea)
        if identity is None:
            raise SelectionError("source_unavailable", "IDA could not confirm the entry of a tail referer.")
        if not identity["name"]:
            identity["reason"] = "IDA did not return the name of this tail referer."
        candidates.append(identity)
    return candidates


def _tail_entry(addresses: ImageAddresses, point: int, start: int, end: int, selected: int | None) -> int:
    import ida_funcs

    if selected is not None and ida_funcs.function_contains(selected, point):
        return selected
    details: dict[str, object] = {
        "input_place": addresses.coordinate(point), "tail": addresses.extent(start, end),
    }
    try:
        referers, primary = tail_members(addresses, start, end)
        if selected is None and len(referers) == 1:
            return referers[0]
        if selected in referers:
            raise SelectionError("source_unavailable", "IDA reported conflicting membership for this tail.")
        candidates = referer_identities(addresses, referers)
    except SelectionError as exc:
        raise SelectionError(exc.code, str(exc), **details) from exc
    details.update(candidates=candidates, owner=addresses.coordinate(primary))
    if selected is not None:
        raise SelectionError("invalid_target", "The specified function does not refer to this tail.", **details)
    raise SelectionError("ambiguous", "This tail belongs to multiple functions. Select a referring function.",
                          **details)


def resolve_function(
    addresses: ImageAddresses, target: dict, owner: dict | None, *, exact: bool = False,
) -> tuple[int, int, str]:
    import ida_bytes
    import ida_funcs
    import ida_idaapi

    selected = addresses.resolve_coordinate(owner) if owner is not None else None
    if selected is not None and not is_exact_function_entry(selected):
        raise SelectionError("invalid_target", "Select the owner by its exact function entry.", owner=owner)
    exact_name = target.get("name")
    if isinstance(exact_name, str):
        from ida_mcp_extended.idb.names import global_name_address

        entry = global_name_address(exact_name)
        if entry is None:
            raise SelectionError("not_found", "No function has the exact name in the selected database.")
    elif exact:
        entry = addresses.resolve_coordinate(target)
    else:
        point = addresses.resolve_coordinate(target)
        chunk = ida_funcs.fchunk_info_t()
        if (not 0 <= point < ida_idaapi.BADADDR or not ida_bytes.is_mapped(point)
                or not ida_funcs.get_fchunk_info(chunk, point) or not chunk.start_ea <= point < chunk.end_ea):
            raise SelectionError("not_found", "No function contains the specified address.",
                                  input_place=addresses.coordinate(point))
        if chunk.is_entry():
            entry = chunk.start_ea
        elif chunk.is_tail():
            entry = _tail_entry(addresses, point, chunk.start_ea, chunk.end_ea, selected)
        else:
            raise SelectionError("source_unavailable", "IDA did not identify this function chunk.")
    if selected is not None and selected != entry:
        raise SelectionError("invalid_target", "The specified owner does not match the selected function.")

    info = read_exact_function_entry(entry)
    if info is None:
        if is_exact_function_entry(entry):
            raise SelectionError("source_unavailable", "IDA could not confirm the resolved entry.")
        if exact:
            raise SelectionError("not_found", "Select a function by exact name or entry address.",
                                 input_place=addresses.coordinate(entry))
        raise SelectionError("not_found", "No function starts at the resolved address.")
    end, name = info
    if exact_name is not None and name != exact_name:
        raise SelectionError("not_found", "No function has the exact name in the selected database.")
    if not name:
        raise SelectionError("source_unavailable", "IDA could not read the name of the resolved function.")
    return entry, end, name


def _chunk_bounds(entry: int) -> list[tuple[int, int]]:
    import ida_funcs
    import ida_range

    bounds = []
    iterator = ida_funcs.function_tail_iterator_t(entry)
    try:
        more = iterator.main()
        while more:
            chunk = ida_range.range_t()
            iterator.chunk(chunk)
            bounds.append((chunk.start_ea, chunk.end_ea))
            more = next(iterator)
    finally:
        del iterator
    return bounds


def verified_chunks(
    addresses: ImageAddresses, entry: int, end: int, *, verify_membership: bool = False,
) -> tuple[list[tuple[int, int, str]], list[dict]]:
    """Read chunk extents and preserve diagnostics for any unconfirmed parts."""
    diagnostics = []
    bounds = _chunk_bounds(entry)
    if not bounds or bounds[0] != (entry, end):
        diagnostics.append({"code": "chunk_iterator", "message": "IDA did not confirm the complete chunk list."})
        bounds = [(entry, end)]
    previous_tail_end = 0
    verified = [(entry, end, "entry")]
    for low, high in sorted(bounds[1:]):
        if not 0 <= low < high <= addresses.badaddr:
            diagnostics.append({"code": "invalid_chunk", "message": "IDA returned invalid tail boundaries.",
                                "extent": addresses.extent(low, high)})
            continue
        if low < previous_tail_end or (low < end and entry < high):
            diagnostics.append({"code": "overlapping_chunks", "message": "IDA reported overlapping chunks.",
                                "extent": addresses.extent(low, high)})
            continue
        previous_tail_end = high
        verified.append((low, high, "tail"))
    if verify_membership:
        import ida_funcs

        confirmed = [verified[0]]
        for low, high, role in verified[1:]:
            if ida_funcs.function_contains(entry, low):
                confirmed.append((low, high, role))
            else:
                diagnostics.append({"code": "source_unavailable",
                                    "message": "This tail did not confirm the selected function.",
                                    "extent": addresses.extent(low, high)})
        verified = confirmed
    return verified, diagnostics


def chunk_ranges(addresses: ImageAddresses, entry: int, end: int) -> list[tuple[int, int]]:
    if not 0 <= entry < end <= addresses.badaddr:
        raise SelectionError("source_unavailable", "IDA returned invalid entry chunk boundaries.")
    chunks, diagnostics = verified_chunks(addresses, entry, end, verify_membership=True)
    if diagnostics:
        raise SelectionError("source_unavailable", "IDA did not confirm all chunks of this function.",
                             diagnostics=diagnostics)
    return sorted((start, stop) for start, stop, _ in chunks)
