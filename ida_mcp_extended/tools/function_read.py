"""Read one function's chunks, frame, listing, fresh pseudocode or locators."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from itertools import chain
from typing import TYPE_CHECKING

from ida_mcp_extended.idb.addresses import ImageAddresses
from ida_mcp_extended.idb.audit import AuditChecks
from ida_mcp_extended.idb.decompilation import (
    anchored_items, decompilation_blocked, decompilation_warnings, decompile_function, find_expressions, global_items,
)
from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.frames import read_frame
from ida_mcp_extended.idb.functions import referer_identities, resolve_function, tail_members, verified_chunks
from ida_mcp_extended.idb.listing import disassembly_text
from ida_mcp_extended.idb.locals import read_local_locator
from ida_mcp_extended.idb.snapshot import collect_snapshot
from ida_mcp_extended.lifecycle.owner import DatabaseOwner
from ida_mcp_extended.outcome import Outcome, error, ok
from ida_mcp_extended.tools.contracts.functions import FUNCTION_READ
from ida_mcp_extended.tools.registry import Tool
from ida_mcp_extended.transport.results import ResultRows

if TYPE_CHECKING:
    import ida_hexrays


def function_read(owner: DatabaseOwner, arguments: dict, _occurrence: str) -> Outcome:
    view = arguments.get("view", "pseudocode")
    if view in ("pseudocode", "locators") and (blocked := decompilation_blocked(owner)) is not None:
        return blocked
    addresses = ImageAddresses()
    ea, end, name = resolve_function(addresses, arguments["function"], arguments.get("owner"))
    identity = addresses.entry_identity(ea, name)
    if view == "frame":
        return read_frame(identity, ea)
    if view in ("asm", "chunks"):
        return _read_body(owner, addresses, identity, ea, end, view, arguments.get("window"))
    return _read_decompilation(owner, addresses, identity, ea, view, arguments)


def disassembly_rows(addresses: ImageAddresses, start: int, end: int,
                     anchors: set[int] | None = None) -> Iterator[dict]:
    import ida_bytes

    ea = start
    while ea < end:
        flags = ida_bytes.get_flags(ea)
        row: dict[str, object]
        if not ida_bytes.is_head(flags):
            stop = _next_head(ea, end)
            row = {"kind": "gap", "extent": addresses.extent(ea, stop),
                   "reason": "There is no complete item head in this part of the chunk."}
        else:
            stop = ida_bytes.get_item_end(ea)
            if not ea < stop <= end:
                stop = _next_head(ea, end)
                row = {"kind": "gap", "extent": addresses.extent(ea, stop),
                       "reason": "IDA did not confirm a complete item within the chunk boundaries."}
            else:
                row = {"kind": "instruction" if ida_bytes.is_code(flags) else "data",
                       "coordinate": addresses.coordinate(ea)}
                text = disassembly_text(ea, multiline=True)
                if text:
                    row["text"] = text
                else:
                    row["reason"] = "IDA did not return disassembly text for this item."
        if anchors is not None and ea in anchors:
            row["anchor"] = True
        yield row
        ea = stop


def _next_head(ea: int, end: int) -> int:
    import ida_bytes

    following = ida_bytes.next_head(ea, end)
    return min(following, end) if following > ea else end


def _row_limits(point: int, start: int, end: int) -> tuple[int, int]:
    """Find the full-listing row that covers point, clipped to one chunk."""
    import ida_bytes

    head = ida_bytes.get_item_head(point)
    if start <= head <= point and ida_bytes.is_head(ida_bytes.get_flags(head)):
        stop = ida_bytes.get_item_end(head)
        if head <= point < stop <= end:
            return head, stop
        if head == point or point < stop:
            return head, _next_head(point, end)

    previous = ida_bytes.prev_head(point, start)
    if start <= previous < point:
        stop = ida_bytes.get_item_end(previous)
        start = stop if previous < stop <= point else previous
    return start, _next_head(point, end)


def pseudocode_locations(cfunc: ida_hexrays.cfuncptr_t, tagged: str) -> tuple[set[int], list[tuple[int, int]]]:
    """Collect direct citem EAs and the SDK mappings of their enclosing statements."""
    import ida_hexrays
    import ida_idaapi

    points = set()
    statements = set()
    for item in anchored_items(cfunc, tagged):
        if item.op in (ida_hexrays.cit_block, ida_hexrays.cit_empty):
            continue
        if item.ea != ida_idaapi.BADADDR:
            points.add(item.ea)
        parent = item
        while parent is not None and parent.is_expr():
            parent = cfunc.body.find_parent_of(parent)
        if parent is not None and parent.index >= 0 and parent.op not in (ida_hexrays.cit_block, ida_hexrays.cit_empty):
            statements.add(parent.index)

    ranges = []
    if statements:
        emap = cfunc.get_eamap()
        cursor, last = ida_hexrays.eamap_begin(emap), ida_hexrays.eamap_end(emap)
        while cursor != last:
            if any(not stmt.is_epilog() and stmt.index in statements for stmt in ida_hexrays.eamap_second(cursor)):
                points.add(ida_hexrays.eamap_first(cursor))
            cursor = ida_hexrays.eamap_next(cursor)
        boundaries = cfunc.get_boundaries()
        position, stop = ida_hexrays.boundaries_begin(boundaries), ida_hexrays.boundaries_end(boundaries)
        while position != stop:
            stmt = ida_hexrays.boundaries_first(position)
            if not stmt.is_epilog() and stmt.index in statements:
                group = ida_hexrays.boundaries_second(position)
                for index in range(group.nranges()):
                    item = group.getrange(index)
                    if 0 <= item.start_ea < item.end_ea <= ida_idaapi.BADADDR:
                        ranges.append((item.start_ea, item.end_ea))
            position = ida_hexrays.boundaries_next(position)
    return points, ranges


def _machine_heads(points: set[int], ranges: list[tuple[int, int]], start: int, end: int) -> dict[int, int]:
    import ida_bytes

    heads = {ida_bytes.get_item_head(point) for point in points if start <= point < end}
    for low, high in ranges:
        point = max(start, low)
        stop = min(end, high)
        if point < stop:
            heads.add(ida_bytes.get_item_head(point))
            while (point := _next_head(point, stop)) < stop:
                heads.add(point)
    result = {}
    for head in heads:
        if start <= head < end and ida_bytes.is_code(ida_bytes.get_flags(head)):
            stop = ida_bytes.get_item_end(head)
            if head < stop <= end:
                result[head] = stop
    return result


def _anchor_runs(heads: dict[int, int]) -> Iterator[tuple[int, int, set[int]]]:
    anchors: set[int] = set()
    start = end = 0
    for head, stop in sorted(heads.items()):
        if anchors and end != head:
            yield start, end, anchors
            anchors = set()
        if not anchors:
            start = head
        anchors.add(head)
        end = stop
    if anchors:
        yield start, end, anchors


def assembly_fragments(addresses: ImageAddresses, chunks: list[tuple[int, int]], points: set[int],
                       ranges: list[tuple[int, int]], before: int, after: int, *,
                       around_address: int | None = None) -> Iterator[dict]:
    """Expand each connected anchor run inside its own chunk, then format only those rows."""
    index = 0
    runs: Iterable[tuple[int, int, set[int]]]
    for start, end in chunks:
        if around_address is not None:
            if not start <= around_address < end:
                continue
            low, high = _row_limits(around_address, start, end)
            runs = [(low, high, {low})]
        else:
            runs = _anchor_runs(_machine_heads(points, ranges, start, end))
        for low, high, anchors in runs:
            for _ in range(before):
                if low <= start:
                    break
                low, _ = _row_limits(low - 1, start, end)
            for _ in range(after):
                if high >= end:
                    break
                _, high = _row_limits(high, start, end)
            index += 1
            yield {"kind": "fragment", "index": index, "extent": addresses.extent(low, high)}
            yield from disassembly_rows(addresses, low, high, anchors)


def _chunk_row(
    addresses: ImageAddresses, start: int, end: int, role: str, owner: dict | None, referers: list[dict] | None,
) -> dict:
    return {"kind": "chunk", "role": role, "extent": addresses.extent(start, end),
            "shared": len(referers) > 1 if referers is not None else None, "owner": owner, "referers": referers}


def _read_body(owner: DatabaseOwner, addresses: ImageAddresses, identity: dict, entry: int, end: int, view: str,
               window: dict | None) -> Outcome:
    if not 0 <= entry < end <= addresses.badaddr:
        return error("source_unavailable", "IDA returned invalid entry chunk boundaries.", **identity)
    header: dict[str, object] = {"kind": "function", "view": view, **identity}
    verified, diagnostics = verified_chunks(addresses, entry, end, verify_membership=view == "asm")

    if view == "asm":
        chunks = [(low, high) for low, high, _ in sorted(verified)]
        if diagnostics:
            header["diagnostics"] = diagnostics
        if window is not None:
            return _read_asm_window(owner, addresses, identity, header, entry, chunks, window)
        listing = (row for low, high in chunks for row in disassembly_rows(addresses, low, high))
        return ok(ResultRows(chain((header,), listing)))

    rows = [header]
    for low, high, role in sorted(verified):
        if role == "entry":
            rows.append(_chunk_row(addresses, low, high, role, identity, [identity]))
        else:
            try:
                referers, primary = tail_members(addresses, low, high)
                if entry not in referers:
                    raise SelectionError("source_unavailable", "This tail did not confirm the selected function.")
                parents = referer_identities(addresses, referers)
                chunk = _chunk_row(addresses, low, high, role, parents[referers.index(primary)], parents)
            except SelectionError as exc:
                chunk = _chunk_row(addresses, low, high, role, None, None)
                diagnostics.append({"code": exc.code, "message": str(exc), "extent": chunk["extent"]})
            rows.append(chunk)
    if diagnostics:
        header["diagnostics"] = diagnostics
    return ok(ResultRows(rows))


def _read_asm_window(owner: DatabaseOwner, addresses: ImageAddresses, identity: dict, header: dict, entry: int,
                     chunks: list[tuple[int, int]], window: dict) -> Outcome:
    import ida_lines

    before, after = int(window.get("before", 0)), int(window.get("after", 0))
    description: dict[str, object] = {"before": before, "after": after}
    diagnostics = {"diagnostics": header["diagnostics"]} if "diagnostics" in header else {}
    points: set[int] = set()
    ranges: list[tuple[int, int]] = []
    point = None
    address = window.get("address")
    if isinstance(address, dict):
        try:
            point = addresses.resolve_coordinate(address)
        except SelectionError as exc:
            return error(exc.code, "The window RVA is outside the verified main image.", **identity, **exc.details)
        coordinate = addresses.coordinate(point)
        description.update(source="address", address=coordinate)
        if not any(start <= point < end for start, end in chunks):
            return error("invalid_scope", "The window address is outside the confirmed chunks of this function.",
                         **identity, **diagnostics, window=description)
    else:
        cfunc = decompile_function(owner, addresses, identity, entry)
        if isinstance(cfunc, Outcome):
            return cfunc
        text = cfunc.get_pseudocode()
        line = int(window["pseudocode_line"])
        description.update(source="pseudocode", pseudocode_line=line, total_lines=len(text))
        header["warnings"] = decompilation_warnings(cfunc, addresses)
        if not 1 <= line <= len(text):
            return error("invalid_scope", "The pseudocode line is outside the available lines.",
                         **identity, **diagnostics, window=description, warnings=header["warnings"])
        tagged = text[line - 1].line
        description["text"] = ida_lines.tag_remove(tagged)
        points, ranges = pseudocode_locations(cfunc, tagged)
    header["window"] = description
    rows = [header]
    rows.extend(assembly_fragments(addresses, chunks, points, ranges, before, after, around_address=point))
    if len(rows) == 1:
        return error("line_unmapped", "No instruction in this function is linked to the selected pseudocode line.",
                     **identity, **diagnostics, window=description, warnings=header["warnings"])
    return ok(ResultRows(rows))


def _global_locators(cfunc: ida_hexrays.cfuncptr_t, addresses: ImageAddresses) -> tuple[list[dict], bool]:
    import ida_hexrays
    import ida_lines

    rows: dict[int, dict] = {}
    complete = True
    for expression, item in global_items(find_expressions(cfunc, ida_hexrays.cot_obj)):
        if item is None:
            complete = False
            continue
        if item.head not in rows:
            rows[item.head] = {"kind": "global_locator", **item.identity(addresses, item.name())}
        row = rows[item.head]
        label = ida_lines.tag_remove(expression.print1(cfunc.__deref__()))
        if label and label != row["name"]:
            labels = row.setdefault("pseudocode_labels", [])
            if label not in labels:
                labels.append(label)
    return [rows[head] for head in sorted(rows)], complete


def _read_decompilation(owner: DatabaseOwner, addresses: ImageAddresses, identity: dict, ea: int,
                        view: str, arguments: dict) -> Outcome:
    cfunc = decompile_function(owner, addresses, identity, ea)
    if isinstance(cfunc, Outcome):
        return cfunc
    return _decompiled_rows(cfunc, addresses, identity, view, arguments)


def function_snapshot(owner: DatabaseOwner, arguments: dict, _occurrence: str) -> Outcome:
    """Private Cycles read. Reuse this exact tree when handing a function to a role."""
    addresses = ImageAddresses()
    entry, end, name = resolve_function(addresses, arguments["function"], None, exact=True)
    identity = addresses.entry_identity(entry, name)
    cfunc = decompile_function(owner, addresses, identity, entry)
    if isinstance(cfunc, Outcome):
        return cfunc
    audit = AuditChecks(addresses, entry) if arguments.get("audit") else None
    scope = collect_snapshot(addresses, entry, end, cfunc, audit=audit)
    if audit is not None:
        scope["audit_checks"] = audit.rows
    if arguments.get("include_body"):
        body = _decompiled_rows(cfunc, addresses, identity, "pseudocode", {})
        if body.error:
            return body
        scope["body"] = _function_page(list(body.result.rows))
    return ok(scope)


def _decompiled_rows(cfunc, addresses, identity, view, arguments):
    import ida_lines

    header = {"kind": "function", "view": view, **identity}
    rows = [header]
    if view == "pseudocode":
        text = cfunc.get_pseudocode()
        warnings = decompilation_warnings(cfunc, addresses)
        header["warnings"] = warnings
        first, last = 1, len(text)
        window = arguments.get("window")
        if window is not None:
            line = int(window["line"])
            if line > last:
                return error("invalid_scope", f"Pseudocode line {line} is outside the available lines 1 to {last}."
                             if last else "Hex-Rays returned no pseudocode lines.", **identity, warnings=warnings,
                             window={"line": line, "total_lines": last})
            first = max(1, line - int(window.get("before", 0)))
            final = min(last, line + int(window.get("after", 0)))
            header["window"] = {"line": line, "total_lines": last, "first_line": first, "last_line": final}
            last = final
        elif not last:
            return error("source_unavailable", "Hex-Rays returned no pseudocode lines.", **identity, warnings=warnings)
        else:
            header["total_lines"] = last
        rows.extend({"kind": "line", "index": number, "text": ida_lines.tag_remove(text[number - 1].line)}
                    for number in range(first, last + 1))

    locators = arguments.get("locators", "all" if view == "locators" else "none")
    if locators in ("locals", "all"):
        for variable in cfunc.get_lvars():
            local = read_local_locator(addresses, variable)
            if local is None:
                continue
            if "reason" in local:
                header["local_locators_complete"] = False
            rows.append(local)
    if locators in ("globals", "all"):
        global_rows, globals_complete = _global_locators(cfunc, addresses)
        if not globals_complete:
            header["global_locators_complete"] = False
        rows.extend(global_rows)
    return ok(ResultRows(rows))


def _function_page(rows: list[dict]) -> dict:
    """Keep line boundaries in the snapshot and render only this page's F5 text."""
    lines = [f"{row['index']}: {row['text']}" for row in rows if row["kind"] == "line"]
    if not lines:
        return {"rows": rows}
    return {"rows": [row for row in rows if row["kind"] != "line"], "pseudocode": "\n".join(lines)}


def _gui_access(arguments: dict) -> str:
    view = arguments.get("view", "pseudocode")
    if view in ("pseudocode", "locators") or (view == "asm" and "pseudocode_line" in arguments.get("window", {})):
        return "write"
    return "read"


TOOL = Tool(
    "function_read",
    "Read pseudocode, disassembly, chunks, or the physical stack frame of a function. "
    "Frame rows identify members and free ranges. "
    "result.pseudocode is numbered F5 text; a1: at a call labels a parameter. "
    "Arguments have no local locators. Change their names and types through function_edit.prototype. "
    "Use view=locators for local and global locators without F5 text or warnings. "
    "Pseudocode omits locators by default. "
    "In either view use locators=locals for local_edit, globals for referenced data, or all for both. "
    "Locators cover the whole function even with a pseudocode window. "
    "The return-value locator carries instructions for editing its name and type. "
    "Pass a global locator's address to object_search with kind=data. "
    "A disassembly window selects an address or a one-based pseudocode line.",
    FUNCTION_READ,
    handler=function_read, gui_access=_gui_access, paged=True, page_result=_function_page,
)
