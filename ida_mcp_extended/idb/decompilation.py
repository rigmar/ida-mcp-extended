"""Start a fresh Hex-Rays read with diagnostics scoped to the IDB opening."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from typing import TYPE_CHECKING
from weakref import WeakSet

from ida_mcp_extended.idb.data import DataItem, data_item_at
from ida_mcp_extended.idb.functions import is_exact_function_entry
from ida_mcp_extended.outcome import Outcome, error

if TYPE_CHECKING:
    import ida_hexrays

    from ida_mcp_extended.idb.addresses import ImageAddresses
    from ida_mcp_extended.lifecycle.owner import DatabaseOwner


_TAINTED: WeakSet[DatabaseOwner] = WeakSet()
_INTERR_MESSAGE = "Decompilation is blocked for the rest of this IDB opening. Open the database again to retry."


def decompilation_blocked(owner: DatabaseOwner) -> Outcome | None:
    if owner in _TAINTED:
        return error("unavailable", _INTERR_MESSAGE)
    return None


def decompile_function(owner: DatabaseOwner, addresses: ImageAddresses, identity: dict,
                       ea: int) -> ida_hexrays.cfuncptr_t | Outcome:
    import ida_idaapi

    blocked = decompilation_blocked(owner)
    if blocked is not None:
        return blocked
    try:
        import ida_hexrays
    except ImportError as exc:
        return error("no_decompiler", "Hex-Rays is not available in this opening.", **identity, reason=str(exc))
    if not ida_hexrays.init_hexrays_plugin():
        return error("no_decompiler", "Hex-Rays is not available in this opening.", **identity)

    failure = ida_hexrays.hexrays_failure_t()
    flags = ida_hexrays.DECOMP_NO_CACHE | ida_hexrays.DECOMP_GXREFS_NOUPD | ida_hexrays.DECOMP_NO_WAIT
    cfunc = ida_hexrays.decompile_function(ea, failure, flags)
    if cfunc is None:
        code = int(failure.code)
        reason = failure.desc() or "Hex-Rays did not produce pseudocode."
        status = {ida_hexrays.MERR_CANCELED: "cancelled", ida_hexrays.MERR_LICENSE: "no_decompiler",
                  ida_hexrays.MERR_INTERR: "unavailable"}.get(code, "decompilation_failed")
        diagnostic: dict[str, object] = {"code": str(code), "description": reason}
        if failure.errea != ida_idaapi.BADADDR:
            diagnostic["ea"] = addresses.coordinate(failure.errea)
        if code == ida_hexrays.MERR_INTERR:
            _TAINTED.add(owner)
            reason = f"{reason} {_INTERR_MESSAGE}"
        return error(status, reason, **identity, failure=diagnostic)
    return cfunc


def decompilation_warnings(
    cfunc: ida_hexrays.cfuncptr_t, addresses: ImageAddresses, *, warning_id: int | None = None,
) -> list[dict]:
    return [
        {"id": warning.id, "text": warning.text,
         **({"ea": addresses.coordinate(warning.ea)} if warning.ea != addresses.badaddr else {})}
        for warning in cfunc.get_warnings()
        if warning_id is None or warning.id == warning_id
    ]


def refresh_open_pseudocode(owner: DatabaseOwner, entries: set[int] | None = None) -> dict | None:
    """Replace the last pseudocode view's old ctree without activating another window."""
    import ida_kernwin
    from ida_mcp_extended.idb.addresses import ImageAddresses

    widget = ida_kernwin.get_last_widget(ida_kernwin.IWID_PSEUDOCODE)
    if widget is not None:
        import ida_hexrays

        view = ida_hexrays.get_widget_vdui(widget)
        if view is not None and view.cfunc and not view.locked():
            if entries is not None and view.cfunc.entry_ea not in entries:
                return None
            fresh = decompile_function(owner, ImageAddresses(), {}, view.cfunc.entry_ea)
            if isinstance(fresh, Outcome):
                return fresh.error
            view.switch_to(fresh, False)
    return None


def visit_expressions(cfunc: ida_hexrays.cfuncptr_t, visit: Callable[[ida_hexrays.cexpr_t], int]) -> None:
    """Keep cfunc alive while reading expressions. A nonzero result stops the walk."""
    import ida_hexrays

    class Visitor(ida_hexrays.ctree_visitor_t):
        def visit_expr(self, expr: ida_hexrays.cexpr_t) -> int:
            return visit(expr)

    Visitor(ida_hexrays.CV_FAST).apply_to(cfunc.body, None)


def find_expressions(cfunc: ida_hexrays.cfuncptr_t, op: int, *, ea: int | None = None,
                     limit: int | None = None) -> list[ida_hexrays.cexpr_t]:
    matches: list[ida_hexrays.cexpr_t] = []

    def collect(expr):
        if expr.op == op and (ea is None or expr.ea == ea):
            matches.append(expr)
            if limit is not None and len(matches) == limit:
                return 1
        return 0

    visit_expressions(cfunc, collect)
    return matches


def global_items(objects: Iterable[ida_hexrays.cexpr_t]) -> Iterator[tuple[ida_hexrays.cexpr_t, DataItem | None]]:
    """Resolve cot_obj addresses once each. Yield None for a missing data definition."""
    import ida_bytes
    import ida_idaapi

    seen = set()
    for expr in objects:
        ea = expr.obj_ea
        if expr.type.is_func() or ea in seen:
            continue
        seen.add(ea)
        if is_exact_function_entry(ea):
            continue
        item = data_item_at(ea)
        if item is None and 0 <= ea < ida_idaapi.BADADDR and ida_bytes.is_code(
                ida_bytes.get_flags(ida_bytes.get_item_head(ea))):
            continue
        yield expr, item


def anchored_items(cfunc: ida_hexrays.cfuncptr_t, tagged: str) -> Iterator[ida_hexrays.citem_t]:
    """Read ctree item anchors from one line rendered by this cfunc."""
    import ida_hexrays
    import ida_idaapi
    import ida_lines

    marker = ida_lines.SCOLOR_ON + ida_lines.SCOLOR_ADDR
    cursor = 0
    indexes: set[int] = set()
    treeitems = cfunc.treeitems
    while (start := tagged.find(marker, cursor)) >= 0:
        first = start + len(marker)
        cursor = first + ida_lines.COLOR_ADDR_SIZE
        digits = tagged[first:cursor]
        if len(digits) != ida_lines.COLOR_ADDR_SIZE:
            break
        try:
            value = int(digits, 16)
        except ValueError:
            continue
        if (value == ida_idaapi.BADADDR
                or value & (ida_hexrays.ANCHOR_MASK | ida_hexrays.ANCHOR_BLKCMT) != ida_hexrays.ANCHOR_CITEM):
            continue
        index = value & ida_hexrays.ANCHOR_INDEX
        if 0 <= index < len(treeitems):
            item = treeitems[index]
            if item is not None and item.index == index and index not in indexes:
                indexes.add(index)
                yield item
