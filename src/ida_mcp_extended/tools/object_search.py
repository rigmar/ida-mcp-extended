"""Search IDB catalogs, loaded octets, and immediate operands."""

from collections.abc import Iterable, Iterator
from operator import itemgetter

from ida_mcp_extended.idb.addresses import ImageAddresses
from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.data import DataItem, iter_data_items, select_data_item
from ida_mcp_extended.idb.image import iter_exports, iter_string_entries, walk_import_modules
from ida_mcp_extended.idb.functions import iter_function_entries
from ida_mcp_extended.idb.local_types import find_local_type_entry, iter_local_type_entries
from ida_mcp_extended.idb.memory import compile_byte_pattern, iter_byte_matches
from ida_mcp_extended.idb.names import iter_name_entries
from ida_mcp_extended.idb.operands import iter_immediate_matches
from ida_mcp_extended.input_numbers import SAFE_JSON_INTEGER, parse_immediate
from ida_mcp_extended.lifecycle.owner import DatabaseOwner
from ida_mcp_extended.outcome import Outcome, error, ok
from ida_mcp_extended.tools.contracts.objects import OBJECT_SEARCH
from ida_mcp_extended.tools.registry import CallOwner, Tool
from ida_mcp_extended.transport.results import ResultRows


def object_search(_owner: DatabaseOwner, arguments: dict, _occurrence: str) -> Outcome:
    name = arguments.get("name")
    match = arguments.get("match", "exact")
    if arguments["kind"] == "local_types":
        return ok(ResultRows(_local_type_rows(name, match, arguments.get("type_kind"))))
    addresses = ImageAddresses()
    if arguments["kind"] in ("bytes", "immediate"):
        return _search_content(addresses, arguments)
    if arguments["kind"] == "strings":
        return ok(ResultRows(_string_rows(addresses, arguments.get("text"), match)))
    if arguments["kind"] == "data":
        return _search_data(addresses, arguments, name, match)
    if arguments["kind"] == "imports":
        return _search_imports(addresses, arguments.get("module"), name, match)
    if arguments["kind"] == "exports":
        return ok(ResultRows(_export_rows(addresses, name, match)))
    if arguments["kind"] == "names":
        return ok(ResultRows(_name_rows(addresses, name, match)))
    return ok(ResultRows(_function_rows(addresses, name, match, arguments.get("sort"), arguments.get("limit"))))


def _matches_name(current_name: str | None, name: str | None, match: str) -> bool:
    if name is None:
        return True
    if current_name is None:
        return False
    return name in current_name if match == "contains" else name == current_name


def _function_rows(addresses: ImageAddresses, name: str | None, match: str,
                   sort: str | None, limit: int | None) -> Iterator[dict]:
    entries: Iterable[tuple[int, str, int]] = iter_function_entries(lambda current: _matches_name(current, name, match))
    if sort is not None:
        entries = sorted(entries, key=itemgetter(2), reverse=sort == "size_desc")
    for count, (ea, current_name, size) in enumerate(entries, start=1):
        yield {"kind": "function", **addresses.entry_identity(ea, current_name), "size": size}
        if count == limit:
            break


def _name_rows(addresses: ImageAddresses, name: str | None, match: str) -> Iterator[dict]:
    for ea, current_name in iter_name_entries():
        if _matches_name(current_name, name, match):
            yield {"kind": "name", "name": current_name, "address": addresses.coordinate(ea)}


def _local_type_rows(name: str | None, match: str, type_kind: str | None) -> Iterator[dict]:
    if name is not None and match == "exact":
        entry = find_local_type_entry(name)
        entries = () if entry is None else (entry,)
    else:
        entries = iter_local_type_entries(name_matches=lambda current_name: _matches_name(current_name, name, match))
    for current_name, ordinal, current_type_kind in entries:
        if type_kind is None or current_type_kind == type_kind:
            yield {"kind": "local_type", "name": current_name, "ordinal": ordinal, "type_kind": current_type_kind}


def _data_row(item: DataItem, addresses: ImageAddresses, name: str | None, *, address: dict | None = None) -> dict:
    kind, _, element_units, element_count = item.shape()
    extent = addresses.extent(item.head, item.end, start_coordinate=address)
    row = {
        "kind": "data", **item.identity(addresses, name, address=extent["start"]), "end": extent["end"],
        "size": item.size, "data_kind": kind, "type": item.stored_type(),
    }
    if element_count > 1:
        row.update(data_kind="array", element_kind=kind, element_size=item.octet_offset(item.head + element_units),
                   element_count=element_count)
    return row


def _data_rows(addresses: ImageAddresses, name: str | None, match: str) -> Iterator[dict]:
    for item in iter_data_items():
        current_name = item.name()
        if _matches_name(current_name, name, match):
            yield _data_row(item, addresses, current_name)


def _search_data(addresses: ImageAddresses, arguments: dict, name: str | None, match: str) -> Outcome:
    if "address" not in arguments:
        return ok(ResultRows(_data_rows(addresses, name, match)))

    selection = select_data_item(addresses, arguments["address"])
    item, ea = selection.item, selection.input_ea
    address = selection.head_address(addresses)
    row = _data_row(item, addresses, item.name(), address=address)
    if ea == item.head:
        input_place = address
    elif "rva" in arguments["address"]:
        input_place = addresses.coordinate_from_rva(ea - addresses.base)
    else:
        input_place = addresses.coordinate(ea)
    row.update(input_place=input_place, offset=item.octet_offset(ea))
    return ok(ResultRows([row]))


def _search_imports(
    addresses: ImageAddresses, module: str | None, name: str | None, match: str,
) -> Outcome:
    rows = []

    def collect(module_name: str | None, ea: int, current_name: str | None, ordinal: int) -> None:
        if _matches_name(current_name, name, match):
            rows.append({"kind": "import", "module": module_name, "name": current_name,
                         "ordinal": _wire_ordinal(ordinal), "address": addresses.coordinate(ea)})

    for read in walk_import_modules(module=module, visit=collect):
        if not read.complete:
            return error(
                "import_enumeration_incomplete", f"IDA import enumeration returned {read.status}.",
                module=read.name, index=read.index, status=read.status, observed_count=read.observed_count,
            )

    return ok(ResultRows(rows))


def _wire_ordinal(ordinal: int) -> int | str:
    return ordinal if ordinal <= SAFE_JSON_INTEGER else hex(ordinal)


def _export_rows(addresses: ImageAddresses, name: str | None, match: str) -> Iterator[dict]:
    for export in iter_exports():
        if not _matches_name(export.name, name, match):
            continue
        address = addresses.coordinate(export.ea)
        row = {"kind": "export", "name": export.name, "address": address}
        if export.ordinal is not None:
            row["ordinal"] = _wire_ordinal(export.ordinal)
        if export.forwarder is not None:
            row["forwarder"] = export.forwarder
        yield row


def _string_rows(addresses: ImageAddresses, text: str | None, match: str) -> Iterator[dict]:
    for index, entry in enumerate(iter_string_entries()):
        if entry.text is None:
            if text is not None or match == "regex":
                raise SelectionError("string_text_unavailable", f"Could not read the text of Strings catalog entry {index}.",
                                     index=index, address=addresses.coordinate(entry.ea), reason=entry.reason)
        elif text is not None and text not in entry.text:
            continue
        row = {"kind": "string", "text": entry.text, "string_type": entry.string_type,
               "length_bytes": entry.length_bytes, "address": addresses.coordinate(entry.ea)}
        if entry.reason is not None:
            row["reason"] = entry.reason
        yield row


def _search_content(addresses: ImageAddresses, arguments: dict) -> Outcome:
    scope = arguments.get("range")
    start, end = 0, addresses.badaddr
    if scope is not None:
        start = addresses.resolve_boundary(scope["start"])
        end = addresses.resolve_boundary(scope["end"])
        if not 0 <= start < end <= addresses.badaddr:
            return error("invalid_scope", "Expected a nonempty half-open range within IDA's address space.")
    try:
        if arguments["kind"] == "bytes":
            pattern, size = compile_byte_pattern(arguments["pattern"])
            rows = iter_byte_matches(addresses, start, end, pattern, size)
        else:
            value = parse_immediate(arguments["value"])
            width = arguments.get("width_bits")
            rows = iter_immediate_matches(addresses, start, end, value, width)
    except ValueError as exc:
        return error("invalid_arguments", str(exc))
    return ok(ResultRows(rows))


async def search_via_broker(arguments: dict, call_owner: CallOwner) -> Outcome:
    if arguments.get("match") != "regex":
        return await call_owner(arguments)

    from ida_mcp_extended.tools.string_regex import search_string_regex

    async def read_snapshot() -> Outcome:
        return await call_owner({"kind": "strings", "match": "regex"})

    return await search_string_regex(arguments["text"], read_snapshot)


TOOL = Tool(
    "object_search",
    "List current functions, defined data items, imports, exports from IDA's entry catalog, address names "
    "from IDA's Names window, entries in IDA's Strings catalog, or local types in the selected database. "
    "Search loaded IDB octets with kind=bytes and pattern, or decoded integer immediate operands with "
    "kind=immediate, value, and optional width_bits. These searches accept an optional half-open range. "
    "For data, select by name or by an address inside the item. "
    "Function rows include size across all chunks in IDA address units. Use sort=size_desc and limit=N for the N largest. "
    "The Names catalog follows SDK order and returns each name and its address. "
    "Filter decoded strings by literal substring or, with match=regex, Python regular expression search. "
    "Both modes are case-sensitive by default. "
    "Match function names, data names, import and export catalog names, Names catalog entries, and local type "
    "names exactly or by literal substring, case-sensitively. "
    "Local Types rows have kind=local_type, name, ordinal, and type_kind (struct, union, enum, or typedef). "
    "For kind=local_types, use type_kind to filter by the entry's own kind, with or without a name filter. "
    "They are listed in local ordinal order. Pass an ordinal to type_read to read that entry. "
    "Filter imports by the exact group name recorded by IDA, such as a library name or .dynsym. "
    "For generic groups such as .dynsym and .symtab, the library may be unknown. "
    "Exports follow IDA's entry catalog order and include the entry name, address, separate ordinal and "
    "forwarder when available.",
    OBJECT_SEARCH,
    handler=object_search, gui_access="read", paged=True, broker_call=search_via_broker,
)
