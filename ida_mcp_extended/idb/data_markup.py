"""Plan and create one listing data item in the current IDB."""

from dataclasses import dataclass, field

from ida_mcp_extended.idb import EditUndo, SelectionError
from ida_mcp_extended.idb.addresses import ImageAddresses
from ida_mcp_extended.idb.data import DataItem, NUMERIC_DATA_FLAGS, data_item_at, string_type_at
from ida_mcp_extended.idb.local_types import local_type_kind, read_local_type_entry
from ida_mcp_extended.idb.markup import (
    DefinedItem, check_replacement, iter_defined_items, matches_item_layout, observe_layout,
    protect_interior_annotations, remove_defined_item, require_no_function_entry,
)
from ida_mcp_extended.idb.ranges import merge_intervals


@dataclass(frozen=True)
class _DataMarkup:
    end: int
    flags: int
    tid: int
    string_type: int | None = None
    string_size: int | None = None

    def matches(self, item: DataItem | None, start: int) -> bool:
        import ida_bytes
        from ida_idaapi import BADADDR

        if (item is None or item.head != start or item.end != self.end
                or not ida_bytes.is_same_data_type(item.flags, self.flags)):
            return False
        if self.string_type is not None:
            return string_type_at(start) == (self.string_type & 0xFFFFFFFF)
        return self.tid == BADADDR or item.structure_tid() == self.tid


def _string_type_and_size(layout: dict, cell_bits: int, octets_per_cell: int) -> tuple[int, int]:
    import ida_nalt

    if cell_bits not in (8, 16):
        raise SelectionError("unsupported_string_width", f"String markup is unavailable with {cell_bits}-bit IDB cells.")
    value = int(layout.get("string_type", ida_nalt.STRTYPE_C))
    strtype = value - (1 << 32) if value >= 1 << 31 else value
    if not -(1 << 31) <= strtype < 1 << 31:
        raise SelectionError("invalid_string_type", "Provide a 32-bit IDA string type.")
    code = ida_nalt.get_str_type_code(strtype)
    if (code & ida_nalt.STRWIDTH_MASK not in (ida_nalt.STRWIDTH_1B, ida_nalt.STRWIDTH_2B, ida_nalt.STRWIDTH_4B)
            or code >> ida_nalt.STRLYT_SHIFT not in (ida_nalt.STRLYT_TERMCHR, ida_nalt.STRLYT_PASCAL1,
                                                    ida_nalt.STRLYT_PASCAL2, ida_nalt.STRLYT_PASCAL4)):
        raise SelectionError("invalid_string_type", "Use an IDA terminated or length-prefixed string format.")
    unit = ida_nalt.get_strtype_bpu(strtype)
    encoding = ida_nalt.get_str_encoding_idx(strtype)
    if encoding not in (ida_nalt.STRENC_DEFAULT, ida_nalt.STRENC_NONE):
        if not (encoding < ida_nalt.get_encoding_qty() and ida_nalt.get_encoding_name(encoding)
                and ida_nalt.get_encoding_bpu(encoding) == unit):
            raise SelectionError("invalid_string_type", "The string encoding must exist and match the code unit width.")
    size = int(layout["size"])
    prefix = ida_nalt.get_str_type_prefix_length(strtype)
    if prefix and strtype & 0x00FFFF00:
        raise SelectionError("invalid_string_type", "Only terminated string formats can specify terminator bytes.")
    count, remainder = divmod(size - prefix, unit)
    if size % octets_per_cell or count < 1 or remainder:
        raise SelectionError("invalid_data_size", "The string size must fit whole IDB cells, its prefix and code units.")
    return strtype, size


def _data_markup(addresses: ImageAddresses, start: int, layout: dict) -> _DataMarkup:
    import ida_bytes
    import ida_nalt
    import ida_typeinf

    segment = addresses.segment_info(start)
    octets_per_cell = ida_bytes.bytesize(start) if segment is not None and ida_bytes.is_mapped(start) else 0
    if octets_per_cell <= 0:
        raise SelectionError("invalid_target", "Select an address in an IDB segment.", address=addresses.coordinate(start))
    kind = layout["kind"]
    tid = addresses.badaddr
    strtype = string_size = None
    if kind == "string":
        flags = ida_bytes.strlit_flag()
        strtype, string_size = _string_type_and_size(layout, ida_bytes.nbits(start), octets_per_cell)
        units = string_size // octets_per_cell
    elif kind in ("struct", "union"):
        _, tif = read_local_type_entry(ida_typeinf.get_idati(), layout["name"])
        if local_type_kind(tif) != kind or not tif.is_udt() or tif.is_forward_decl():
            raise SelectionError("invalid_data_type", f"Select a defined Local Types {kind}.", type=layout["name"])
        tid = tif.get_tid()
        if not 0 <= tid < addresses.badaddr:
            raise SelectionError("invalid_data_type", "IDA did not provide a type ID for this definition.", type=layout["name"])
        flags = ida_bytes.stru_flag()
        metadata = ida_nalt.opinfo_t()
        metadata.tid = tid
        stride = ida_bytes.get_data_elsize(start, flags, metadata)
        if not 0 < stride < addresses.badaddr:
            raise SelectionError("invalid_data_size", "IDA did not provide a usable size for this definition.")
        if tif.is_varstruct():
            if "size" not in layout:
                raise SelectionError("invalid_data_size", "Provide the full size of one variable-size instance.")
            units, remainder = divmod(int(layout["size"]), octets_per_cell)
            if remainder or units < stride:
                raise SelectionError("invalid_data_size", "The instance size must fit whole IDB cells and contain its fixed part.")
        else:
            if "size" in layout:
                raise SelectionError("invalid_data_size", "Use count for a fixed-size definition.")
            units = stride * int(layout.get("count", 1))
    else:
        flags = getattr(ida_bytes, NUMERIC_DATA_FLAGS[kind])()
        stride = ida_bytes.get_data_elsize(start, flags)
        if not 0 < stride < addresses.badaddr:
            raise SelectionError("unsupported_data_kind", f"IDA does not provide a usable size for {kind} at this address.")
        units = stride * int(layout.get("count", 1))
    end = start + units
    if not start < end <= min(segment.end_ea, addresses.badaddr) or not ida_bytes.is_mapped(end - 1):
        raise SelectionError("invalid_data_range", "The data item must fit within its starting IDB segment.",
                             address=addresses.coordinate(start))
    return _DataMarkup(end, flags, tid, strtype, string_size)


@dataclass
class DataEdit:
    item: DataItem | None = None
    changed: bool | None = False
    unknown: list[tuple[int, int]] = field(default_factory=list)
    unverified: list[tuple[int, int]] = field(default_factory=list)
    stopped_at: int | None = None
    failure: tuple[str, str] | None = None
    failure_details: dict = field(default_factory=dict)


def _read_make_data_result(
    addresses: ImageAddresses, start: int, plan: _DataMarkup, original: list[DefinedItem], result: DataEdit,
    observation,
):
    low = min(start, original[0].start) if original else start
    high = max(plan.end, original[-1].end) if original else plan.end
    layout = observe_layout(addresses, original, coverage=(low, high), target=start, observation=observation)
    result.changed, result.unknown, result.unverified = layout.changed, layout.unknown, layout.unverified
    errors = [layout.error[1]] if layout.error is not None else []

    try:
        if layout.target is not None and not layout.target.code:
            result.item = DataItem(layout.target.start, layout.target.end, layout.target.flags)
        elif layout.target is None and any(left <= start < right for left, right in layout.unverified):
            result.item = data_item_at(start)
        if result.failure is None and not errors and not plan.matches(result.item, start):
            result.failure = ("data_create_unconfirmed", f"IDA did not confirm the requested data item at {start:#x}.")
            result.stopped_at = start
    except Exception as exc:
        result.unverified = merge_intervals([*result.unverified, (start, plan.end)])
        errors.append(f"Could not read back the data item at {start:#x}. {exc}".rstrip())
    if errors:
        message = " ".join(errors)
        if result.failure is not None:
            code, cause = result.failure
            result.failure = (code, f"{cause} {message}")
        else:
            result.failure = ("data_create_unconfirmed", message)
            result.stopped_at = start


def make_data(
    addresses: ImageAddresses, start: int, layout: dict, replace: tuple[int, int] | None, undo: EditUndo,
    *, observation=None,
) -> DataEdit:
    """Create one data item after validating complete conflicts and its native shape."""
    import ida_bytes

    plan = _data_markup(addresses, start, layout)
    before = data_item_at(start)
    if plan.matches(before, start):
        return DataEdit(item=before)
    original = list(iter_defined_items(addresses, start, plan.end))
    check_replacement(addresses, start, plan.end, original, replace, kind="data item")

    result = DataEdit()
    attempted = False
    point = start
    try:
        for item in original:
            point = item.start
            live = list(iter_defined_items(addresses, item.start, item.end))
            if not live:
                continue
            if matches_item_layout(item, live) is False:
                raise SelectionError("replace_conflict", f"The item at {point:#x} changed before replacement.")
            require_no_function_entry(addresses, item)
            interior_start, interior_end = max(start + 1, item.start), min(plan.end, item.end)
            if interior_start < interior_end:
                protect_interior_annotations(addresses, interior_start - 1, interior_end, kind="data item")
            undo.before_write(f"Make data at {start:#x}")
            attempted = True
            remove_defined_item(addresses, item, "replace")
        point = start
        if next(iter_defined_items(addresses, start, plan.end), None) is not None:
            raise SelectionError("replace_conflict", "Other markup now overlaps the requested data item.")
        if _data_markup(addresses, start, layout) != plan:
            raise SelectionError("replace_conflict", "The requested data geometry changed before creation.")
        protect_interior_annotations(addresses, start, plan.end, kind="data item")
        undo.before_write(f"Make data at {start:#x}")
        attempted = True
        if plan.string_type is not None:
            accepted = ida_bytes.create_strlit(start, plan.string_size, plan.string_type)
        else:
            accepted = ida_bytes.create_data(start, plan.flags, plan.end - start, plan.tid)
        if not accepted:
            raise SelectionError("data_create_rejected", f"IDA reported failure while creating the data item at {start:#x}.")
    except Exception as exc:
        result.stopped_at = point
        if isinstance(exc, SelectionError):
            result.failure = (exc.code, str(exc))
            result.failure_details = exc.details
        else:
            result.failure = ("make_data_failed", str(exc) or f"Could not make data at {point:#x}.")
    if attempted:
        _read_make_data_result(addresses, start, plan, original, result, observation)
    return result
