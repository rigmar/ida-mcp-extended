"""Read defined data items in IDB segments."""

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import cache
from typing import TYPE_CHECKING

from ida_mcp_extended.idb.address_types import read_address_type
from ida_mcp_extended.idb.addresses import ImageAddresses
from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.listing import iter_item_heads, iter_segment_spans
from ida_mcp_extended.idb.names import read_stored_global_name

if TYPE_CHECKING:
    from ida_segment import segment_info_t


NUMERIC_DATA_FLAGS = {
    "byte": "byte_flag", "word": "word_flag", "dword": "dword_flag", "qword": "qword_flag",
    "oword": "oword_flag", "yword": "yword_flag", "zword": "zword_flag",
    "float": "float_flag", "double": "double_flag", "tbyte": "tbyte_flag", "packed_real": "packreal_flag",
}


@cache
def _data_kind_predicates() -> tuple[tuple[Callable[[int], bool], str], ...]:
    import ida_bytes

    return (
        (ida_bytes.is_byte, "byte"), (ida_bytes.is_word, "word"), (ida_bytes.is_dword, "dword"),
        (ida_bytes.is_qword, "qword"), (ida_bytes.is_tbyte, "tbyte"), (ida_bytes.is_oword, "oword"),
        (ida_bytes.is_yword, "yword"), (ida_bytes.is_zword, "zword"),
        (ida_bytes.is_float, "float"), (ida_bytes.is_double, "double"), (ida_bytes.is_pack_real, "packed_real"),
        (ida_bytes.is_strlit, "string"), (ida_bytes.is_struct, "struct"),
        (ida_bytes.is_align, "alignment"), (ida_bytes.is_custom, "custom"),
    )


def data_kind(flags: int) -> str:
    return next((kind for predicate, kind in _data_kind_predicates() if predicate(flags)), "unknown")


def _terminator_byte(value: int | str | bytes) -> int:
    return (value if isinstance(value, int) else ord(value)) & 0xFF


def string_type_at(head: int) -> int | None:
    """Return the full 32-bit IDA string format; zero is a valid terminated string."""
    import ida_nalt

    value = ida_nalt.get_str_type(head) & 0xFFFFFFFF
    return None if value == 0xFFFFFFFF else value


def _string_layout(head: int) -> str:
    import ida_nalt

    strtype = string_type_at(head)
    if strtype is None:
        return "string"
    if strtype >= 0x80000000:
        strtype -= 0x100000000

    details = []
    encoding = ida_nalt.encoding_from_strtype(strtype)
    if encoding:
        details.append(encoding)
    unit_size = ida_nalt.get_strtype_bpu(strtype)
    if not encoding or ida_nalt.get_encoding_bpu_by_name(encoding) != unit_size:
        details.append(f"{unit_size}-byte code units")
    code = ida_nalt.get_str_type_code(strtype)
    kind = (code & ida_nalt.STRLYT_MASK) >> ida_nalt.STRLYT_SHIFT
    if kind == ida_nalt.STRLYT_TERMCHR:
        first = _terminator_byte(ida_nalt.get_str_term1(strtype))
        second = _terminator_byte(ida_nalt.get_str_term2(strtype))
        if second:
            details.append(f"terminated by 0x{first:02x} or 0x{second:02x}")
        elif first:
            details.append(f"terminated by 0x{first:02x}")
        else:
            details.append("terminated")
    elif kind in (ida_nalt.STRLYT_PASCAL1, ida_nalt.STRLYT_PASCAL2, ida_nalt.STRLYT_PASCAL4):
        prefix = ida_nalt.get_str_type_prefix_length(strtype)
        details.append(f"{prefix}-byte length prefix")
    elif kind == ida_nalt.STRLYT_DECOMP:
        details.append("decompiler-generated")
    return f"string ({', '.join(details)})" if details else "string"


@dataclass(frozen=True)
class DataItem:
    head: int
    end: int
    flags: int

    @property
    def size(self) -> int:
        """Return the size of the whole item in physical octets."""
        return self.octet_offset(self.end)

    def octet_offset(self, ea: int) -> int:
        import ida_bytes

        return (ea - self.head) * ida_bytes.bytesize(self.head)

    def name(self) -> str | None:
        return read_stored_global_name(self.head)

    def identity(self, addresses: ImageAddresses, name: str | None, *, address: dict | None = None) -> dict:
        if address is None:
            address = addresses.coordinate(self.head)
        return {"address": address, "name": name}

    def stored_type(self) -> str | None:
        type_info = read_address_type(self.head)
        return type_info.dstr() if type_info is not None else None

    def _fixed_array_shape(self) -> tuple[int, int]:
        """Return the element size in IDA units and the fixed element count."""
        import ida_bytes

        units = self.end - self.head
        stride = ida_bytes.get_data_elsize(self.head, self.flags)
        if 0 < stride < units and units % stride == 0 and ida_bytes.is_varsize_item(self.head, self.flags) == 0:
            return stride, units // stride
        return units, 1

    def shape(self) -> tuple[str, str | None, int, int]:
        """Return the kind, custom name, element stride in IDA units and element count."""
        kind = data_kind(self.flags)
        custom_name = None
        fixed_width = kind not in ("string", "alignment", "unknown")
        if kind == "custom":
            custom_name, fixed_width = self._custom_type()
        if fixed_width:
            element_units, count = self._fixed_array_shape()
            return kind, custom_name, element_units, count
        return kind, custom_name, self.end - self.head, 1

    def layout(self) -> str:
        kind, custom_name, _, element_count = self.shape()
        if kind == "string":
            return _string_layout(self.head)
        if kind == "custom":
            kind = custom_name or kind
        elif kind == "struct":
            kind = self._structure_layout()
        return f"{kind}[{element_count}]" if element_count > 1 else kind

    def _custom_type(self) -> tuple[str | None, bool]:
        import ida_bytes
        import ida_nalt

        opinfo = ida_nalt.opinfo_t()
        if ida_bytes.get_opinfo(opinfo, self.head, 0, self.flags) is None or opinfo.cd.dtid <= 0:
            return None, False
        registered = ida_bytes.get_custom_data_type(opinfo.cd.dtid)
        if registered is None:
            return None, False
        return registered.name or None, registered.value_size > 0

    def structure_tid(self) -> int | None:
        import ida_bytes
        import ida_nalt
        from ida_idaapi import BADADDR

        opinfo = ida_nalt.opinfo_t()
        if ida_bytes.get_opinfo(opinfo, self.head, 0, self.flags) is None or not 0 <= opinfo.tid < BADADDR:
            return None
        return opinfo.tid

    def _structure_layout(self) -> str:
        import ida_typeinf

        tid = self.structure_tid()
        if tid is None:
            return "unresolved struct or union"
        type_info = ida_typeinf.tinfo_t()
        if not type_info.get_type_by_tid(tid) or not type_info.is_udt():
            return "unresolved struct or union"
        kind = "union" if type_info.is_union() else "struct"
        name = ida_typeinf.get_tid_name(tid)
        return f"{kind} {name}" if name else kind

    def has_data(self) -> bool:
        import ida_bytes

        if ida_bytes.has_value(ida_bytes.get_flags_ex(self.head, ida_bytes.GFE_IDB_VALUE)):
            return True
        return self.head < ida_bytes.next_inited(self.head, self.end) < self.end

    def card(self, address: dict, *, input_ea: int) -> dict:
        import ida_bytes

        card = {"address": address, "size": self.size, "type": self.stored_type(),
                "layout": self.layout(), "has_data": self.has_data()}
        if input_ea > self.head:
            card["offset_in_item"] = self.octet_offset(input_ea)
        if (name := self.name()) is not None:
            card["name"] = name
        if (bits := ida_bytes.nbits(self.head)) != 8:
            card["unit_bits"] = bits
        return card


def _read_head(head: int, flags: int) -> DataItem | None:
    import ida_bytes
    from ida_idaapi import BADADDR

    if not ida_bytes.is_data(flags):
        return None
    end = ida_bytes.get_item_end(head)
    if not head < end <= BADADDR:
        raise ValueError(f"IDA returned an invalid data item end at {head:#x}.")
    return DataItem(head, end, flags)


def _read_item_at(ea: int) -> DataItem | None:
    import ida_bytes
    from ida_idaapi import BADADDR

    if not 0 <= ea < BADADDR:
        return None
    head = ida_bytes.get_item_head(ea)
    if not 0 <= head <= ea:
        return None
    item = _read_head(head, ida_bytes.get_flags(head))
    if item is None or ea >= item.end:
        return None
    return item


def data_item_at(ea: int) -> DataItem | None:
    """Resolve a current data head, including when ea points inside its tail."""
    item = _read_item_at(ea)
    return item if item is not None and ImageAddresses.segment_info(item.head) is not None else None


@dataclass(frozen=True)
class DataSelection:
    item: DataItem
    input_ea: int
    head_segment: "segment_info_t"
    head_rva_confirmed: bool

    def head_address(self, addresses: ImageAddresses) -> dict[str, str]:
        head = self.item.head
        if self.head_rva_confirmed:
            return addresses.coordinate_from_rva(head - addresses.base)
        address = addresses.coordinate(head, segment=self.head_segment)
        assert address is not None
        return address


def select_data_item(addresses: ImageAddresses, coordinate: dict, *, exact: bool = False) -> DataSelection:
    ea, input_segment = addresses.resolve_with_segment(coordinate)
    item = _read_item_at(ea)
    if item is not None:
        if exact and item.head != ea:
            raise SelectionError("invalid_target", "Select the exact head of a defined data item.",
                                 address=coordinate, data_head=addresses.coordinate(item.head))
        if input_segment is not None and item.head == ea:
            return DataSelection(item, ea, input_segment, True)

        # A data head can precede the selected EA but cannot follow it.
        head_segment = input_segment
        if head_segment is None or item.head < head_segment.start_ea:
            head_segment = addresses.segment_info(item.head)
        if head_segment is not None:
            return DataSelection(item, ea, head_segment, False)

    input_place = (addresses.coordinate_from_rva(ea - addresses.base) if input_segment is not None
                   else addresses.coordinate(ea))
    raise SelectionError("not_found", "No defined data item contains the specified address.", input_place=input_place)


def iter_data_items() -> Iterator[DataItem]:
    """Walk segment heads in native address order, including uninitialized items."""
    for start, end in iter_segment_spans():
        for ea, flags in iter_item_heads(start, end):
            item = _read_head(ea, flags)
            if item is not None:
                yield item
