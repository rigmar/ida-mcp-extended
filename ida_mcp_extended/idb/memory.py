"""Read address coverage and octets from the IDB, and search initialized octets."""

from collections.abc import Iterator
import re

from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.addresses import ImageAddresses
from ida_mcp_extended.idb.listing import iter_segment_info, iter_segment_spans
from ida_mcp_extended.input_numbers import SAFE_JSON_INTEGER


BYTE_PATTERN_SYNTAX = r"^\s*(?:\?\s+)*[0-9a-fA-F]{2}(?:\s+(?:[0-9a-fA-F]{2}|\?))*\s*(?![\s\S])"
BYTE_BLOCK_SIZE = 64 * 1024
_ROW_SIZE = 64
# The span length counts IDA address units.
UnitSpan = tuple[int, int, str, bytes | None, int]


def octets_are_loaded(mask: bytes, size: int) -> bool:
    """Check that the SDK marked every requested octet as initialized."""
    required = (1 << size) - 1
    return int.from_bytes(mask[:(size + 7) // 8], "little") & required == required


def _read_block(ea: int, size: int, bits: int) -> tuple[bytes, bytes]:
    import ida_bytes

    mask_size = (size + 7) // 8
    result = ida_bytes.get_bytes_and_mask(ea, size, ida_bytes.GMB_READALL)
    if result is None or len(result[0]) != size or len(result[1]) < mask_size:
        raise SelectionError("source_unavailable", f"IDA did not supply the byte buffer and initialization mask at {ea:#x}.",
                             native_ea=hex(ea), width_bits=bits)
    return result


def read_block_spans(
    ea: int, units: int, bits: int, stride: int, *, require_first: bool = True,
) -> Iterator[UnitSpan]:
    """Read one bounded block and yield its initialized and uninitialized runs."""
    data, mask = _read_block(ea, units * stride, bits)
    size = len(data)
    if octets_are_loaded(mask, size):
        yield ea, units, "loaded", data, bits
        return

    unit_mask = (1 << stride) - 1
    first = 0
    loaded = bool(mask[0] & 1)
    for i in range(units):
        offset = i * stride
        if stride == 1:
            present = (mask[i >> 3] >> (i & 7)) & 1
        else:
            index, shift = divmod(offset, 8)
            end = (offset + stride + 7) // 8
            present = (int.from_bytes(mask[index:end], "little") >> shift) & unit_mask
        if (i == 0 and require_first and not present) or present not in (0, unit_mask):
            raise SelectionError("source_unavailable", "IDA did not confirm the octets of this address unit.",
                                 native_ea=hex(ea + i), width_bits=bits)
        if bool(present) != loaded:
            yield (ea + first, i - first, "loaded" if loaded else "unloaded",
                   data[first * stride:offset] if loaded else None, bits)
            first, loaded = i, bool(present)
    yield (ea + first, units - first, "loaded" if loaded else "unloaded",
           data[first * stride:] if loaded else None, bits)


def _iter_mapped_spans(ea: int, end: int, bits: int, stride: int) -> Iterator[UnitSpan]:
    import ida_bytes

    while ea < end:
        if not ida_bytes.has_value(ida_bytes.get_flags_ex(ea, ida_bytes.GFE_IDB_VALUE)):
            following = min(ida_bytes.next_inited(ea, end), end)
            if following <= ea:
                raise SelectionError("source_unavailable", "IDA initialized byte iteration did not advance.",
                                     native_ea=hex(ea))
            yield ea, following - ea, "unloaded", None, bits
        else:
            units = min(end - ea, max(1, BYTE_BLOCK_SIZE // stride))
            following = ea + units
            yield from read_block_spans(ea, units, bits, stride)
        ea = following


def _iter_region(ea: int, end: int, bits: int, stride: int) -> Iterator[UnitSpan]:
    import ida_bytes

    while ea < end:
        if ida_bytes.is_mapped(ea):
            chunk = ida_bytes.chunk_start(ea)
            stop = min(end, chunk + ida_bytes.chunk_size(ea))
            if not chunk <= ea < stop:
                raise SelectionError("source_unavailable", "IDA did not confirm the mapped memory boundary.",
                                     native_ea=hex(ea))
            yield from _iter_mapped_spans(ea, stop, bits, stride)
        else:
            stop = min(end, ida_bytes.next_addr(ea))
            if stop <= ea:
                raise SelectionError("source_unavailable", "IDA mapped address iteration did not advance.",
                                     native_ea=hex(ea))
            yield ea, stop - ea, "unmapped", None, bits
        ea = stop


def _iter_areas(start: int, end: int) -> Iterator[tuple[int, int]]:
    cursor = start
    # Width depends on segment type. Flag chunks can also exist outside listing segments.
    for first, stop, _ in iter_segment_info(start, end):
        if cursor < first:
            yield cursor, first
        yield first, stop
        cursor = stop
    if cursor < end:
        yield cursor, end


def _iter_regions(start: int, size: int, badaddr: int) -> Iterator[UnitSpan]:
    import ida_bytes

    for ea, end in _iter_areas(start, min(start + size, badaddr)):
        bits, stride = ida_bytes.nbits(ea), ida_bytes.bytesize(ea)
        if bits < 1:
            raise SelectionError("unsupported_address_unit", "Reading this address unit width is not supported.",
                                 native_ea=hex(ea), width_bits=bits)
        end = min(end, ea + (size + stride - 1) // stride)
        yield from _iter_region(ea, end, bits, stride)
        size -= (end - ea) * stride
        if size <= 0:
            return
    raise SelectionError("invalid_scope", "The byte range exceeds IDA's address space.", native_ea=hex(start))


def _coalesce_unavailable(spans: Iterator[UnitSpan]) -> Iterator[UnitSpan]:
    pending: UnitSpan | None = None
    for ea, units, state, data, bits in spans:
        if pending is not None:
            first, count, previous, _, previous_bits = pending
            if state == previous and bits == previous_bits and first + count == ea:
                pending = first, count + units, state, None, bits
                continue
            yield pending
            pending = None
        if data is None:
            pending = ea, units, state, None, bits
        else:
            yield ea, units, state, data, bits
    if pending is not None:
        yield pending


def _format_rows(addresses: ImageAddresses, spans: Iterator[UnitSpan], remaining: int) -> Iterator[dict]:
    for ea, units, state, data, bits in spans:
        stride = (bits + 7) // 8
        size = min(remaining, units * stride)
        fields: dict[str, str | int] = {"kind": "bytes", "state": state}
        if bits != 8:
            fields["unit_bits"] = bits
        if data is None:
            yield {**fields, "address": addresses.coordinate(ea), "size": size}
        else:
            # Start every row on an address unit, even if its width does not divide _ROW_SIZE.
            row_size = max(1, _ROW_SIZE // stride) * stride
            for offset in range(0, size, row_size):
                line = data[offset:min(size, offset + row_size)]
                yield {**fields, "address": addresses.coordinate(ea + offset // stride), "size": len(line),
                       "hex": line.hex(" ")}
        remaining -= size


def bytes_rows(addresses: ImageAddresses, address: dict, size: int) -> Iterator[dict]:
    if type(size) is not int or not 1 <= size <= SAFE_JSON_INTEGER:
        raise SelectionError("invalid_scope", "Expected a positive octet count within the safe JSON integer range.")
    start = addresses.resolve_boundary(address)
    if not 0 <= start < addresses.badaddr:
        raise SelectionError("invalid_scope", "The byte range exceeds IDA's address space.", native_ea=hex(start))
    spans = _coalesce_unavailable(_iter_regions(start, size, addresses.badaddr))
    return _format_rows(addresses, spans, size)


def compile_byte_pattern(pattern: str) -> tuple[re.Pattern[bytes], int]:
    tokens = pattern.split()
    if not tokens or all(token == "?" for token in tokens) or any(
        token != "?" and re.fullmatch(r"[0-9a-fA-F]{2}", token) is None for token in tokens
    ):
        raise ValueError("A byte pattern requires two-digit hex octets or ? tokens and at least one exact octet.")
    expression = b"".join(b"." if token == "?" else re.escape(bytes.fromhex(token)) for token in tokens)
    return re.compile(expression, re.DOTALL), len(tokens)


def _loaded_octet_chunks(start: int, end: int) -> Iterator[tuple[int, bytes]]:
    import ida_bytes

    for ea, stop in iter_segment_spans(start, end, exclude_debug=True):
        if ida_bytes.nbits(ea) != 8:
            continue
        while ea < stop:
            if not ida_bytes.is_loaded(ea):
                following = ida_bytes.next_inited(ea, stop)
                if following <= ea:
                    raise ValueError(f"IDA initialized byte iteration did not advance at {ea:#x}.")
                ea = following
                if ea >= stop:
                    break
            size = min(stop - ea, BYTE_BLOCK_SIZE)
            for first, _, _, data, _ in read_block_spans(ea, size, 8, 1, require_first=False):
                if data is not None:
                    yield first, data
            ea += size


def iter_byte_matches(
    addresses: ImageAddresses, start: int, end: int, pattern: re.Pattern[bytes], size: int,
) -> Iterator[dict]:
    if end - start < size:
        return
    carry = b""
    previous_end = start
    for ea, chunk in _loaded_octet_chunks(start, end):
        if ea != previous_end:
            carry = b""
        base = ea - len(carry)
        data = carry + chunk
        cursor = 0
        while match := pattern.search(data, cursor):
            first, last = base + match.start(), base + match.end()
            extent = addresses.extent(first, last)
            if extent["end"] is None:
                extent["end"] = {"native_ea": hex(last)}
            yield {"kind": "byte_match", **extent, "bytes": match.group().hex(" ")}
            cursor = match.start() + 1
        # A match can extend into the next continuous chunk. Stay short of a full match.
        keep = min(size - 1, len(data))
        carry = data[len(data) - keep:]
        previous_end = ea + len(chunk)
