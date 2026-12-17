"""SDK codec for ordinal and legacy name records in the HRPT $ VTables netnode."""

from __future__ import annotations

import json
import zlib

import ida_netnode


BLOB_SIZE = 1024
NODE_NAME = "$ VTables"


class NetnodeCorruptError(RuntimeError):
    """An existing selected record cannot be interpreted without data loss."""


class _MissingRecord(KeyError):
    """Only our proved absence can become get(default); native errors cannot."""


class NetnodeWriteError(RuntimeError):
    """A native write refused or readback disagreed; the write may be partial.

    committed says the new logical representation was successfully published,
    not that cleanup or persistence to disk finished. False is not a rollback
    guarantee. A false native result is reported immediately without more SDK
    calls, just like an exception from a native call.
    """

    def __init__(self, key, stage: str, committed: bool = False):
        self.key = key
        self.stage = stage
        self.committed = committed
        self.partial_possible = True
        super().__init__(
            f"Storage write failed: key={key!r}, stage={stage}, committed={committed}"
        )


def _checked(result, key, stage: str, committed: bool = False) -> None:
    if not result:
        raise NetnodeWriteError(key, stage, committed)


def _key(value) -> None:
    # bool is an int subclass, but silently aliasing True to ordinal 1 is unsafe.
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise TypeError("Storage keys must be integers (not bool) or strings")
    if isinstance(value, str):
        if "\0" in value:
            raise ValueError("Storage keys cannot contain NUL")
        value.encode("utf-8", errors="strict")
    elif not 0 <= value < ida_netnode.BADNODE:
        raise ValueError("Integer storage key is outside the nodeidx_t domain")


def _encode(value) -> bytes:
    if value is None:
        raise TypeError("Top-level None is not supported; nested JSON null is supported")
    # ASCII escaping also preserves lone surrogates as valid JSON/UTF-8 bytes.
    return zlib.compress(json.dumps(value, ensure_ascii=True).encode("utf-8"))


def _decode(data: bytes, key, *, trailing: bool = False):
    """Return a JSON value and the compressed stream's exact byte length.

    Legacy blobs can be physically adjacent. getblob may then include the next
    stream; the first completed zlib stream is the selected logical value.
    """
    try:
        decoder = zlib.decompressobj()
        plain = decoder.decompress(data) + decoder.flush()
        if not decoder.eof or (decoder.unused_data and not trailing):
            raise ValueError("incomplete or trailing compressed stream")
        value = json.loads(plain.decode("utf-8", errors="strict"))
        if not isinstance(value, list):
            raise ValueError("expected a slot vector")
        return value, len(data) - len(decoder.unused_data)
    except (zlib.error, UnicodeError, ValueError, TypeError) as error:
        raise NetnodeCorruptError(f"Invalid compressed JSON at {key!r}") from error


def _link_index(raw, key) -> int:
    # The actual wire format is ASCII decimal, not binary nodeidx_t or JSON.
    if not isinstance(raw, bytes) or not raw or not all(48 <= b <= 57 for b in raw):
        raise NetnodeCorruptError(f"Invalid decimal blob link at {key!r}")
    slot = int(raw)
    if slot >= ida_netnode.BADNODE:
        raise NetnodeCorruptError(f"Blob index outside nodeidx_t at {key!r}")
    return slot


def _indices(node, tag=None):
    args = () if tag is None else (tag,)
    index = node.supfirst(*args)
    previous = -1
    while index not in (None, ida_netnode.BADNODE):
        if not isinstance(index, int) or index <= previous:
            raise NetnodeCorruptError("Invalid supval enumeration")
        yield index
        previous = index
        index = node.supnext(index, *args)


def _hashes(node, tag=None):
    args = () if tag is None else (tag,)
    key = node.hashfirst(*args)
    seen = set()
    while key not in (None, ida_netnode.BADNODE):
        if not isinstance(key, str) or key in seen:
            raise NetnodeCorruptError("Invalid hashval enumeration")
        seen.add(key)
        yield key
        key = node.hashnext(key, *args)


class Netnode:
    """A small dict-like adapter over the established HRPT storage format.

    Name resolution is fresh for each operation; no native handle survives a
    close/open lifetime. Reading a missing node never creates it. There is no
    kill/clear/rebuild operation: callers can only alter individual records.
    """

    def _open(self, create: bool = False):
        node = ida_netnode.netnode(NODE_NAME, 0, create)
        if node.index() == ida_netnode.BADNODE:
            if create:
                raise NetnodeWriteError(NODE_NAME, "create_node")
            return None
        return node

    @staticmethod
    def _access(node, key):
        if isinstance(key, str):
            return node.hashval, node.hashset, node.hashdel, "O", "N"
        return node.supval, node.supset, node.supdel, "P", "M"

    def _record(self, node, key):
        read, _, _, link_tag, blob_tag = self._access(node, key)
        link = read(key, link_tag)
        if link is not None:
            slot = _link_index(link, key)
            data = node.getblob(slot, blob_tag)
            if data is None:
                raise NetnodeCorruptError(f"Missing blob at {key!r}: {slot}")
            value, used = _decode(data, key, trailing=True)
            return value, slot, data[:used]
        data = read(key)
        if data is None:
            raise _MissingRecord(key)
        return _decode(data, key)[0], None, data

    def __getitem__(self, key):
        _key(key)
        node = self._open()
        if node is None:
            raise _MissingRecord(key)
        return self._record(node, key)[0]

    def get(self, key, default=None):
        try:
            return self[key]
        except _MissingRecord:
            return default

    def _retirement(self, node, key, slot, compressed):
        """Preflight the exact owned supvals before changing a selected record.

        A valid peer link protects its entire blob, including same-slot aliases.
        Unrelated invalid links are not decoded as selected records. The zlib
        boundary limits cleanup independently of a corrupt neighbour's link.
        """
        if slot is None:
            return []
        read, _, _, link_tag, blob_tag = self._access(node, key)
        peers = _hashes(node, link_tag) if isinstance(key, str) else _indices(node, link_tag)
        boundary = ida_netnode.BADNODE
        for peer in peers:
            if peer == key:
                continue
            raw = read(peer, link_tag)
            try:
                start = _link_index(raw, peer)
            except NetnodeCorruptError:
                continue
            if start == slot:
                return []
            if start > slot:
                boundary = min(boundary, start)
        result = []
        remaining = compressed
        cursor = slot
        while remaining:
            if cursor >= boundary:
                raise NetnodeCorruptError(f"Overlapping blob records at {key!r}")
            cell = node.supval(cursor, blob_tag)
            if not cell or not remaining.startswith(cell):
                raise NetnodeCorruptError(f"Unsupported blob chunk geometry at {key!r}")
            result.append(cursor)
            remaining = remaining[len(cell):]
            cursor += 1
        return result

    @staticmethod
    def _retire(node, cells, tag, key):
        for index in cells:
            _checked(node.supdel(index, tag), key, "retire_blob", True)

    def __setitem__(self, key, value):
        _key(key)
        data = _encode(value)  # All local serialization errors precede creation.
        node = self._open(create=True)
        read, write, delete, link_tag, blob_tag = self._access(node, key)
        try:
            _, old_slot, old_data = self._record(node, key)
        except _MissingRecord:
            old_slot, old_data = None, None
        retire = self._retirement(node, key, old_slot, old_data)
        old_small = read(key)
        if len(data) > BLOB_SIZE:
            last = node.suplast(blob_tag)
            slot = 0 if last in (None, ida_netnode.BADNODE) else last + 2
            # Leave a gap even when a historical neighbour had no gap.
            cells = (len(data) + BLOB_SIZE - 1) // BLOB_SIZE
            if slot < 0 or slot + cells >= ida_netnode.BADNODE:
                raise NetnodeWriteError(key, "blob_index_exhausted")
            _checked(node.setblob(data, slot, blob_tag), key, "prepare_blob")
            prepared = node.getblob(slot, blob_tag)
            if prepared != data:
                raise NetnodeWriteError(key, "verify_prepared_blob")
            _checked(write(key, str(slot).encode("ascii"), link_tag), key, "publish_blob")
            if read(key, link_tag) != str(slot).encode("ascii"):
                raise NetnodeWriteError(key, "verify_blob_link", True)
            if old_small is not None:
                _checked(delete(key), key, "remove_direct_value", True)
        else:
            _checked(write(key, data), key, "write_direct_value")
            if old_slot is not None:
                _checked(delete(key, link_tag), key, "publish_direct_value")
        self._retire(node, retire, blob_tag, key)
        # Read raw representation, not Python equality (JSON tuples/NaN differ).
        _, _, actual = self._record(node, key)
        if actual != data:
            raise NetnodeWriteError(key, "verify_value", True)

    def __delitem__(self, key):
        _key(key)
        node = self._open()
        if node is None:
            raise _MissingRecord(key)
        _, slot, data = self._record(node, key)
        retire = self._retirement(node, key, slot, data)
        read, _, delete, link_tag, blob_tag = self._access(node, key)
        if read(key) is not None:
            _checked(delete(key), key, "delete_direct_value")
        if slot is not None:
            _checked(delete(key, link_tag), key, "delete_blob_link")
        self._retire(node, retire, blob_tag, key)
