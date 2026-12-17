"""Materialize owner-thread rows and page their immutable wire snapshot."""

from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from io import BytesIO
import json

from ida_mcp_extended.outcome import Outcome, ok
from ida_mcp_extended.transport.protocol import encode_message


PageFits = Callable[[list, int | None, int | None], bool]


@dataclass(frozen=True)
class ResultRows:
    """A row iterable to materialize while still on the IDB owner thread."""

    rows: Iterable[object]


def materialize_rows(outcome: Outcome) -> Outcome:
    result = outcome.result
    if outcome.status != "ok" or not isinstance(result, ResultRows):
        return outcome
    with BytesIO() as data:
        for row in result.rows:
            data.write(encode_message(row))
            data.write(b"\n")
        return ok(PagedResult(data.getvalue()))


@dataclass(frozen=True, eq=False, repr=False)
class PagedResult:
    """An immutable NDJSON snapshot. Cursors are byte offsets in the snapshot."""

    data: bytes

    def __post_init__(self):
        if self.data and not self.data.endswith(b"\n"):
            raise ValueError("The row result ended without a complete line.")


def _page_end(data: bytes, start: int, max_bytes: int, fits: PageFits) -> int:
    rows = []
    ends = [start]
    while (offset := ends[-1]) < len(data):
        # Read a bounded group of complete rows. NDJSON length is just a
        # starting estimate; the rendered MCP reply decides whether it fits.
        end = data.rfind(b"\n", offset, offset + max_bytes) + 1
        if end <= offset:
            end = data.index(b"\n", offset) + 1
        for line in data[offset:end].splitlines(keepends=True):
            rows.append(json.loads(line))
            ends.append(ends[-1] + len(line))
        if not fits(rows, None, 0 if start else None):
            break
        if end == len(data):
            return end

    # Split only between records. A single oversized row is sent on its own.
    low, high = 1, len(rows) - 1
    while low < high:
        middle = (low + high + 1) // 2
        stop = ends[middle]
        # Even before partitioning the tail, its byte count bounds the number
        # of decimal digits we need to reserve for remaining_pages.
        if fits(rows[:middle], stop, len(data) - stop):
            low = middle
        else:
            high = middle - 1
    return ends[low]


def prepare_page_blocks(result: PagedResult, max_bytes: int, fits: PageFits) -> tuple[list, int, deque[bytes]]:
    """Fit whole rows to this client's reply budget; retain only the continuation blocks."""
    if max_bytes <= 0:
        raise ValueError("Page byte budget must be positive.")
    data = result.data
    blocks: deque[bytes] = deque()
    start = 0
    while start < len(data):
        end = _page_end(data, start, max_bytes, fits)
        blocks.append(data[start:end])
        start = end
    first = blocks.popleft() if blocks else b""
    return decode_page_block(first), len(first), blocks


def decode_page_block(block: bytes) -> list:
    return [json.loads(row) for row in block.split(b"\n")[:-1]]
