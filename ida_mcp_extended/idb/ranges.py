"""Half-open spans in the caller's units (address units, bytes, or bits)."""

from collections.abc import Iterable, Iterator


def merge_intervals(intervals: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    merged = []
    for start, end in sorted(intervals):
        if start >= end:
            continue
        if merged and start <= merged[-1][1]:
            merged[-1] = merged[-1][0], max(end, merged[-1][1])
        else:
            merged.append((start, end))
    return merged


def gaps(start: int, end: int, occupied: Iterable[tuple[int, int]]) -> Iterator[tuple[int, int]]:
    """Yield uncovered parts of [start, end); occupied spans are in start order."""
    cursor = start
    for low, high in occupied:
        if high <= low:
            continue
        if low >= end:
            break
        if cursor < low:
            yield cursor, low
        cursor = max(cursor, high)
        if cursor >= end:
            return
    if cursor < end:
        yield cursor, end
