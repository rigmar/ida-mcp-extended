"""Verify and change physical instruction markup in the current IDB."""

from collections.abc import Iterator
from dataclasses import dataclass, field
from heapq import merge

from ida_mcp_extended.idb import EditUndo, SelectionError
from ida_mcp_extended.idb.addresses import ImageAddresses
from ida_mcp_extended.idb.data import DataItem, data_kind, string_type_at
from ida_mcp_extended.idb.functions import is_exact_function_entry, read_exact_function_entry
from ida_mcp_extended.idb.listing import SegmentWalkError, decode_instruction, first_segment_gap
from ida_mcp_extended.idb.names import read_stored_global_name
from ida_mcp_extended.idb.ranges import gaps, merge_intervals
from ida_mcp_extended.idb.receipts import record_change


@dataclass(frozen=True, slots=True)
class DefinedItem:
    start: int
    end: int
    code: bool
    flags: int = field(default=0, compare=False)
    layout_id: int | None = field(default=None, compare=False)

    @classmethod
    def read(cls, start: int, end: int, flags: int) -> "DefinedItem":
        import ida_bytes

        layout_id = None
        try:
            if ida_bytes.is_struct(flags):
                layout_id = DataItem(start, end, flags).structure_tid()
            elif ida_bytes.is_strlit(flags):
                layout_id = string_type_at(start)
        except Exception:
            # The head, extent and data kind remain observable without the ID.
            pass
        return cls(start, end, ida_bytes.is_code(flags), flags, layout_id)


def iter_defined_items(addresses: ImageAddresses, start: int, end: int) -> Iterator[DefinedItem]:
    """Walk defined items intersecting a range, including the first item's tail."""
    import ida_bytes

    point = start
    while point < end:
        flags = ida_bytes.get_flags(point)
        if ida_bytes.is_head(flags) or ida_bytes.is_tail(flags):
            head = ida_bytes.get_item_head(point)
            if not 0 <= head <= point:
                raise SelectionError("source_unavailable", f"IDA returned an invalid item head at {point:#x}.",
                                     address=addresses.coordinate(point))
            head_flags = flags if head == point else ida_bytes.get_flags(head)
            stop = ida_bytes.get_item_end(head)
            if not ida_bytes.is_head(head_flags) or not point < stop <= addresses.badaddr:
                raise SelectionError("source_unavailable", f"IDA returned invalid item bounds at {point:#x}.",
                                     address=addresses.coordinate(point))
            yield DefinedItem.read(head, stop, head_flags)
            point = stop
        else:
            following = ida_bytes.next_head(point, end)
            if following <= point:
                raise SelectionError("source_unavailable", f"IDA item iteration stopped at {point:#x}.",
                                     address=addresses.coordinate(point))
            point = following


def _check_loaded(addresses: ImageAddresses, start: int, end: int):
    import ida_bytes

    for point in range(start, end):
        if not ida_bytes.is_mapped(point):
            raise SelectionError("source_unavailable", f"No IDB segment covers {point:#x}.",
                                 address=addresses.coordinate(point))
        if not ida_bytes.is_loaded(point):
            raise SelectionError("source_unavailable", f"The IDB cell at {point:#x} is uninitialized.",
                                 address=addresses.coordinate(point))


def protect_interior_annotations(addresses: ImageAddresses, start: int, end: int, *, kind: str = "instruction"):
    import ida_bytes

    name = ida_bytes.next_that(start, end, ida_bytes.has_user_name)
    comment = ida_bytes.next_that(start, end, ida_bytes.has_cmt)
    while start < comment < end and (not start < name < end or comment < name):
        for repeatable in (False, True):
            text = ida_bytes.get_cmt(comment, repeatable)
            if text:
                raise SelectionError("protected_annotation",
                                     f"An address comment at {comment:#x} would lie inside the new {kind}.",
                                     address=addresses.coordinate(comment), comment=text, repeatable=repeatable)
        following = ida_bytes.next_that(comment, end, ida_bytes.has_cmt)
        if following <= comment:
            raise SelectionError("source_unavailable", f"IDA comment iteration stopped at {comment:#x}.",
                                 address=addresses.coordinate(comment))
        comment = following
    if start < name < end:
        raise SelectionError("protected_annotation", f"A user name at {name:#x} would lie inside the new {kind}.",
                             address=addresses.coordinate(name), name=read_stored_global_name(name))


def require_no_function_entry(addresses: ImageAddresses, item: DefinedItem):
    import ida_funcs

    entry = item.start if is_exact_function_entry(item.start) else ida_funcs.get_next_func_ea(item.start)
    if item.start <= entry < item.end:
        info = read_exact_function_entry(entry)
        raise SelectionError("protected_function_entry", f"Removing this item would remove a function entry at {entry:#x}.",
                             address=addresses.coordinate(entry), name=info[1] if info is not None else None)


def replacement_covers(item: DefinedItem, replace: tuple[int, int] | None) -> bool:
    return replace is not None and replace[0] <= item.start and item.end <= replace[1]


def replacement_required(
    addresses: ImageAddresses, item: DefinedItem, required: tuple[int, int],
) -> SelectionError:
    return SelectionError("replace_required", f"The item at {item.start:#x} needs explicit replacement permission.",
                          conflict=markup_extent(addresses, item.start, item.end),
                           required_replace=markup_extent(addresses, *required))


def check_replacement(addresses: ImageAddresses, start: int, end: int, items: list[DefinedItem],
                      replace: tuple[int, int] | None, *, kind: str):
    """Check annotations and all function entries before permitting removal of any item."""
    protect_interior_annotations(addresses, start, end, kind=kind)
    for item in items:
        require_no_function_entry(addresses, item)
    for item in items:
        if not replacement_covers(item, replace):
            raise replacement_required(addresses, item, (items[0].start, items[-1].end))


def markup_extent(addresses: ImageAddresses, start: int, end: int) -> dict:
    extent = addresses.extent(start, end)
    if extent["end"] is None:
        extent["end"] = {"native_ea": hex(end)}
    return extent


def remove_defined_item(addresses: ImageAddresses, item: DefinedItem, action: str):
    import ida_bytes

    if not ida_bytes.del_items(item.start, ida_bytes.DELIT_SIMPLE | ida_bytes.DELIT_NOTRUNC, item.end - item.start):
        raise SelectionError(f"{action}_rejected", f"IDA reported failure while removing the item at {item.start:#x}.")
    if next(iter_defined_items(addresses, item.start, item.end), None) is not None:
        raise SelectionError(f"{action}_unconfirmed", f"Markup remains in the item range at {item.start:#x}.")


def iter_unknown_gaps(old: DefinedItem, items: list[DefinedItem]) -> Iterator[tuple[int, int]]:
    return gaps(old.start, old.end, ((item.start, item.end) for item in items))


def _instruction_end(addresses: ImageAddresses, point: int, end: int | None) -> int:
    import ida_ua

    _check_loaded(addresses, point, point + 1)
    # SDK 940 may keep the previous decode when an insn_t is reused at the same EA.
    stop = decode_instruction(addresses, point, ida_ua.insn_t())
    if end is not None and stop > end:
        message = f"The instruction at {point:#x} ends at {stop:#x}, beyond the checked boundary {end:#x}."
        raise SelectionError("invalid_range", message,
                             address=addresses.coordinate(point), decoded_end=markup_extent(addresses, point, stop)["end"])
    _check_loaded(addresses, point + 1, stop)
    return stop


def _plan(
    addresses: ImageAddresses, start: int, end: int | None, replace: tuple[int, int] | None,
) -> tuple[int, int, bool]:
    point, count = start, 0
    change_needed = False
    first_conflict = None
    low, high = addresses.badaddr, 0
    while end is None or point < end:
        stop = _instruction_end(addresses, point, end)
        items = list(iter_defined_items(addresses, point, stop))
        if items != [DefinedItem(point, stop, True)]:
            change_needed = True
            protect_interior_annotations(addresses, point, stop)
            for item in items:
                require_no_function_entry(addresses, item)
                low, high = min(low, item.start), max(high, item.end)
                if first_conflict is None and not replacement_covers(item, replace):
                    first_conflict = item
        count += 1
        point = stop
        if end is None:
            break
    if first_conflict is not None:
        raise replacement_required(addresses, first_conflict, (low, high))
    return point, count, change_needed


@dataclass
class CodeEdit:
    start: int
    end: int
    instruction_count: int
    changed: bool | None
    unknown: list[tuple[int, int]] = field(default_factory=list)
    unverified: list[tuple[int, int]] = field(default_factory=list)
    stopped_at: int | None = None
    attempted_end: int | None = None
    failure: tuple[str, str] | None = None
    failure_details: dict = field(default_factory=dict)


def _read_result(
    addresses: ImageAddresses, start: int, through: int,
    removals: list[DefinedItem], attempts: list[tuple[int, int]], observation,
) -> tuple[CodeEdit, str | None]:
    result = CodeEdit(start, start, 0, False)
    failed = []
    while result.end < through:
        point = result.end
        try:
            stop = _instruction_end(addresses, point, through)
            items = list(iter_defined_items(addresses, point, stop))
        except Exception as exc:
            failed.append(f"Could not confirm instruction markup at {point:#x}. {exc}".rstrip())
            break
        if items != [DefinedItem(point, stop, True)]:
            break
        result.end = stop
        result.instruction_count += 1

    layout = observe_layout(addresses, removals, attempts=attempts, observation=observation)
    result.changed, result.unknown, result.unverified = layout.changed, layout.unknown, layout.unverified
    if layout.error is not None:
        failed.append(layout.error[1])

    return result, " ".join(failed) if failed else None


def _formerly_unknown(attempts: list[tuple[int, int]], removed: list[DefinedItem]) -> Iterator[tuple[int, int]]:
    items = iter(removed)  # observe_layout already ordered the original items.
    old = next(items, None)
    for low, high in attempts:
        while old is not None and old.start < high:
            if old.end > low:
                if low < old.start:
                    yield low, old.start
                low = old.end
            if low >= high:
                break
            old = next(items, None)
        if low < high:
            yield low, high


def make_code(
    addresses: ImageAddresses, start: int, end: int | None, replace: tuple[int, int] | None, undo: EditUndo,
    *, observation=None,
) -> CodeEdit:
    import ida_ua

    end, count, change_needed = _plan(addresses, start, end, replace)
    if not change_needed:
        return CodeEdit(start, end, count, False)

    removals = []
    attempts = []
    failure = None
    failure_details = {}
    stopped_at = None
    attempted_end = start
    point = through = start
    while point < end:
        try:
            stop = _instruction_end(addresses, point, end)
            items = list(iter_defined_items(addresses, point, stop))
            if items == [DefinedItem(point, stop, True)]:
                point = through = stop
                continue
            while items:
                check_replacement(addresses, point, stop, items, replace, kind="instruction")
                if _instruction_end(addresses, point, end) != stop:
                    raise SelectionError("source_unavailable", f"Instruction boundaries changed at {point:#x}.")
                item = items[0]
                undo.before_write(f"Make code at {start:#x}")
                through = stop
                removals.append(item)
                attempted_end = max(attempted_end, item.end)
                remove_defined_item(addresses, item, "replace")
                items = list(iter_defined_items(addresses, point, stop))
            protect_interior_annotations(addresses, point, stop)
            if _instruction_end(addresses, point, end) != stop:
                raise SelectionError("source_unavailable", f"Instruction boundaries changed at {point:#x}.")
            undo.before_write(f"Make code at {start:#x}")
            through = stop
            attempted_end = max(attempted_end, stop)
            if attempts and attempts[-1][1] == point:
                attempts[-1] = (attempts[-1][0], stop)
            else:
                attempts.append((point, stop))
            if ida_ua.create_insn(point) != stop - point:
                raise SelectionError("instruction_create_rejected", f"IDA did not report the expected instruction size at {point:#x}.")
            if (_instruction_end(addresses, point, end) != stop
                    or list(iter_defined_items(addresses, point, stop)) != [DefinedItem(point, stop, True)]):
                raise SelectionError("instruction_create_unconfirmed", f"IDA did not confirm the requested instruction at {point:#x}.")
            point = stop
        except Exception as exc:
            stopped_at = point
            failure = (exc.code, str(exc)) if isinstance(exc, SelectionError) else (
                "make_code_failed", str(exc) or f"Could not make code at {point:#x}.",
            )
            failure_details = exc.details if isinstance(exc, SelectionError) else {}
            break

    result, read_error = _read_result(addresses, start, through, removals, attempts, observation)
    if read_error is not None:
        failure = (failure[0], f"{failure[1]} {read_error}") if failure else ("make_code_unconfirmed", read_error)
    if failure is None and (result.end != end or result.instruction_count != count):
        failure = ("make_code_unconfirmed", "IDA did not confirm the complete requested instruction range.")
    if failure is not None:
        result.stopped_at = stopped_at if stopped_at is not None else result.end
        if attempted_end > result.end:
            result.attempted_end = attempted_end
        result.failure = failure
        result.failure_details = failure_details
    return result


@dataclass
class UndefineEdit:
    cleared: list[tuple[int, int]] = field(default_factory=list)
    unverified: list[tuple[int, int]] = field(default_factory=list)
    changed: bool | None = False
    stopped_at: int | None = None
    failure: tuple[str, str] | None = None
    failure_details: dict = field(default_factory=dict)


def _require_mapped_markup_range(addresses: ImageAddresses, start: int, end: int):
    try:
        gap = first_segment_gap(start, end)
    except SegmentWalkError as exc:
        raise SelectionError("source_unavailable", str(exc), address=addresses.coordinate(exc.ea)) from exc
    if gap is not None:
        raise SelectionError("invalid_range", f"The requested interval reaches unmapped address {gap:#x}.",
                             address=addresses.coordinate(gap))


def matches_item_layout(original: DefinedItem, current: list[DefinedItem]) -> bool | None:
    """Compare snapshots. None means matching geometry but insufficient type information."""
    import ida_bytes

    if current != [original]:
        return False
    if original.code:
        return True
    actual = current[0]
    if not ida_bytes.is_same_data_type(original.flags, actual.flags):
        return False
    if ida_bytes.is_struct(original.flags) or ida_bytes.is_strlit(original.flags):
        if original.layout_id is None or actual.layout_id is None:
            return None
        return original.layout_id == actual.layout_id
    if ida_bytes.is_custom(original.flags):
        return None
    return True


def _iter_original_spans(start: int, end: int, items: list[DefinedItem]) -> Iterator[tuple[int, int, DefinedItem | None]]:
    for item in items:
        if start < item.start:
            yield start, item.start, None
        yield item.start, item.end, item
        start = item.end
    if start < end:
        yield start, end, None


@dataclass
class LayoutObservation:
    changed: bool | None = False
    unknown: list[tuple[int, int]] = field(default_factory=list)
    unverified: list[tuple[int, int]] = field(default_factory=list)
    first_remaining: int | None = None
    target: DefinedItem | None = None
    error: tuple[int, str] | None = None


def _layout_rows(addresses, items):
    """Collapse consecutive equal-sized items without losing individual boundaries."""
    rows: list[dict] = []
    for item in items:
        kind = "code" if item.code else data_kind(item.flags)
        width = item.end - item.start
        if (rows and rows[-1]["end"] == item.start and rows[-1]["kind"] == kind
                and rows[-1]["step"] == width and rows[-1]["layout_id"] == item.layout_id):
            rows[-1]["end"] = item.end
        else:
            rows.append(dict(start=item.start, end=item.end, step=width, kind=kind, layout_id=item.layout_id))
    for row in rows:
        start, end = row.pop("start"), row.pop("end")
        if end - start == row["step"]:
            del row["step"]
        row.update(markup_extent(addresses, start, end))
        layout_id = row.pop("layout_id")
        if row["kind"] == "struct":
            row["tid"] = hex(layout_id) if layout_id is not None else None
        elif row["kind"] == "string":
            row["string_type"] = layout_id
    return rows


def observe_layout(
    addresses: ImageAddresses, original: list[DefinedItem], *,
    coverage: tuple[int, int] | None = None, target: int | None = None,
    attempts: list[tuple[int, int]] | None = None, observation: dict | None = None,
) -> LayoutObservation:
    """Observe markup changes against known items, optionally including original gaps."""
    original = sorted(original, key=lambda item: item.start)
    spans = (_iter_original_spans(*coverage, original) if coverage is not None
             else ((item.start, item.end, item) for item in original))
    if attempts:
        unknown = ((low, high, None) for low, high in _formerly_unknown(attempts, original))
        spans = merge(spans, unknown, key=lambda span: span[0])
    before: list[DefinedItem] = []
    after: list[DefinedItem] = []
    result = LayoutObservation()
    previous: DefinedItem | None = None
    for low, high, old in spans:
        current: list[DefinedItem] = [previous] if previous is not None and previous.end > low else []
        cursor = current[0].end if current else low
        try:
            current.extend(iter_defined_items(addresses, cursor, high))
            same = not current if old is None else matches_item_layout(old, current)
            if same is False:
                result.changed = True
                if observation is not None:
                    if old is not None:
                        before.append(old)
                    for item in current:
                        if not after or after[-1].start != item.start:
                            after.append(item)
            elif same is None:
                result.unverified.append((low, high))
                if result.changed is False:
                    result.changed = None
            if old is not None:
                result.unknown.extend(iter_unknown_gaps(old, current))
        except Exception as exc:
            if result.error is None:
                result.error = (low, f"Could not read back markup at {low:#x}. {exc}".rstrip())
            result.unverified.append((low, high))
            if result.changed is False:
                result.changed = None
        if current and result.first_remaining is None:
            result.first_remaining = max(low, current[0].start)
        if target is not None and low <= target < high:
            result.target = next((item for item in current if item.start <= target < item.end), None)
        previous = current[-1] if current else None
    result.unknown = merge_intervals(result.unknown)
    result.unverified = merge_intervals(result.unverified)
    if observation is not None and result.changed:
        record_change(observation, "markup", _layout_rows(addresses, before), _layout_rows(addresses, after))
        spans_changed = merge_intervals((item.start, item.end) for items in (before, after) for item in items)
        observation["ranges"] = [markup_extent(addresses, start, end) for start, end in spans_changed]
    return result


def undefine(
    addresses: ImageAddresses, start: int, end: int | None, undo: EditUndo, *, observation=None,
) -> UndefineEdit:
    """Remove whole current items and observe what became undefined."""
    if end is None:
        _require_mapped_markup_range(addresses, start, start + 1)
        item = next(iter_defined_items(addresses, start, start + 1), None)
        if item is None:
            return UndefineEdit()
        if item.start != start:
            raise SelectionError("item_boundary", f"The address {start:#x} is inside a defined item.",
                                 address=addresses.coordinate(start), conflict=markup_extent(addresses, item.start, item.end))
        end = item.end
        _require_mapped_markup_range(addresses, start, end)
        items = [item]
    else:
        _require_mapped_markup_range(addresses, start, end)
        items = list(iter_defined_items(addresses, start, end))
    for item in items:
        if item.start < start or item.end > end:
            boundary = start if item.start < start else end
            raise SelectionError("item_boundary", f"The range boundary at {boundary:#x} cuts a defined item.",
                                 address=addresses.coordinate(boundary), conflict=markup_extent(addresses, item.start, item.end))
        require_no_function_entry(addresses, item)

    result = UndefineEdit()
    attempted = False
    for item in items:
        try:
            live = list(iter_defined_items(addresses, item.start, item.end))
            if not live:
                continue
            if matches_item_layout(item, live) is False:
                raise SelectionError("undefine_conflict", f"The item at {item.start:#x} changed before removal.",
                                     conflict=markup_extent(addresses, live[0].start, live[-1].end))
            require_no_function_entry(addresses, item)
            undo.before_write(f"Undefine items at {start:#x}")
            attempted = True
            remove_defined_item(addresses, item, "undefine")
        except Exception as exc:
            result.stopped_at = item.start
            if isinstance(exc, SelectionError):
                result.failure = (exc.code, str(exc))
                result.failure_details = exc.details
            else:
                result.failure = ("undefine_failed", str(exc) or f"Could not undefine the item at {item.start:#x}.")
            break

    if attempted:
        layout = observe_layout(addresses, items, coverage=(start, end), observation=observation)
        result.cleared, result.unverified, result.changed = layout.unknown, layout.unverified, layout.changed
        if layout.error is not None:
            address, message = layout.error
            if result.failure is None:
                result.failure = ("undefine_unconfirmed", message)
                result.stopped_at = address
            else:
                code, cause = result.failure
                result.failure = (code, f"{cause} {message}")
        if result.failure is None and (address := layout.first_remaining) is not None:
            result.failure = ("undefine_unconfirmed", f"Markup remains at {address:#x} in the requested range.")
            result.stopped_at = address
    return result
