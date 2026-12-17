"""Create or remove a function definition, move its boundaries, and edit its tails."""

from dataclasses import dataclass, field

from ida_mcp_extended.idb import EditUndo, SelectionError
from ida_mcp_extended.idb.address_types import clear_entry_prototype, read_address_type, read_stored_function_prototype
from ida_mcp_extended.idb.addresses import ImageAddresses
from ida_mcp_extended.idb.declarations import same_c_type
from ida_mcp_extended.idb.functions import chunk_ranges, is_exact_function_entry, read_exact_function_entry, tail_members
from ida_mcp_extended.idb.image import analysis_enabled, analysis_ready
from ida_mcp_extended.idb.listing import code_head_flags, decode_code_item, first_segment_gap
from ida_mcp_extended.idb.names import clear_entry_name, global_name_address, read_stored_global_name
from ida_mcp_extended.idb.receipts import record_change


@dataclass(frozen=True)
class TailChunk:
    start: int
    end: int
    referers: list[int]
    primary: int

    def facts(self, addresses):
        return {"extent": addresses.extent(self.start, self.end), "primary": addresses.coordinate(self.primary),
                "parents": [addresses.coordinate(ea) for ea in self.referers]}


def function_definition(addresses, entry, end, name):
    return {"entry": addresses.coordinate(entry), "name": name,
            "chunks": [addresses.extent(a, b) for a, b in chunk_ranges(addresses, entry, end)]}


def _read_tail(addresses: ImageAddresses, start: int) -> TailChunk | None:
    import ida_funcs

    chunk = ida_funcs.fchunk_info_t()
    if not ida_funcs.get_fchunk_info(chunk, start) or not chunk.is_tail() or chunk.start_ea != start:
        return None
    referers, primary = tail_members(addresses, start, chunk.end_ea)
    return TailChunk(start, chunk.end_ea, referers, primary)


@dataclass
class FunctionBodyEdit:
    entry: int
    end: int | None
    name: str
    changed: bool | None = False
    tail: TailChunk | None = None
    removed_tail: TailChunk | None = None
    failure: tuple[str, str] | None = None
    cleared: list[str] = field(default_factory=list)

    def report(self, code: str, message: str):
        if self.failure is None:
            self.failure = (code, message)
        else:
            self.failure = (self.failure[0], f"{self.failure[1]} {message}")


def _require_free_chunk_range(start: int, end: int):
    import ida_funcs

    chunk = ida_funcs.fchunk_info_t()
    if ida_funcs.get_fchunk_info(chunk, start) or ida_funcs.get_next_fchunk_ea(start) < end:
        raise SelectionError("chunk_overlap", "The requested range overlaps an existing function chunk.")


def _require_item_boundary(ea: int, boundary_name: str):
    import ida_bytes

    if ida_bytes.is_tail(ida_bytes.get_flags(ea)):
        raise SelectionError("invalid_body_range", f"The {boundary_name} falls inside a defined IDA item.")


def _require_end_boundary(addresses: ImageAddresses, end: int):
    if not 0 < end < addresses.badaddr:
        raise SelectionError("invalid_body_range", "Provide a concrete exclusive end in IDA's address space.")
    _require_item_boundary(end, "exclusive end")


@dataclass(frozen=True)
class FunctionCreation:
    end: int | None = None
    name: str | None = None
    created: bool | None = False
    failure: tuple[str, str] | None = None


def create_function(
    addresses: ImageAddresses, entry: int, end: int | None, undo: EditUndo,
) -> FunctionCreation:
    """Create one entry with concrete bounds and read the actual definition."""
    import ida_funcs
    import ida_ua

    if not 0 <= entry < addresses.badaddr:
        raise SelectionError("invalid_target", "The function entry is outside IDA's address space.")
    owner = ida_funcs.get_func_start(entry)
    if owner == entry:
        existing = read_exact_function_entry(entry)
        if existing is None or not existing[1] or not entry < existing[0] <= addresses.badaddr:
            raise SelectionError("source_unavailable", "IDA could not confirm the existing function entry.")
        actual_end, name = existing
        if end is not None and end != actual_end:
            return FunctionCreation(actual_end, name, failure=(
                "function_exists", "A function already starts here with a different end. Use body.set_end to change it.",
            ))
        return FunctionCreation(actual_end, name)
    if owner != addresses.badaddr:
        raise SelectionError("chunk_overlap", "The requested entry belongs to an existing function chunk.",
                             address=addresses.coordinate(entry))
    decode_code_item(addresses, entry, ida_ua.insn_t())
    if end is None:
        info = ida_funcs.func_entry_info_t(entry, addresses.badaddr)
        code = ida_funcs.find_function_bounds(info, ida_funcs.FIND_FUNC_NORMAL)
        if code == ida_funcs.FIND_FUNC_UNDEF:
            point = info.end_ea
            message = (f"IDA reached unmarked bytes at {point:#x} while finding the end."
                       if 0 <= point < addresses.badaddr else "IDA could not find a function end in the current markup.")
            raise SelectionError("function_end_undetermined", message, address=addresses.coordinate(point))
        if code == ida_funcs.FIND_FUNC_EXIST:
            raise SelectionError("chunk_overlap", "IDA found an existing function at the requested entry.",
                                 address=addresses.coordinate(entry))
        if code != ida_funcs.FIND_FUNC_OK or info.start_ea != entry:
            raise SelectionError("function_end_undetermined", "IDA could not determine the function end.",
                                 address=addresses.coordinate(entry))
        end = info.end_ea
    _require_end_boundary(addresses, end)
    if end <= entry:
        raise SelectionError("invalid_body_range", "The exclusive end must follow the entry.",
                             address=addresses.coordinate(end))
    gap = first_segment_gap(entry, end)
    if gap is not None:
        raise SelectionError("invalid_body_range", f"The function range reaches unmapped address {gap:#x}.",
                             address=addresses.coordinate(gap))
    _require_free_chunk_range(entry, end)

    try:
        undo.before_write(f"Create function at {entry:#x}")
    except Exception as exc:
        return FunctionCreation(failure=("function_edit_failed", str(exc) or "The function edit could not be completed."))

    failure = None
    try:
        if not ida_funcs.add_func(entry, end):
            failure = ("function_create_rejected", "IDA reported failure while creating the function.")
    except Exception as exc:
        failure = ("function_edit_failed", str(exc) or "IDA could not create the function.")
    read_error = None
    try:
        actual = read_exact_function_entry(entry)
    except Exception as exc:
        actual = None
        read_error = str(exc)
    actual_end, name = actual if actual is not None else (None, None)
    if actual_end is not None and not entry < actual_end <= addresses.badaddr:
        actual_end = None
    try:
        exists = actual is not None or ida_funcs.get_func_start(entry) == entry
    except Exception as exc:
        exists = None
        message = f"IDA could not confirm whether the function exists. {exc}".rstrip()
    else:
        if not exists:
            message = "No function starts at the requested address after the attempt."
        elif actual_end is None or not name:
            message = "A function now starts at the requested address. IDA could not confirm its name or end."
        elif actual_end != end:
            message = "IDA created a function with a different end."
        elif failure is not None:
            message = "A function was created at the requested entry."
        else:
            return FunctionCreation(actual_end, name, True)
    if read_error:
        message += f" {read_error}"
    if failure is not None:
        failure = (failure[0], f"{failure[1]} {message}")
    else:
        failure = ("function_create_unconfirmed", message)
    return FunctionCreation(actual_end, name, exists, failure)


@dataclass(frozen=True)
class FunctionDeletion:
    deleted: bool | None
    failure: tuple[str, str] | None = None
    cleared: tuple[str, ...] = ()


def _remove_transferred_function_comment(
    entry: int, address_comment: str, function_comment: str,
) -> str | None:
    import ida_bytes

    try:
        current = ida_bytes.get_cmt(entry, True) or ""
        if current == address_comment or current != function_comment:
            return None
        if is_exact_function_entry(entry):
            return "A function now uses the former entry. Its repeatable address comment was left in place."
        if ida_bytes.get_item_head(entry) != entry:
            return "The former entry is no longer an item head. Its repeatable address comment was left in place."
    except Exception as exc:
        return f"IDA could not check the repeatable address comment after deletion. {exc}".rstrip()

    failure = None
    try:
        if not ida_bytes.set_cmt(entry, address_comment, True):
            failure = "IDA reported a comment write failure."
    except Exception as exc:
        failure = f"IDA raised an error while writing the comment. {exc}".rstrip()
    try:
        current = ida_bytes.get_cmt(entry, True) or ""
    except Exception as exc:
        message = f"IDA could not read back the repeatable address comment. {exc}".rstrip()
    else:
        if current == address_comment:
            if failure is None:
                return None
            message = ("The previous repeatable address comment was restored." if address_comment
                       else "The transferred function comment was cleared from the repeatable address slot.")
        elif current == function_comment:
            message = "The deleted function's repeatable comment remains at its former entry."
        else:
            message = "The repeatable address comment differs from its original value."
    return f"{message} {failure}" if failure else message


def delete_function(entry: int, name: str, undo: EditUndo, *, previous=None) -> FunctionDeletion:
    """Delete the selected function definition and check the exact former entry."""
    try:
        import ida_bytes
        import ida_funcs
        import ida_nalt

        function_comment = ida_funcs.get_func_cmt_ea(entry, True)
        address_comment = (ida_bytes.get_cmt(entry, True) or "") if function_comment else ""
        stored_name = read_stored_global_name(entry)
        if stored_name is not None and global_name_address(stored_name) != entry:
            return FunctionDeletion(False, ("name_cleanup_unconfirmed", "IDA could not confirm the stored entry name."))
        stored_type = read_stored_function_prototype(entry, require_readable=True)
        explicit = bool(ida_nalt.is_userti(entry)) if stored_type is not None else None
        if previous is not None:
            previous.update(prototype=stored_type.dstr() if stored_type is not None else None, explicit=explicit,
                            regular_comment=bool(ida_funcs.get_func_cmt_ea(entry, False)),
                            repeatable_comment=bool(function_comment))
        undo.before_write(f"Delete function {name}")
    except Exception as exc:
        return FunctionDeletion(False, ("function_edit_failed", str(exc) or "The function edit could not be completed."))

    failure = None
    try:
        if not ida_funcs.del_func(entry):
            failure = ("function_delete_rejected", "IDA reported failure while deleting the function definition.")
    except Exception as exc:
        failure = ("function_edit_failed", str(exc) or "IDA could not complete the function deletion.")
    try:
        deleted = not is_exact_function_entry(entry)
    except Exception as exc:
        message = f"IDA could not confirm whether the function definition remains. {exc}".rstrip()
        if failure is not None:
            return FunctionDeletion(None, (failure[0], f"{failure[1]} {message}"))
        return FunctionDeletion(None, ("function_delete_unconfirmed", message))

    if not deleted:
        message = "A function definition remains at the selected entry."
        if failure is not None:
            return FunctionDeletion(False, (failure[0], f"{failure[1]} {message}"))
        return FunctionDeletion(False, ("function_delete_unconfirmed", message))

    cleared = []
    cleanup_failures = []
    if function_comment and function_comment != address_comment:
        message = _remove_transferred_function_comment(entry, address_comment, function_comment)
        if message is not None:
            cleanup_failures.append(("address_comment_restore_error", message))
    if stored_type is not None:
        cleanup = clear_entry_prototype(entry, stored_type, original_explicit=explicit)
        if cleanup.removed:
            cleared.append("prototype")
        if cleanup.failure is not None:
            cleanup_failures.append(cleanup.failure)
    if stored_name is not None:
        removed, name_failure = clear_entry_name(entry, stored_name)
        if removed:
            cleared.append("name")
        if name_failure is not None:
            cleanup_failures.append(name_failure)
    if cleanup_failures:
        if failure is not None:
            cleanup_failures.insert(0, failure)
        failure = (cleanup_failures[0][0], " ".join(message for _, message in cleanup_failures))
    return FunctionDeletion(True, failure, tuple(cleared))


def _finish_move(result: FunctionBodyEdit, old_entry: int, prototype, name: str | None, comments: tuple):
    import ida_auto
    import ida_funcs

    entry = result.entry
    try:
        if prototype is not None:
            cleanup = clear_entry_prototype(old_entry, prototype)
            if cleanup.removed:
                result.cleared.append("prototype")
            if cleanup.failure:
                result.report(*cleanup.failure)
            transferred = read_address_type(entry, require_readable=True)
            if transferred is not None and same_c_type(transferred, prototype):
                cleanup = clear_entry_prototype(entry, prototype, moved_function=True)
                if cleanup.failure:
                    result.report(*cleanup.failure)
        if name is not None:
            where = global_name_address(name)
            if where is None:
                result.cleared.append("name")
            elif where in (old_entry, entry):
                removed, failure = clear_entry_name(where, name, moved_function=where == entry)
                if removed:
                    result.cleared.append("name")
                if failure:
                    result.report(*failure)
            else:
                result.report("name_cleanup_conflict", "The former name now resolves to a different address.")
        for repeatable, previous in enumerate(comments):
            if not previous:
                continue
            current = ida_funcs.get_func_cmt_ea(entry, bool(repeatable))
            if current == previous:
                try:
                    if not ida_funcs.set_func_cmt_ea(entry, "", bool(repeatable)):
                        result.report("comment_cleanup_failed", "IDA rejected clearing the function comment.")
                except Exception as exc:
                    result.report("comment_cleanup_failed", str(exc))
                current = ida_funcs.get_func_cmt_ea(entry, bool(repeatable))
            if current:
                result.report("comment_cleanup_failed", "A function comment remains at the moved entry.")
            else:
                result.cleared.append("repeatable_comment" if repeatable else "comment")

        ida_funcs.reanalyze_function_ea(entry)
        if not ida_auto.auto_wait() or not analysis_ready():
            result.report("analysis_incomplete", "Autoanalysis of the moved function did not finish.")
    except Exception as exc:
        result.report("body_edit_failed", f"Could not finish the moved entry. {exc}".rstrip())

    try:
        actual = read_exact_function_entry(entry)
        if actual and actual[1] and actual[0] > entry:
            result.end, result.name = actual
            return
        message = "IDA did not confirm the moved function after reanalysis."
    except Exception as exc:
        message = f"Could not read the moved function after reanalysis. {exc}".rstrip()
    result.end = None
    result.report("body_edit_unconfirmed", message)


def _edit_entry(
    addresses: ImageAddresses, entry: int, end: int, name: str, action: str, boundary: int, undo: EditUndo,
    observation,
) -> FunctionBodyEdit:
    import ida_bytes
    import ida_funcs

    move = action == "set_start"
    result = FunctionBodyEdit(entry, end, name)
    if boundary == (entry if move else end):
        return result
    if move:
        flags = code_head_flags(boundary, addresses.badaddr)
        if flags is None or boundary >= end:
            raise SelectionError("invalid_body_range", "The new entry must be an instruction head before the current end.")
        if boundary < entry:
            _require_free_chunk_range(boundary, entry)
        try:
            occupied = ida_bytes.has_user_name(flags) or read_address_type(boundary, require_readable=True) is not None
        except Exception as exc:
            raise SelectionError("source_unavailable", str(exc), address=addresses.coordinate(boundary)) from exc
        if occupied:
            raise SelectionError("entry_conflict", "The new entry already has a user name or a stored type.",
                                 address=addresses.coordinate(boundary))
        if not analysis_enabled():
            raise SelectionError("analysis_not_ready", "Enable autoanalysis before moving a function entry.")
        try:
            old_prototype = read_stored_function_prototype(entry, require_readable=True)
            old_name = read_stored_global_name(entry)
            comments = (ida_funcs.get_func_cmt_ea(entry, False), ida_funcs.get_func_cmt_ea(entry, True))
            if observation is not None:
                observation["former"] = {"name": old_name, "regular_comment": bool(comments[0]),
                                         "repeatable_comment": bool(comments[1]),
                                         "prototype": old_prototype.dstr() if old_prototype is not None else None}
        except Exception as exc:
            raise SelectionError("source_unavailable", str(exc), address=addresses.coordinate(entry)) from exc
    else:
        _require_end_boundary(addresses, boundary)
        if boundary <= entry:
            raise SelectionError("invalid_body_range", "The exclusive end must follow the entry.")
        if boundary > end:
            _require_free_chunk_range(end, boundary)

    accepted = False
    try:
        undo.before_write(f"{'Move the entry of' if move else 'Set the end of'} {name}")
        if move:
            code = ida_funcs.set_func_start(entry, boundary)
            accepted = code == ida_funcs.MOVE_FUNC_OK
            if not accepted:
                result.failure = ("body_edit_rejected", f"IDA rejected the new entry (MOVE_FUNC code {code}).")
        else:
            accepted = ida_funcs.set_func_end(entry, boundary)
    except Exception as exc:
        result.failure = ("body_edit_failed", str(exc) or "The function body edit could not be completed.")

    actual_entry = boundary if move else entry
    try:
        actual = read_exact_function_entry(actual_entry)
        if move and actual is None:
            actual_entry, actual = entry, read_exact_function_entry(entry)
    except Exception as exc:
        result.report("body_edit_unconfirmed", f"IDA could not read back the function entry. {exc}".rstrip())
        result.end, result.changed = None, None
        return result
    if actual is None or not actual[1] or not actual_entry < actual[0] <= addresses.badaddr:
        result.end, result.changed = None, None
        result.report("body_edit_unconfirmed", "IDA did not confirm the function entry after the edit.")
        return result
    result.entry, result.end, result.name = actual_entry, actual[0], actual[1]
    result.changed = (result.entry, result.end, result.name) != (entry, end, name)
    if result.failure is None:
        if not accepted:
            result.failure = ("body_edit_rejected", "IDA rejected the requested function boundary.")
        elif (result.entry, result.end) != ((boundary, end) if move else (entry, boundary)):
            result.failure = ("body_edit_unconfirmed", "IDA did not confirm the requested function entry bounds.")
    if move and actual_entry == boundary:
        _finish_move(result, entry, old_prototype, old_name, comments)
    if observation is not None and result.changed:
        if result.end is None:
            observation["unverified"] = True
        else:
            record_change(observation, "body", addresses.extent(entry, end), addresses.extent(result.entry, result.end))
    return result


def _edit_tail(
    addresses: ImageAddresses, entry: int, end: int, name: str, action: str,
    start: int, stop: int | None, undo: EditUndo, observation,
) -> FunctionBodyEdit:
    import ida_bytes
    import ida_funcs

    previous = _read_tail(addresses, start)
    result = FunctionBodyEdit(entry, end, name, tail=previous)
    if action == "add_tail":
        if stop is None or not 0 <= start < stop < addresses.badaddr:
            raise SelectionError("invalid_body_range", "Provide a tail start and concrete exclusive end in IDA's address space.")
        if previous is None:
            if not (ida_bytes.is_mapped(start) and ida_bytes.is_mapped(stop - 1)):
                raise SelectionError("invalid_body_range", "The tail must begin and end in mapped IDB bytes.")
            _require_item_boundary(start, "tail start")
            _require_item_boundary(stop, "exclusive end")
            _require_free_chunk_range(start, stop)
        elif previous.end != stop:
            raise SelectionError("chunk_overlap", "To share a tail, select its complete existing range.")
        elif entry in previous.referers:
            return result
    else:
        if previous is None:
            raise SelectionError("tail_not_found", "Select the exact start of an existing function tail.")
        if entry not in previous.referers:
            raise SelectionError("invalid_tail_member", "The selected function does not refer to this tail.")
        if action == "set_tail_owner" and entry == previous.primary:
            return result

    accepted = False
    try:
        label = "Set primary tail owner to" if action == "set_tail_owner" else f"{action.split('_')[0].capitalize()} tail of"
        undo.before_write(f"{label} {name} at {start:#x}")
        if action == "add_tail":
            accepted = ida_funcs.append_func_tail_ea(entry, start, stop)
        elif action == "remove_tail":
            accepted = ida_funcs.remove_func_tail_ea(entry, start)
        else:
            accepted = ida_funcs.set_tail_owner_ea(start, entry)
    except Exception as exc:
        result.failure = ("body_edit_failed", str(exc) or "The function body edit could not be completed.")

    try:
        result.tail = _read_tail(addresses, start)
    except SelectionError as exc:
        result.tail = None
        result.changed = None
        result.report(exc.code, str(exc))
        return result
    except Exception as exc:
        result.tail = None
        result.changed = None
        result.report("body_edit_unconfirmed", f"IDA could not read back the tail. {exc}".rstrip())
        return result
    result.changed = previous != result.tail
    if observation is not None and result.changed:
        record_change(observation, "tail", previous.facts(addresses) if previous else None,
                      result.tail.facts(addresses) if result.tail else None)
    if previous is not None and result.tail is None:
        result.removed_tail = previous
    expected_referers = set(previous.referers if previous is not None else ())
    if action == "add_tail":
        expected_referers.add(entry)
    elif action == "remove_tail":
        expected_referers.remove(entry)
    tail = result.tail
    if tail is None:
        confirmed = not expected_referers
    else:
        expected_end = stop if action == "add_tail" else previous.end
        if action == "set_tail_owner" or previous is None:
            expected_primary = entry
        else:
            expected_primary = previous.primary if previous.primary in expected_referers else tail.primary
        confirmed = (set(tail.referers) == expected_referers and tail.end == expected_end
                     and tail.primary == expected_primary)
    if result.failure is None:
        if not accepted:
            result.failure = ("body_edit_rejected", "IDA rejected the requested tail edit.")
        elif not confirmed:
            result.failure = ("body_edit_unconfirmed", "IDA did not confirm the requested tail boundaries and membership.")
    return result


def apply_function_body_edit(
    addresses: ImageAddresses, entry: int, end: int, name: str, action: str,
    start: int | None, stop: int | None, undo: EditUndo, *, observation=None,
) -> FunctionBodyEdit:
    if action in ("set_start", "set_end"):
        boundary = start if action == "set_start" else stop
        return _edit_entry(addresses, entry, end, name, action, boundary, undo, observation)
    return _edit_tail(addresses, entry, end, name, action, start, stop, undo, observation)
