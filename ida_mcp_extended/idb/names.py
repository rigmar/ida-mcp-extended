"""Read and edit IDA global address names."""

from collections.abc import Iterator
from dataclasses import dataclass

from ida_mcp_extended.idb import EditUndo
from ida_mcp_extended.idb.functions import is_exact_function_entry, read_exact_function_entry
from ida_mcp_extended.idb.receipts import record_change


def global_name_address(name: str) -> int | None:
    """Resolve a name without searching any function's local names."""
    import ida_idaapi
    import ida_name

    ea = ida_name.get_name_ea(ida_idaapi.BADADDR, name)
    return ea if 0 <= ea < ida_idaapi.BADADDR else None


def read_stored_global_name(ea: int) -> str | None:
    """Read an address label without a synthesized dummy spelling."""
    import ida_name

    return ida_name.get_ea_name(ea, ida_name.GN_NOT_DUMMY) or None


def clear_entry_name(entry: int, original: str, *, moved_function: bool = False) -> tuple[bool, tuple[str, str] | None]:
    import ida_name

    replacement = "The entry has a different stored name"
    try:
        if is_exact_function_entry(entry) != moved_function:
            return False, ("name_cleanup_conflict", "The function boundary changed again. Its name was left in place.")
        current = read_stored_global_name(entry)
        if current is not None and current != original:
            return False, ("name_cleanup_conflict", f"{replacement} {current!r}.")
        original_address = global_name_address(original)
        if current is None and original_address != entry:
            return True, None
        if current is None or original_address != entry:
            return False, ("name_cleanup_conflict", "IDA could not identify the former name as the current address label.")
    except Exception as exc:
        return False, ("name_cleanup_unconfirmed", f"IDA could not check the former entry name. {exc}".rstrip())

    failure = None
    try:
        if not ida_name.del_global_name(entry):
            failure = "IDA reported failure while removing the former entry name."
    except Exception as exc:
        failure = f"IDA raised an error while removing the former entry name. {exc}".rstrip()
    try:
        current = read_stored_global_name(entry)
        removed = current is None and global_name_address(original) != entry
    except Exception as exc:
        message = f"IDA could not read back the former entry name. {exc}".rstrip()
    else:
        if current is not None and current != original:
            message = f"{replacement} {current!r}."
            return False, ("name_cleanup_conflict", f"{message} {failure}" if failure else message)
        if removed and failure is None:
            return True, None
        message = ("The former entry name was removed." if removed
                   else "IDA did not confirm removal of the former entry name.")
        if failure is not None:
            return removed, ("name_cleanup_failed", f"{message} {failure}")
    return False, ("name_cleanup_failed" if failure else "name_cleanup_unconfirmed",
                   f"{message} {failure}" if failure else message)


def iter_name_entries() -> Iterator[tuple[int, str]]:
    """Yield the address and name of each Names catalog entry in SDK order."""
    import ida_idaapi
    import ida_name

    count = ida_name.get_nlist_size()
    if count < 0:
        raise RuntimeError("IDA did not provide a valid Names catalog size.")
    for index in range(count):
        ea = ida_name.get_nlist_ea(index)
        if not 0 <= ea < ida_idaapi.BADADDR:
            raise RuntimeError(f"IDA could not read the address at Names catalog index {index}.")
        name = ida_name.get_nlist_name(index)
        if not name:
            raise RuntimeError(f"IDA could not read the name at Names catalog index {index}.")
        yield ea, name


@dataclass
class GlobalNameEdit:
    name: str | None = None
    changed: bool | None = False
    occupied_ea: int | None = None
    failure: tuple[str, str] | None = None
    name_confirmed: bool = True


def _read_function_name(entry: int) -> str | None:
    current = read_exact_function_entry(entry)
    return (current[1] or None) if current is not None else None


def set_global_name(
    ea: int, requested: str, undo: EditUndo, *, function_name: str | None = None,
    observation: dict | None = None,
) -> GlobalNameEdit:
    """Set one global label and observe its value even if the SDK call fails."""
    at_function = function_name is not None
    result = GlobalNameEdit(name=function_name, name_confirmed=at_function)
    if at_function:
        read_name = _read_function_name
        subject, failure_code, operation = "function", "function_edit_failed", "function edit"
        label = f"Rename function {function_name} to {requested}"
    else:
        read_name = read_stored_global_name
        subject, failure_code, operation = "address", "name_edit_failed", "address name edit"
        label = f"Set name at {ea:#x} to {requested}"
    fallback = f"The {operation} could not be completed."
    try:
        import ida_name

        if not at_function:
            import ida_bytes

            if not ida_bytes.is_mapped(ea) or ida_bytes.is_tail(ida_bytes.get_flags(ea)):
                result.failure = ("invalid_target", "Select an exact mapped address outside item tails.")
                return result
            result.name = read_name(ea)
            result.name_confirmed = True
        original = result.name
        if requested == original:
            return result
        occupied = global_name_address(requested)
        if occupied is not None and occupied != ea:
            result.occupied_ea = occupied
            result.failure = ("name_conflict", "The requested name belongs to another IDA address.")
            return result
        if (ida_name.validate_name(requested, ida_name.VNT_IDENT, ida_name.SN_CHECK) != requested
                or not ida_name.is_uname(requested)):
            result.failure = ("name_rejected", f"IDA does not accept the requested {subject} name.")
            return result

        undo.before_write(label)
    except Exception as exc:
        result.failure = (failure_code, str(exc) or fallback)
        return result

    accepted = False
    try:
        accepted = ida_name.set_name(ea, requested, ida_name.SN_CHECK | ida_name.SN_NOWARN)
    except Exception as exc:
        result.failure = (failure_code, str(exc) or fallback)

    readback_message = f"IDA could not confirm the current {subject} name."
    try:
        result.name = read_name(ea)
        result.name_confirmed = not at_function or result.name is not None
    except Exception as exc:
        result.name = None
        result.name_confirmed = False
        if str(exc):
            readback_message += f" {exc}"

    result.changed = result.name != original if result.name_confirmed else None
    if result.changed:
        record_change(observation, "name", original, result.name)
    if observation is not None and not result.name_confirmed:
        observation["unverified"] = True
    if result.failure is None and not accepted:
        result.failure = ("name_rejected", f"IDA reported failure while setting the {subject} name.")
    if not result.name_confirmed:
        if result.failure is None:
            result.failure = ("name_unconfirmed", readback_message)
        else:
            code, message = result.failure
            result.failure = (code, f"{message} {readback_message}")
    elif result.failure is None and result.name != requested:
        result.failure = ("name_unconfirmed", "IDA did not confirm the exact requested name.")
    return result
