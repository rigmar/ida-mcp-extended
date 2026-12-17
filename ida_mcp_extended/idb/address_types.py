"""Read and edit object types and function prototypes saved at IDB addresses."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from ida_mcp_extended.idb import EditUndo
from ida_mcp_extended.idb.declarations import parse_function_prototype, parse_object_type, same_c_type
from ida_mcp_extended.idb.functions import is_exact_function_entry, read_exact_function_entry
from ida_mcp_extended.idb.receipts import record_change, record_type

if TYPE_CHECKING:
    import ida_typeinf


def read_address_type(ea: int, *, require_readable: bool = False) -> ida_typeinf.tinfo_t | None:
    """Return the stored type, if any, without asking IDA to guess one."""
    import ida_nalt
    import ida_typeinf

    tif = ida_typeinf.tinfo_t()
    if ida_nalt.get_tinfo(tif, ea):
        return tif
    if require_readable and ida_nalt.has_ti(ea):
        raise RuntimeError("IDA reports a stored type but could not read it.")
    return None


def _same_address_type(
    left: ida_typeinf.tinfo_t | None, right: ida_typeinf.tinfo_t | None,
    left_text: str | None, right_text: str | None,
) -> bool:
    return (same_c_type(left, right, left_text=left_text, right_text=right_text)
            and (left is None or left.get_type_name() == right.get_type_name()))


@dataclass
class AddressTypeEdit:
    declaration: str | None = None
    type_confirmed: bool = False
    explicit: bool | None = None
    changed: bool | None = False
    failure: tuple[str, str] | None = None


def _observe_edit(
    ea: int, previous: ida_typeinf.tinfo_t | None, was_explicit: bool,
    requested: ida_typeinf.tinfo_t | None, result: AddressTypeEdit, *,
    previous_text: str | None, requested_text: str | None, observation: dict | None,
) -> bool:
    import ida_nalt

    result.type_confirmed, result.explicit, result.changed = False, None, None
    try:
        current = read_address_type(ea, require_readable=True)
        result.declaration = current.dstr() if current is not None else None
        result.type_confirmed = True
        type_changed = not _same_address_type(previous, current, previous_text, result.declaration)
        if type_changed:
            result.changed = True
        result.explicit = current is not None and ida_nalt.is_userti(ea)
        result.changed = type_changed or result.explicit != was_explicit
        if result.changed:
            record_type(observation, "type", previous_text, was_explicit, result.declaration, result.explicit)
        return _same_address_type(current, requested, result.declaration, requested_text)
    except Exception as exc:
        if observation is not None:
            observation["unverified"] = True
        message = f"IDA could not confirm the current address type and its explicit status. {exc}".rstrip()
        if result.failure is None:
            result.failure = ("type_unconfirmed", message)
        else:
            code, cause = result.failure
            result.failure = (code, f"{cause} {message}")
        return False


def set_address_type(ea: int, source: str | None, undo: EditUndo, *, observation: dict | None = None) -> AddressTypeEdit:
    """Write the selected object's type without asking IDA to create listing items."""
    import ida_nalt

    result = AddressTypeEdit()
    try:
        previous = read_address_type(ea, require_readable=True)
        previous_text = previous.dstr() if previous is not None else None
        result.declaration = previous_text
        result.type_confirmed = True
        was_explicit = previous is not None and ida_nalt.is_userti(ea)
        result.explicit = was_explicit
        requested = parse_object_type(source) if source is not None else None
        if source is not None and requested is None:
            result.failure = ("invalid_type", "Provide a single C object type or null to clear the address type.")
            return result
        requested_text = requested.dstr() if requested is not None else None
        same = _same_address_type(previous, requested, previous_text, requested_text)
        if same and (requested is None or was_explicit):
            return result
        action = "Clear" if requested is None else "Set"
        undo.before_write(f"{action} address type at {ea:#x}")
    except Exception as exc:
        result.failure = ("type_edit_failed", str(exc) or "Could not prepare the address type edit.")
        return result

    if not same:
        try:
            if requested is None:
                ida_nalt.del_tinfo(ea)
            elif not ida_nalt.set_tinfo(ea, requested):
                result.failure = ("type_rejected", "IDA reported failure while trying to set the address type.")
        except Exception as exc:
            result.failure = ("type_edit_failed", str(exc) or "The address type edit could not be completed.")
        matches = _observe_edit(ea, previous, was_explicit, requested, result,
                                previous_text=previous_text, requested_text=requested_text, observation=observation)
        if result.failure is not None:
            return result
        if not matches:
            result.failure = ("type_unconfirmed", "IDA did not confirm the requested address type.")
            return result
        if requested is None or result.explicit:
            return result

    try:
        ida_nalt.set_userti(ea)
    except Exception as exc:
        result.failure = ("type_edit_failed", str(exc) or "Could not mark the address type explicit.")
    matches = _observe_edit(ea, previous, was_explicit, requested, result,
                            previous_text=previous_text, requested_text=requested_text, observation=observation)
    if result.failure is None and (not result.explicit or not matches):
        result.failure = ("type_unconfirmed", "IDA did not confirm the requested explicit address type.")
    return result


def read_stored_function_prototype(entry: int, *, require_readable: bool = False) -> ida_typeinf.tinfo_t | None:
    tif = read_address_type(entry, require_readable=require_readable)
    return tif if tif is not None and tif.is_func() else None


@dataclass(frozen=True)
class PrototypeCleanup:
    removed: bool = False
    failure: tuple[str, str] | None = None


def clear_entry_prototype(
    entry: int, original: ida_typeinf.tinfo_t, *, original_explicit: bool | None = None,
    moved_function: bool = False,
) -> PrototypeCleanup:
    """Clear the saved prototype at the expected entry if it still matches."""
    import ida_nalt

    try:
        if is_exact_function_entry(entry) != moved_function:
            return PrototypeCleanup(failure=(
                "prototype_cleanup_conflict", "The function boundary changed again. Its type was left in place.",
            ))
        current = read_address_type(entry)
        if current is None:
            if not ida_nalt.has_ti(entry):
                return PrototypeCleanup(removed=True)
            return PrototypeCleanup(failure=(
                "prototype_cleanup_unconfirmed", "IDA could not read the former entry type.",
            ))
        if (not same_c_type(current, original)
                or (original_explicit is not None and ida_nalt.is_userti(entry) != original_explicit)):
            return PrototypeCleanup(failure=(
                "prototype_cleanup_conflict", "A different address type now uses the former entry. It was left in place.",
            ))
    except Exception as exc:
        return PrototypeCleanup(failure=(
            "prototype_cleanup_unconfirmed", f"IDA could not check the former entry type. {exc}".rstrip(),
        ))

    failure = None
    try:
        ida_nalt.del_tinfo(entry)
    except Exception as exc:
        failure = f"IDA raised an error while removing the former prototype. {exc}".rstrip()
    try:
        removed = read_address_type(entry) is None and not ida_nalt.has_ti(entry)
    except Exception as exc:
        message = f"IDA could not read back the former entry type. {exc}".rstrip()
    else:
        if removed and failure is None:
            return PrototypeCleanup(removed=True)
        message = ("The former entry prototype was removed." if removed
                   else "IDA did not confirm removal of the former entry prototype.")
        if failure is not None:
            return PrototypeCleanup(removed, ("prototype_cleanup_failed", f"{message} {failure}"))
    return PrototypeCleanup(failure=(
        "prototype_cleanup_failed" if failure else "prototype_cleanup_unconfirmed",
        f"{message} {failure}" if failure else message,
    ))


@dataclass
class FunctionPrototypeEdit:
    declaration: str | None = None
    changed: bool | None = False
    renamed_to: str | None = None
    failure: tuple[str, str] | None = None
    name_confirmed: bool = True


def apply_function_prototype(
    entry: int, original_name: str, source: str, undo: EditUndo, label: str,
    *, observation: dict | None = None,
) -> FunctionPrototypeEdit:
    """Apply a definite function type and retain observed effects even if a check fails."""
    result = FunctionPrototypeEdit()
    try:
        prototype = parse_function_prototype(source)
        if prototype is None:
            return FunctionPrototypeEdit(failure=(
                "invalid_prototype", "Provide one C function declaration IDA can parse."
                " Define any needed types in Local Types.",
            ))

        import ida_nalt
        import ida_typeinf

        previous = read_stored_function_prototype(entry, require_readable=True)
        was_explicit = previous is not None and ida_nalt.is_userti(entry)
        expected_declaration = prototype.dstr()
        previous_declaration = previous.dstr() if previous is not None else None
        if (was_explicit and expected_declaration
                and same_c_type(previous, prototype, left_text=previous_declaration, right_text=expected_declaration)):
            return FunctionPrototypeEdit(declaration=previous_declaration)

        undo.before_write(label)
    except Exception as exc:
        return FunctionPrototypeEdit(failure=("function_edit_failed", str(exc) or "The function edit could not be completed."))

    accepted = False
    try:
        accepted = ida_typeinf.apply_tinfo(entry, prototype, ida_typeinf.TINFO_DEFINITE)
    except Exception as exc:
        result.failure = ("function_edit_failed", str(exc) or "The function edit could not be completed.")

    declaration_matches = False
    explicit = False
    readback_failures = []
    result.changed = None
    try:
        actual = read_stored_function_prototype(entry, require_readable=True)
        if actual is None:
            result.changed = previous is not None
        else:
            result.declaration = actual.dstr()
            type_changed = not same_c_type(previous, actual, left_text=previous_declaration, right_text=result.declaration)
            if type_changed:
                result.changed = True
            explicit = bool(ida_nalt.is_userti(entry))
            result.changed = type_changed or was_explicit != explicit
            declaration_matches = bool(expected_declaration) and same_c_type(
                actual, prototype, left_text=result.declaration, right_text=expected_declaration,
            )
        if result.changed:
            record_type(observation, "prototype", previous_declaration, was_explicit, result.declaration, explicit)
    except Exception as exc:
        if observation is not None:
            observation["unverified"] = True
        message = "IDA could not fully confirm the current function prototype."
        readback_failures.append(("prototype_unconfirmed", f"{message} {exc}".rstrip()))

    # Confirm the target and its name independently of the stored type.
    message = "IDA could not confirm the current function name."
    try:
        current = read_exact_function_entry(entry)
        name = current[1] if current is not None and current[1] else None
    except Exception as exc:
        name = None
        message = f"{message} {exc}".rstrip()
    result.name_confirmed = name is not None
    if not result.name_confirmed:
        if observation is not None:
            observation["unverified"] = True
        readback_failures.append(("function_unconfirmed", message))
    elif name != original_name:
        result.renamed_to = name
        record_change(observation, "name", original_name, name)

    if result.failure is None and not accepted:
        result.failure = ("prototype_rejected", "IDA reported failure while setting the function prototype.")
    if declaration_matches and not explicit:
        readback_failures.append(("prototype_unconfirmed", "IDA did not mark the matching prototype as explicitly set."))
    for readback_failure in readback_failures:
        if result.failure is None:
            result.failure = readback_failure
        else:
            code, message = result.failure
            result.failure = (code, f"{message} {readback_failure[1]}")
    if result.failure is None:
        if result.renamed_to is not None:
            result.failure = ("unexpected_name", "The function name changed during prototype application.")
        elif not declaration_matches:
            result.failure = (
                "prototype_unconfirmed", "IDA did not confirm the requested prototype and parameter names.",
            )
    return result
