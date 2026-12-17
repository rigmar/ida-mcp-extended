"""Identify Hex-Rays locals and edit their saved names and types."""

from __future__ import annotations

from dataclasses import dataclass, field as dataclass_field, replace
import json
import logging
import re
from typing import TYPE_CHECKING

from ida_mcp_extended.idb import EditUndo, SelectionError
from ida_mcp_extended.idb.addresses import HEX_ADDRESS, NATIVE_EA, RVA, ImageAddresses
from ida_mcp_extended.idb.declarations import parse_object_type, same_c_type
from ida_mcp_extended.idb.decompilation import decompilation_warnings, decompile_function
from ida_mcp_extended.outcome import Outcome

if TYPE_CHECKING:
    import ida_hexrays
    import ida_typeinf

    from ida_mcp_extended.lifecycle.owner import DatabaseOwner


_LOG = logging.getLogger(__name__)
_ARGUMENT_EDIT = ("local_is_argument", "Edit function arguments through function_edit with prototype.")
_RESULT_TYPE_EDIT = (
    "local_result_type",
    "Return value (rename only). Set its type via function_edit(prototype=...).",
)
_HIDDEN_RESULT_EDIT = ("unused_local_result", "The unnamed, unused return value is unavailable for editing.")
_HIDDEN_LOCAL_EDIT = ("unused_local", "The unnamed, unused local is unavailable for editing.")


def _uneditable_local(variable: ida_hexrays.lvar_t) -> tuple[str, str] | None:
    if variable.is_arg_var:
        return _ARGUMENT_EDIT
    if not variable.used and not variable.name:
        return _HIDDEN_RESULT_EDIT if variable.is_result_var else _HIDDEN_LOCAL_EDIT
    return None


def _location(loc, coordinate, *, vdloc: bool = True) -> dict:
    import ida_typeinf

    kind = loc.atype()
    if kind == ida_typeinf.ALOC_REG1:
        # A top-level vdloc uses the full field for the Hex-Rays microregister.
        return {"kind": "reg1", "reg": loc.reg1(), **({} if vdloc else {"regoff": loc.regoff()})}
    if kind == ida_typeinf.ALOC_REG2:
        return {"kind": "reg2", "reg1": loc.reg1(), "reg2": loc.reg2()}
    if kind == ida_typeinf.ALOC_STACK:
        return {"kind": "stack", "offset": hex(loc.stkoff())}
    if kind == ida_typeinf.ALOC_DIST:
        return {"kind": "scattered", "parts": [
            {"offset": part.off, "size": part.size, "location": _location(part, coordinate, vdloc=False)}
            for part in loc.scattered()
        ]}
    if kind == ida_typeinf.ALOC_RREL:
        rrel = loc.get_rrel()
        return {"kind": "rrel", "reg": rrel.reg, "offset": hex(rrel.off)}
    if kind == ida_typeinf.ALOC_STATIC:
        return {"kind": "static", "ea": coordinate(loc.get_ea())}
    if kind == ida_typeinf.ALOC_NONE:
        return {"kind": "none"}
    raise ValueError(f"Hex-Rays returned a local location with unsupported SDK kind {kind}.")


def read_local_locator(addresses: ImageAddresses, variable: ida_hexrays.lvar_t) -> dict | None:
    if _uneditable_local(variable):
        return None
    row: dict = {"kind": "local_locator", "name": variable.name, "defea": addresses.coordinate(variable.defea)}
    if variable.is_result_var:
        row["edit_hint"] = _RESULT_TYPE_EDIT[1]
    try:
        row["location"] = _location(variable.location, addresses.coordinate)
    except ValueError as exc:
        row["reason"] = str(exc)
    return row


def _locator_ea(addresses: ImageAddresses, coordinate: dict | None) -> int:
    if coordinate is None:
        return addresses.badaddr
    if len(coordinate) != 1:
        raise ValueError("Expected one locator address.")
    key, value = next(iter(coordinate.items()))
    if key not in (RVA, NATIVE_EA) or not re.fullmatch(HEX_ADDRESS, value):
        raise ValueError("The locator address must be an IDA coordinate.")
    ea = addresses.resolve_coordinate(coordinate)
    if not 0 <= ea < addresses.badaddr:
        raise ValueError("The locator address is outside IDA's address space.")
    return ea


_LOCATION_FIELDS = {
    "reg1": {"reg": int},
    "reg2": {"reg1": int, "reg2": int},
    "stack": {"offset": str},
    "rrel": {"reg": int, "offset": str},
    "static": {"ea": (dict, type(None))},
    "scattered": {"parts": list},
    "none": {},
}


def _check_fields(value: dict, fields: dict):
    if value.keys() != fields.keys() or any(
        isinstance(value[key], bool) or not isinstance(value[key], types)
        for key, types in fields.items()
    ):
        raise ValueError("Malformed local location.")


def _input_location(addresses: ImageAddresses, location: dict, *, vdloc: bool = True) -> dict:
    kind = location["kind"]
    fields = {"kind": str, **_LOCATION_FIELDS[kind]}
    if kind == "reg1" and not vdloc:
        fields = {**fields, "regoff": int}
    _check_fields(location, fields)
    if kind == "static":
        return {**location, "ea": _locator_ea(addresses, location["ea"])}
    if kind == "scattered":
        parts = []
        for part in location["parts"]:
            _check_fields(part, {"offset": int, "size": int, "location": dict})
            parts.append({**part, "location": _input_location(addresses, part["location"], vdloc=False)})
        return {**location, "parts": parts}
    if kind in ("stack", "rrel"):
        return {**location, "offset": hex(int(location["offset"], 16))}
    return location


def _input_key(addresses: ImageAddresses, locator: dict) -> tuple[int, dict]:
    try:
        defea = _locator_ea(addresses, locator["defea"])
        return defea, _input_location(addresses, locator["location"])
    except SelectionError:
        raise
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as exc:
        raise SelectionError("invalid_local_locator", "Copy location and defea from the same function_read local_locator.") from exc


def _resolve_local(variables, defea: int, expected: dict) -> ida_hexrays.lvar_t:
    matches = []
    for variable in variables:
        if variable.defea != defea:
            continue
        try:
            actual = _location(variable.location, int)
        except ValueError:
            continue
        if actual == expected:
            matches.append(variable)
    if len(matches) != 1:
        code = "ambiguous_local" if matches else "local_not_found"
        raise SelectionError(code, "The locator must identify exactly one local in fresh pseudocode.")
    return matches[0]


@dataclass(frozen=True)
class _Properties:
    name: str | None = None
    type: ida_typeinf.tinfo_t | None = None

    def fields(self) -> dict:
        return {"name": self.name, "type": self.type.dstr() if self.type is not None else None}


def read_saved_locals(entry: int) -> ida_hexrays.lvar_uservec_t:
    import ida_hexrays

    saved = ida_hexrays.lvar_uservec_t()
    if not ida_hexrays.restore_user_lvar_settings(saved, entry) and not saved.empty():
        raise RuntimeError("Hex-Rays did not confirm the stored local settings.")
    return saved


def saved_local_properties(saved: ida_hexrays.lvar_uservec_t, locator: ida_hexrays.lvar_locator_t) -> _Properties:
    import ida_typeinf

    row = saved.find_info(locator)
    if row is None:
        return _Properties()
    return _Properties(row.name or None, ida_typeinf.tinfo_t(row.type) if not row.type.empty() else None)


def _effective(variable: ida_hexrays.lvar_t) -> _Properties:
    import ida_typeinf

    return _Properties(variable.name, ida_typeinf.tinfo_t(variable.type()))


@dataclass(frozen=True)
class _LocalState:
    locator: ida_hexrays.lvar_locator_t
    properties: _Properties
    width: int

    def fields(self) -> dict:
        return {**self.properties.fields(), "width": self.width}


_LocalSnapshot = dict[int, list[_LocalState] | None]


def _snapshot_locals(variables, target: ida_hexrays.lvar_locator_t) -> _LocalSnapshot:
    import ida_hexrays

    groups: _LocalSnapshot = {}
    for variable in variables:
        if not variable.used or variable.is_arg_var or variable == target:
            continue
        defea = variable.defea
        group = groups.setdefault(defea, [])
        if group is not None:
            try:
                locator = ida_hexrays.lvar_locator_t(variable.location, defea)
                group.append(_LocalState(locator, _effective(variable), variable.width))
            except Exception:
                # This definition address cannot be compared reliably.
                groups[defea] = None
    return groups


def _local_change(addresses: ImageAddresses, old: _LocalState | None, new: _LocalState | None) -> dict:
    locator = (new if new is not None else old).locator
    change: dict = {"defea": addresses.coordinate(locator.defea)}
    try:
        change["location"] = _location(locator.location, addresses.coordinate)
    except ValueError as exc:
        change["location_reason"] = str(exc)
    if old is not None:
        change["before"] = old.fields()
    if new is not None:
        change["after"] = new.fields()
    return change


def _other_local_changes(addresses: ImageAddresses, before: _LocalSnapshot, after: _LocalSnapshot) -> list[dict]:
    changes = []
    for defea in dict.fromkeys((*before, *after)):
        previous, current = before.get(defea, []), after.get(defea, [])
        if previous is None or current is None:
            continue
        remaining = list(current)
        for old in previous:
            index = next((index for index, new in enumerate(remaining) if new.locator == old.locator), None)
            if index is None:
                changes.append(_local_change(addresses, old, None))
                continue
            new = remaining.pop(index)
            if old.width != new.width or not same_c_type(old.properties.type, new.properties.type):
                changes.append(_local_change(addresses, old, new))
        changes.extend(_local_change(addresses, None, new) for new in remaining)
    return changes


@dataclass
class LocalEdit:
    local: dict | None = None
    changed: list[str] | None = dataclass_field(default_factory=list)
    failure: tuple[str, str] | None = None
    readback_mismatch: list[str] | None = None
    warnings: list[dict] | None = None
    warnings_reason: str | None = None
    other_locals: list[dict] | None = None


def _differences(left: _Properties, right: _Properties, requested: _Properties) -> list[str]:
    fields = []
    if requested.name is not None and left.name != right.name:
        fields.append("name")
    if requested.type is not None and not same_c_type(left.type, right.type):
        fields.append("type")
    return fields


def _edit_readback(
    requested: _Properties, effective: _Properties, readback_mismatch: list[str], unsaved: list[str] | None,
) -> str:
    def quote(value: str | None) -> str:
        return json.dumps(value, ensure_ascii=False).encode("utf-8", "backslashreplace").decode("utf-8")

    values = effective.fields()
    sentences = []
    already_set = []
    for field, value in requested.fields().items():
        if value is None:
            continue
        actual = quote(values[field])
        if field not in readback_mismatch:
            sentences.append(f"{field.capitalize()} {actual} is applied.")
        elif unsaved is not None and field not in unsaved:
            sentences.append(f"At readback the local had {field} {actual}.")
            already_set.append(f"{field} {quote(value)}")
        else:
            sentences.append(f"At readback the local had {field} {actual} (requested {quote(value)}).")
    if already_set:
        values = " and ".join(already_set)
        verb = "is" if len(already_set) == 1 else "are"
        sentences.append(f"{values[0].upper() + values[1:]} {verb} already set in the IDB.")
        sentences.append("Repeating the same value will not change the saved setting. Use function_read to inspect the current pseudocode.")
    return " ".join(sentences)


def _observed_edit(
    requested: _Properties, before: _Properties, saved: _Properties | None, effective: _Properties | None,
    failure: tuple[str, str] | None = None,
) -> LocalEdit:
    readback_mismatch = _differences(requested, effective, requested) if effective is not None else None
    unsaved = _differences(requested, saved, requested) if saved is not None else None
    if failure is None:
        if unsaved is None or unsaved:
            failure = ("local_edit_unconfirmed", "Hex-Rays did not confirm the requested saved settings.")
        elif effective is None:
            failure = ("local_edit_unconfirmed", "Fresh pseudocode did not confirm exactly one local at the locator.")
        elif readback_mismatch:
            failure = ("local_readback_mismatch", "")
    changed = _differences(before, saved, requested) if saved is not None else None
    if failure is not None:
        code, message = failure
        notes = [message] if message else []
        if effective is not None:
            notes.append(_edit_readback(requested, effective, readback_mismatch or [], unsaved))
        if changed:
            notes.append("This edit left changes in the IDB.")
        failure = code, " ".join(notes)
        if saved is not None or effective is not None:
            _LOG.debug(
                "local_edit %s readback: saved_name=%r, saved_type=%s, changed_in_idb=%s",
                code,
                (saved.name if saved is not None else "unknown") if requested.name is not None else "not requested",
                (saved.type if saved is not None else "unknown") if requested.type is not None else "not requested",
                changed if changed is not None else "unknown",
            )
    return LocalEdit(
        local=effective.fields() if effective is not None else None,
        changed=changed, failure=failure, readback_mismatch=readback_mismatch if failure is not None else None,
    )


def _with_overlap_warnings(
    result: LocalEdit, cfunc: ida_hexrays.cfuncptr_t | None, addresses: ImageAddresses,
) -> LocalEdit:
    if cfunc is None:
        return result
    import ida_hexrays

    try:
        warnings = decompilation_warnings(cfunc, addresses, warning_id=ida_hexrays.WARN_WOULD_OVERLAP)
    except Exception:
        return replace(result, warnings_reason="Hex-Rays overlap warnings could not be read.")
    return replace(result, warnings=warnings) if warnings else result


def _read_fresh_local(
    owner: DatabaseOwner, addresses: ImageAddresses, identity: dict, entry: int, locator: ida_hexrays.lvar_locator_t,
) -> tuple[_LocalState | None, tuple[str, str] | None, ida_hexrays.cfuncptr_t | None]:
    import ida_hexrays

    fresh = None
    try:
        ida_hexrays.mark_cfunc_dirty(entry, False)
        decompiled = decompile_function(owner, addresses, identity, entry)
        if isinstance(decompiled, Outcome):
            return None, (decompiled.error["code"], decompiled.error["message"]), None
        fresh = decompiled
        variable = fresh.get_lvars().find(locator)
        if variable is None:
            return None, None, fresh
        if denied := _uneditable_local(variable):
            return None, denied, fresh
        return _LocalState(locator, _effective(variable), variable.width), None, fresh
    except Exception as exc:
        return None, (
            "local_edit_unconfirmed", str(exc) or "Hex-Rays could not read the edited local in fresh pseudocode.",
        ), fresh


def apply_local_edit(
    owner: DatabaseOwner, addresses: ImageAddresses, identity: dict, entry: int, selector: dict, name: str | None,
    type_source: str | None, undo: EditUndo, *, observation: dict | None = None,
) -> LocalEdit | Outcome:
    key = _input_key(addresses, selector)
    cfunc = decompile_function(owner, addresses, identity, entry)
    if isinstance(cfunc, Outcome):
        return cfunc

    import ida_hexrays

    variables = cfunc.get_lvars()
    variable = _resolve_local(variables, *key)
    if denied := _uneditable_local(variable):
        return LocalEdit(failure=denied)
    tif = None
    if type_source is not None:
        if variable.is_result_var:
            return LocalEdit(failure=_RESULT_TYPE_EDIT)
        tif = parse_object_type(type_source)
        if tif is None:
            return LocalEdit(failure=("invalid_local_type", "Provide one fixed-size C object type IDA can parse."))
    locator = ida_hexrays.lvar_locator_t(variable.location, variable.defea)
    effective = _effective(variable)
    if observation is not None:
        observation["locator"] = {"defea": addresses.coordinate(variable.defea),
                                  "location": _location(variable.location, addresses.coordinate)}
    try:
        settings = read_saved_locals(entry)
        before = saved_local_properties(settings, locator)
    except Exception as exc:
        return LocalEdit(local=effective.fields(), failure=(
            "local_edit_unconfirmed", str(exc) or "Hex-Rays could not read the saved local settings.",
        ))
    requested = _Properties(name, tif)
    fields = _differences(requested, before, requested)
    if "name" in fields and any(
        row.name == name and row.ll != locator for row in settings.lvvec
    ):
        return LocalEdit(local=effective.fields(), failure=("local_name_conflict", "Another local has this saved name."))
    if "type" in fields and not variable.accepts_type(tif):
        return LocalEdit(local=effective.fields(), failure=("local_type_rejected", "Hex-Rays rejected this type for the local."))
    if not fields:
        return _with_overlap_warnings(_observed_edit(requested, before, before, effective), cfunc, addresses)
    if observation is not None:
        observation["before"] = {"saved": before.fields(), "effective": {**effective.fields(), "width": variable.width}}
    info = ida_hexrays.lvar_saved_info_t()
    info.ll = locator
    mask = 0
    if "name" in fields:
        mask |= ida_hexrays.MLI_NAME
        info.name = name
    if "type" in fields:
        mask |= ida_hexrays.MLI_TYPE
        info.type = tif

    try:
        undo.before_write(f"Edit local {effective.name} in {identity['name']}")
    except Exception as exc:
        return LocalEdit(local=effective.fields(), failure=(
            "local_edit_failed", f"Could not prepare Undo for the local edit. {exc}".rstrip(),
        ))

    other_before = None
    if "type" in fields:
        try:
            other_before = _snapshot_locals(variables, locator)
        except Exception:
            _LOG.debug("Could not observe other locals before editing", exc_info=True)
    del variable, variables, cfunc, settings

    failure = None
    try:
        if not ida_hexrays.modify_user_lvar_info(entry, mask, info):
            failure = ("local_edit_rejected", "Hex-Rays rejected the requested saved settings.")
    except Exception as exc:
        failure = ("local_edit_failed", str(exc) or "The local edit could not be completed.")

    try:
        saved = saved_local_properties(read_saved_locals(entry), locator)
    except Exception as exc:
        saved = None
        failure = failure or ("local_edit_unconfirmed", str(exc) or "Hex-Rays could not read back the saved local.")
    state, live_failure, fresh = _read_fresh_local(owner, addresses, identity, entry, locator)
    effective = state.properties if state is not None else None
    result = _observed_edit(requested, before, saved, effective, failure or live_failure)
    if observation is not None:
        observation["after"] = {"saved": saved.fields() if saved is not None else None,
                                "effective": state.fields() if state is not None else None}
        if result.changed is not None:
            observation["changed"] = result.changed
        else:
            observation["unverified"] = True
    if other_before is not None and fresh is not None:
        try:
            result.other_locals = _other_local_changes(addresses, other_before, _snapshot_locals(fresh.get_lvars(), locator))
        except Exception:
            _LOG.debug("Could not observe other locals after editing", exc_info=True)
    return _with_overlap_warnings(result, fresh, addresses)
