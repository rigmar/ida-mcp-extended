"""Closed JSON forms, selectors and local references shared by public tools."""

from collections.abc import Iterator

from ida_mcp_extended.idb.addresses import HEX_ADDRESS, NATIVE_EA, RVA
from ida_mcp_extended.idb.local_types import LOCAL_NAME_INVALID_CHARACTERS


SESSION_SCHEMA = {"type": "string", "minLength": 1, "description": "ID of one IDB opening from database_open."}


def form(*, optional=None, at_least_one=None, **required) -> dict:
    properties = {**required, **(optional or {}), **(at_least_one or {})}
    schema = {"type": "object", "properties": properties, "required": list(required), "additionalProperties": False}
    if at_least_one:
        # Carry the presence rule in the same form that exposes all its fields.
        note_at = next((name for name, field in required.items() if "const" in field), next(iter(at_least_one)))
        field = properties[note_at]
        hint = "Provide at least one of " + " or ".join(at_least_one) + "."
        properties[note_at] = {**field, "description": (field.get("description", "") + " " + hint).strip()}
        schema["if"] = {"type": "object"}
        schema["then"] = {"anyOf": [{"required": [name]} for name in at_least_one]}
    return schema


def session_form(**fields) -> dict:
    return form(session=SESSION_SCHEMA, **fields)


def one_of(*cases: dict, **common) -> dict:
    if not common:
        return {"type": "object", "oneOf": list(cases)}

    return {
        "type": "object", "properties": common, "required": list(common),
        "oneOf": [
            {**case, "properties": {**common, **case["properties"]},
             "required": list(dict.fromkeys((*common, *case["required"])))}
            for case in cases
        ],
    }


def ref(name: str) -> dict:
    return {"$ref": f"#/$defs/{name}"}


def _local_refs(node: object) -> Iterator[str]:
    if isinstance(node, dict):
        target = node.get("$ref")
        if isinstance(target, str) and target.startswith("#/$defs/"):
            yield target.removeprefix("#/$defs/")
        for value in node.values():
            yield from _local_refs(value)
    elif isinstance(node, list):
        for value in node:
            yield from _local_refs(value)


def contract(schema: dict, **local: dict) -> dict:
    """Attach the definitions reached from this tool's root."""
    available = {**SELECTOR_DEFS, **local}
    definitions = {}
    pending = list(_local_refs(schema))
    for name in pending:
        if name not in definitions:
            definitions[name] = available[name]
            pending.extend(_local_refs(definitions[name]))
    return {**schema, "$defs": definitions} if definitions else schema


SESSION = ref("session")
ADDRESS = ref("address")
OWNER = {**ADDRESS, "description": "Exact entry address of the function that owns this shared tail."}
FUNCTION = ref("function")
EXACT_NAME = {"type": "string", "pattern": r"\S", "not": {"pattern": "[\\u0000]"}}
FUNCTION_PROTOTYPE = {**EXACT_NAME, "description": "Single named or unnamed C function declaration."}
LOCAL_TYPE_NAME = {"type": "string", "pattern": r"\S", "not": {"pattern": LOCAL_NAME_INVALID_CHARACTERS}}
PSEUDOCODE_LINE = {"type": "integer", "minimum": 1,
                   "description": "One-based line number in the current pseudocode."}
_HEX = {"type": "string", "pattern": f"^{HEX_ADDRESS}$"}
_EA = {**_HEX, "description": "Address shown in IDA."}

SELECTOR_DEFS = {
    "session": SESSION_SCHEMA,
    "address": one_of(
        form(**{RVA: {**_HEX, "description": "Offset from the main image base."}}),
        form(**{NATIVE_EA: _EA}),
    ),
    "function": one_of(form(name={"type": "string", "minLength": 1}), ADDRESS),
}
