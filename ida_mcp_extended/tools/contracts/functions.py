"""Public forms for functions, their frames and Hex-Rays locals."""

from ida_mcp_extended.input_numbers import SAFE_JSON_INTEGER
from ida_mcp_extended.tools.contracts.forms import (
    ADDRESS,
    EXACT_NAME,
    FUNCTION,
    FUNCTION_PROTOTYPE,
    OWNER,
    PSEUDOCODE_LINE,
    SESSION,
    SESSION_SCHEMA,
    contract,
    form,
    one_of,
)


_CONTEXT = {
    "before": {"type": "integer", "minimum": 0, "default": 0},
    "after": {"type": "integer", "minimum": 0, "default": 0},
}
_ASM_WINDOW = one_of(
    form(address=ADDRESS, optional=_CONTEXT),
    form(pseudocode_line=PSEUDOCODE_LINE, optional=_CONTEXT),
)
_LOCATORS = ["locals", "globals", "all"]

FUNCTION_READ = contract(one_of(
    form(optional={"view": {"const": "pseudocode", "default": "pseudocode"},
                   "locators": {"enum": ["none", *_LOCATORS], "default": "none"},
                   "window": form(line={"type": "integer", "minimum": 1}, optional=_CONTEXT), "owner": OWNER}),
    form(view={"const": "locators"}, optional={"locators": {"enum": _LOCATORS, "default": "all"}, "owner": OWNER}),
    form(view={"const": "asm"}, optional={"window": _ASM_WINDOW, "owner": OWNER}),
    form(view={"enum": ["chunks", "frame"]}, optional={"owner": OWNER}),
    session=SESSION, function=FUNCTION,
))

_NAME = {**EXACT_NAME, "description": "New exact name for the function."}
_FRAME_TEXT = {"type": "string", "pattern": r"\S", "not": {"pattern": "[\\u0000\\uD800-\\uDFFF]"}}
_FRAME_TYPE = {**_FRAME_TEXT, "description": "Fixed-size C object type."}
_OFFSET = {
    "description": "Byte offset from frame start.",
    "type": ["integer", "string"],
    "minimum": 0,
    "maximum": SAFE_JSON_INTEGER,
    "pattern": "^0x[0-9a-fA-F]{1,16}$",
}
_FRAME = one_of(
    form(action={"const": "create"}, offset=_OFFSET, name=_FRAME_TEXT, type=_FRAME_TYPE),
    form(action={"const": "update"}, offset=_OFFSET,
         at_least_one={"name": _FRAME_TEXT, "type": _FRAME_TYPE, "new_offset": _OFFSET}),
    form(action={"const": "delete"}, offset=_OFFSET),
)
_BODY = one_of(
    form(action={"enum": ["set_start", "remove_tail", "set_tail_owner"]}, start=ADDRESS),
    form(action={"const": "set_end"}, end=ADDRESS),
    form(action={"const": "add_tail"}, start=ADDRESS, end=ADDRESS),
)

_COMMENT = {"type": ["string", "null"], "minLength": 1, "not": {"type": "string", "pattern": "[\\u0000]"}}
_APPEND_COMMENT = {**_COMMENT, "type": "string"}
_REPEATABLE = {"repeatable": {"type": "boolean", "default": False}}

FUNCTION_EDIT = contract(one_of(
    form(function=FUNCTION, name=_NAME, optional={"prototype": FUNCTION_PROTOTYPE}),
    form(function=FUNCTION, prototype=FUNCTION_PROTOTYPE),
    form(function=FUNCTION, comment=_COMMENT, optional=_REPEATABLE),
    form(function=FUNCTION, append_comment=_APPEND_COMMENT, optional=_REPEATABLE),
    form(function=FUNCTION, pseudocode_line=PSEUDOCODE_LINE, comment=_COMMENT),
    form(function=FUNCTION, pseudocode_line=PSEUDOCODE_LINE, append_comment=_APPEND_COMMENT),
    form(function=FUNCTION, frame=_FRAME),
    form(function=FUNCTION, body=_BODY),
    form(function=FUNCTION, action={"const": "delete", "description": "Delete the function definition at its exact entry."}),
    form(action={"const": "create"}, function=ADDRESS, optional={"end": ADDRESS}),
    session=SESSION_SCHEMA,
))


_LOCAL = form(
    location={"type": "object"}, defea={"anyOf": [ADDRESS, {"type": "null"}]},
    optional={"kind": {"const": "local_locator"}, "name": {"type": "string"}, "edit_hint": {"type": "string"}},
)
_TEXT = {"type": "string", "pattern": r"\S", "not": {"pattern": "[\\u0000\\uD800-\\uDFFF]"}}
_CHANGES = {"name": _TEXT, "type": {**_TEXT, "description": "One fixed-size C object type."}}

LOCAL_EDIT = contract(form(session=SESSION, function=FUNCTION,
                           local={**_LOCAL, "description": "Use location and defea from the same local_locator row. "
                                                           "The full row is also accepted. Its name is display only."},
                           at_least_one=_CHANGES))
