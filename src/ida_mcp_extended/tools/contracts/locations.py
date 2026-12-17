"""Input forms for static bytes, data items, operands, and calls."""

from ida_mcp_extended.idb.data import NUMERIC_DATA_FLAGS
from ida_mcp_extended.input_numbers import SAFE_JSON_INTEGER
from ida_mcp_extended.tools.contracts.forms import (
    ADDRESS, EXACT_NAME, FUNCTION, FUNCTION_PROTOTYPE, LOCAL_TYPE_NAME, OWNER,
    PSEUDOCODE_LINE, SESSION, SESSION_SCHEMA, contract, form, one_of, ref,
)


_SIZE = {"type": "integer", "minimum": 1, "maximum": SAFE_JSON_INTEGER,
         "description": "Length of the range in octets."}
_OPERAND = {"type": "integer", "minimum": 0,
            "description": "Zero-based SDK operand slot, including hidden slots. Omit to inspect all slots."}
_DATA = {"const": "data"}
_CALL = {"const": "call"}

LOCATION_READ = contract(one_of(
    form(kind={"const": "bytes"}, address=ADDRESS, size=_SIZE),
    form(kind=_DATA, address=ADDRESS),
    form(kind={"const": "operand"}, address=ADDRESS, optional={"operand": _OPERAND, "owner": OWNER}),
    form(kind=_CALL, address=ADDRESS, optional={"owner": OWNER}),
    form(kind=_CALL, function=FUNCTION, pseudocode_line=PSEUDOCODE_LINE, optional={"owner": OWNER}),
    session=SESSION,
))

_MARKUP_RANGE = ref("range")
_COUNT = {"type": "integer", "minimum": 1, "maximum": SAFE_JSON_INTEGER}
_UDT = {"enum": ["struct", "union"]}
_MARKUP_DEFS = {
    "range": form(start=ADDRESS, end=ADDRESS),
    "layout": one_of(
        form(kind={"enum": list(NUMERIC_DATA_FLAGS)}, optional={"count": _COUNT}),
        form(kind=_UDT, name=LOCAL_TYPE_NAME, optional={"count": _COUNT}),
        form(kind=_UDT, name=LOCAL_TYPE_NAME, size=_SIZE),
        form(kind={"const": "string"}, size=_SIZE, optional={
            "string_type": {"type": "integer", "minimum": -(1 << 31), "maximum": (1 << 32) - 1},
        }),
    ),
}
_MAKE_CODE = {"const": "make_code"}
_MAKE_DATA = {"const": "make_data"}
_UNDEFINE = {"const": "undefine"}
_SET_NAME = {"const": "set_name"}
_SET_TYPE = {"const": "set_type"}
_SET_CALL_TYPE = {"const": "set_call_type"}
_ADDRESS_TYPE = {"type": ["string", "null"], "pattern": r"\S", "not": {"type": "string", "pattern": "[\\u0000]"},
                 "description": "One C object type, or null to clear the saved address type."}
LOCATION_EDIT = contract(one_of(
    form(action=_MAKE_CODE, address=ADDRESS, optional={"replace": _MARKUP_RANGE}),
    form(action=_MAKE_CODE, range=_MARKUP_RANGE, optional={"replace": _MARKUP_RANGE}),
    form(action=_MAKE_DATA, address=ADDRESS, layout=ref("layout"), optional={"replace": _MARKUP_RANGE}),
    form(action=_UNDEFINE, address=ADDRESS),
    form(action=_UNDEFINE, range=_MARKUP_RANGE),
    form(action=_SET_NAME, address=ADDRESS, name=EXACT_NAME),
    form(action=_SET_TYPE, address=ADDRESS, type=_ADDRESS_TYPE),
    form(action=_SET_CALL_TYPE, address=ADDRESS, prototype={"oneOf": [FUNCTION_PROTOTYPE, {"type": "null"}]}),
    form(action=_SET_CALL_TYPE, address=ADDRESS, from_target={"const": True}, optional={"owner": OWNER}),
    session=SESSION_SCHEMA,
), **_MARKUP_DEFS)
