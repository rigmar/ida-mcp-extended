"""Inputs for reading, creating, and editing Local Types."""

from ida_mcp_extended.idb.local_types import LOCAL_NAME_INVALID_CHARACTERS, LOCAL_TYPE_KINDS, MAX_LOCAL_TYPE_ORDINAL
from ida_mcp_extended.input_numbers import SAFE_JSON_INTEGER
from ida_mcp_extended.tools.contracts.forms import ADDRESS, EXACT_NAME, LOCAL_TYPE_NAME, SESSION, contract, form, one_of, ref

_BOOL = {"type": "boolean"}
_SIZE = {"type": "integer", "minimum": 1, "maximum": SAFE_JSON_INTEGER, "description": "Exact size in bytes."}
_WIDTH = {"enum": [1, 2, 4, 8], "description": "Template field size in bytes. Default: IDB pointer width."}
_ALIGNMENT = {"type": "integer", "minimum": 1, "maximum": 16384, "description": "Byte alignment, a power of two."}
_COMMENT = {"type": "string", "not": {"pattern": "[\\u0000]"}}
_TYPE = {**EXACT_NAME, "description": "One fixed-size C object type."}
_OFFSET = {"type": ["integer", "string"], "minimum": 0, "maximum": SAFE_JSON_INTEGER,
           "pattern": "^0x[0-9a-fA-F]{1,16}$", "description": "Byte offset from the structure start."}
_ORDINAL = {"type": "integer", "minimum": 1, "maximum": MAX_LOCAL_TYPE_ORDINAL}

TYPE_READ = contract(one_of(
    form(
        name={"type": "string", "minLength": 1, "not": {"pattern": LOCAL_NAME_INVALID_CHARACTERS},
              "description": "Exact name from Local Types."},
        optional={"kind": {"enum": list(LOCAL_TYPE_KINDS), "description": "Filter by the kind of the selected entry."}},
    ),
    form(ordinal={**_ORDINAL, "description": "Local Types slot number from object_search or IDA."}),
    session=SESSION,
))

TYPE_CREATE = contract(one_of(
    form(kind={"const": "struct"}, name=LOCAL_TYPE_NAME, size=_SIZE, alignment=_ALIGNMENT,
         optional={"field_size": _WIDTH, "cppobj": _BOOL,
                   "parents": {"type": "array", "items": LOCAL_TYPE_NAME, "uniqueItems": True}}),
    form(kind={"enum": ["enum", "union", "typedef"]}, declaration=EXACT_NAME, optional={"replace": _BOOL}),
    session=SESSION,
))

_POSITION = {"bit": {"type": "integer", "minimum": 0, "maximum": 7}, "force": _BOOL}
_FIELD = one_of(
    form(offset=_OFFSET, optional=_POSITION,
         at_least_one={"name": EXACT_NAME, "type": _TYPE, "vptr": _BOOL, "comment": _COMMENT}),
    form(offset=_OFFSET, reset={"const": True}, optional=_POSITION),
)
_CHANGES = {"new_name": LOCAL_TYPE_NAME, "size": _SIZE, "alignment": _ALIGNMENT, "cppobj": _BOOL,
            "comment": _COMMENT, "fields": {"type": "array", "minItems": 1, "items": ref("field_edit")}}
_OPTIONS = {"field_size": _WIDTH, "force": {**_BOOL, "description": "Confirm losses from resizing only."}}

TYPE_EDIT = contract(one_of(
    form(name=LOCAL_TYPE_NAME, optional=_OPTIONS, at_least_one=_CHANGES),
    form(ordinal=_ORDINAL, optional=_OPTIONS, at_least_one=_CHANGES),
    session=SESSION,
), field_edit=_FIELD)

VTABLE_CREATE = contract(one_of(
    form(object=LOCAL_TYPE_NAME, address=ADDRESS, optional={"offset": _OFFSET}),
    form(object=LOCAL_TYPE_NAME, declaration=EXACT_NAME, optional={"offset": _OFFSET}),
    session=SESSION,
))

_SLOT = form(offset=_OFFSET, at_least_one={
    "name": EXACT_NAME, "type": {**_TYPE, "description": "Function pointer type, or void *."},
    "comment": _COMMENT, "target": {"anyOf": [ADDRESS, {"type": "null"}]},
})
_VTABLE_CHANGES = {"size": _SIZE, "fields": {"type": "array", "minItems": 1, "items": ref("vtable_slot")}}
VTABLE_EDIT = contract(one_of(
    form(name=LOCAL_TYPE_NAME, address=ADDRESS), form(ordinal=_ORDINAL, address=ADDRESS),
    form(name=LOCAL_TYPE_NAME, at_least_one=_VTABLE_CHANGES),
    form(ordinal=_ORDINAL, at_least_one=_VTABLE_CHANGES),
    session=SESSION,
), vtable_slot=_SLOT)
