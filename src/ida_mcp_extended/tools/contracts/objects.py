"""Public forms for image overview, catalog search and cross-references."""

from ida_mcp_extended.idb.local_types import LOCAL_TYPE_KINDS
from ida_mcp_extended.idb.memory import BYTE_PATTERN_SYNTAX
from ida_mcp_extended.input_numbers import INTEGER_SYNTAX, SAFE_JSON_INTEGER
from ida_mcp_extended.tools.contracts.forms import (
    ADDRESS,
    FUNCTION,
    LOCAL_TYPE_NAME,
    OWNER,
    SESSION,
    SESSION_SCHEMA,
    contract,
    form,
    one_of,
    ref,
    session_form,
)


IMAGE_OVERVIEW = session_form()

_FIELDS = {
    "name": {"type": "string", "minLength": 1,
             "description": "For functions, data, imports, exports, names, and local_types. Case-sensitive "
                            "name or literal substring, using IDA's catalog name for imports and exports."},
    "type_kind": {"enum": list(LOCAL_TYPE_KINDS),
                  "description": "For local_types only. Filter by the entry's own kind."},
    "match": {"enum": ["exact", "contains", "regex"],
              "description": "For name, exact (default) or contains. For text, regex selects Python re.search."},
    "module": {"type": "string", "minLength": 1,
               "description": "For imports only. Exact IDA import group name from an image_overview "
                              "import_module row (e.g. a library name or .dynsym)."},
    "text": {"type": "string", "minLength": 1,
             "description": "For strings only. Literal substring by default or Python pattern with match=regex."},
    "address": {**ADDRESS, "description": "For data only. An address inside a defined data item."},
    "pattern": {"type": "string", "pattern": BYTE_PATTERN_SYNTAX,
                "description": "For bytes only. Whitespace-separated hex octets or ? wildcards. "
                               "At least one token must be an exact octet."},
    "value": {"oneOf": [{"type": "integer", "minimum": -SAFE_JSON_INTEGER, "maximum": SAFE_JSON_INTEGER},
                        {"type": "string", "pattern": INTEGER_SYNTAX}],
              "description": "For immediate only. Exact integer. Use a decimal or 0x string outside the "
                             "safe JSON integer range. A sign is optional."},
    "width_bits": {"type": "integer", "minimum": 1, "maximum": 64,
                   "description": "For immediate only. Filter by the decoded operand value width in bits."},
    "range": {**form(start=ADDRESS, end=ADDRESS),
              "description": "For bytes and immediate only. Start inclusive, end exclusive. "
                             "By default search the whole current database."},
}
_NAMED = {"enum": ["data", "exports", "names"]}
_FUNCTIONS = {"const": "functions"}
_FUNCTION_ORDER = {
    "sort": {"enum": ["size_desc", "size_asc"],
             "description": "Sort matching functions by size. Default order and ties follow IDA's function catalog."},
    "limit": {"type": "integer", "minimum": 1,
              "description": "Maximum number of matching functions in the entire result, after sorting. Default: all."},
}
_NAME = ref("catalog_search_name")
_MATCH = {"match": ref("catalog_name_match")}
_IMPORT = {"const": "imports"}
_MODULE = {"module": ref("import_group")}
_LOCAL = {"const": "local_types"}
_TYPE_KIND = {"type_kind": ref("type_kind")}
_STRINGS = {"const": "strings"}
_RANGE = {"range": ref("search_range")}

OBJECT_SEARCH = contract(one_of(
        form(kind=_FUNCTIONS, optional=_FUNCTION_ORDER),
        form(kind=_FUNCTIONS, name=_NAME, optional={**_MATCH, **_FUNCTION_ORDER}),
        form(kind=_NAMED),
        form(kind=_NAMED, name=_NAME, optional=_MATCH),
        form(kind={"const": "data"}, address=_FIELDS["address"]),
        form(kind=_IMPORT, optional=_MODULE),
        form(kind=_IMPORT, name=_NAME, optional={**_MODULE, **_MATCH}),
        form(kind=_LOCAL, optional=_TYPE_KIND),
        form(kind=_LOCAL, name=_NAME, optional={**_TYPE_KIND, **_MATCH}),
        form(kind=_STRINGS),
        form(kind=_STRINGS, text=_FIELDS["text"], optional={"match": {**_FIELDS["match"], "const": "regex"}}),
        form(kind={"const": "bytes"}, pattern=_FIELDS["pattern"], optional=_RANGE),
        form(kind={"const": "immediate"}, value=_FIELDS["value"], optional={**_RANGE, "width_bits": _FIELDS["width_bits"]}),
        session=SESSION_SCHEMA,
        kind={"description": "Catalog to list or search. The names kind reads IDA's Names window; "
                             "local_types reads the current database's Local Types."},
), catalog_search_name=_FIELDS["name"],
    catalog_name_match={**_FIELDS["match"], "enum": ["exact", "contains"]}, search_range=_FIELDS["range"],
    import_group=_FIELDS["module"], type_kind=_FIELDS["type_kind"])


_ADDRESS_ENDPOINT = one_of(
    ADDRESS,
    form(function=FUNCTION),
    form(data=ADDRESS),
)
_TARGET = one_of(ref("xref_address"), form(type=LOCAL_TYPE_NAME, optional={"field": LOCAL_TYPE_NAME}))


def references_find_contract(typed_filters) -> dict:
    filters = {"enum": ["all", "non_flow", "code", "data", *typed_filters]}
    return contract(one_of(
        form(**{"from": ref("xref_address")}, optional={"filter": filters}),
        form(to=_TARGET, optional={"filter": filters}),
        form(function=FUNCTION, optional={"owner": OWNER}),
        session=SESSION,
    ), xref_address=_ADDRESS_ENDPOINT)
