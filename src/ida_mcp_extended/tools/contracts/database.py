"""Session, request journal and batch envelope inputs."""

from ida_mcp_extended.tools.contracts.forms import SESSION_SCHEMA, form, one_of, session_form


_PATH = {"type": "string", "minLength": 1, "description": "Absolute path on the IDA host."}
_BACKEND = {"enum": ["idalib", "gui"], "default": "idalib"}
_IDB = {"const": "idb"}
_OPEN_SESSION = {"const": "session"}
_OCCURRENCE = {"type": "string", "minLength": 1}

DATABASE_OPEN = one_of(
    form(source={"const": "binary"}, path=_PATH, optional={
        "backend": _BACKEND,
        "idb_path": {**_PATH, "description": "Absolute path for a new .i64. Defaults to the binary's path with suffix .i64."},
    }),
    form(source=_IDB, path=_PATH, optional={"backend": _BACKEND}),
    form(source=_OPEN_SESSION),
    form(source=_OPEN_SESSION, session=SESSION_SCHEMA),
    form(source=_OPEN_SESSION, path=_PATH),
)

DATABASE_SAVE = session_form(optional={"path": _PATH, "replace_existing": {"type": "boolean"}})
DATABASE_CLOSE = session_form(changes={"enum": ["save", "discard"]})
REQUEST_LOOKUP = one_of(
    form(occurrence_id=_OCCURRENCE),
    form(request_id={"type": ["integer", "string"], "description":
                     "Original JSON-RPC ID in this MCP session. Numeric 7 and 7.0 identify the same request. "
                     "The string '7' is distinct."}),
)

CONTINUATION = form(continuation=form(
    occurrence_id=_OCCURRENCE, cursor={"type": "integer", "minimum": 0},
))


EDIT_UNDO = one_of(
    form(occurrence_id=_OCCURRENCE),
    form(force={"type": "boolean", "const": True}),
    session=SESSION_SCHEMA,
)


def batch_steps(editors=None):
    selector = {"enum": list(editors)} if editors is not None else {"type": "string", "minLength": 1}
    return {"type": "array", "minItems": 1, "items": form(tool=selector, arguments={"type": "object"})}


EDIT_BATCH = session_form(steps=batch_steps())
