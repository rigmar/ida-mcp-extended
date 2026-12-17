"""Public lifecycle and journal tools with their existing broker routes."""

from ida_mcp_extended.lifecycle.owner import DatabaseOwner
from ida_mcp_extended.tools.contracts import database as contracts
from ida_mcp_extended.tools.registry import Tool


DATABASE_OPEN = Tool(
    "database_open",
    "Open a binary or .i64. For a binary, an existing adjacent database is reported; "
    "open it with source=idb or set idb_path to start a new analysis elsewhere. "
    "Use source=session alone to list openings. Add either session or path to select an existing opening. "
    "Pass the returned session to database tools.",
    contracts.DATABASE_OPEN,
)
DATABASE_SAVE = Tool(
    "database_save",
    "Save a packed .i64 in place or at an absolute copy path without switching the session. "
    "pack_mode_restored=true means the prior IDB packing mode is active.",
    contracts.DATABASE_SAVE,
    handler=DatabaseOwner.save,
)
DATABASE_CLOSE = Tool(
    "database_close",
    "Close an IDAlib session. save writes the working .i64. discard skips that save. "
    "Unpacked components may retain edits. "
    "A new analysis closed without saving leaves no .i64.",
    contracts.DATABASE_CLOSE,
)
REQUEST_LOOKUP = Tool(
    "request_lookup",
    "Read journal diagnostics for an occurrence_id or its JSON-RPC request_id in this MCP session.",
    contracts.REQUEST_LOOKUP,
)

BUILTIN_TOOLS = (DATABASE_OPEN, DATABASE_SAVE, DATABASE_CLOSE, REQUEST_LOOKUP)
