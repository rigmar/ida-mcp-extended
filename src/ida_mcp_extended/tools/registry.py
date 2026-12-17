"""Definitions and validation for the static Extended catalog."""

from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import InitVar, dataclass, field
import inspect
import json
from types import MappingProxyType

from ida_mcp_extended.idb import EditUndo
from ida_mcp_extended.lifecycle.owner import DatabaseOwner
from ida_mcp_extended.outcome import Outcome
from ida_mcp_extended.tools.edits import EditContext, EditStep, finish_edit, run_step


OwnerHandler = Callable[[DatabaseOwner, dict, str], Outcome]
GUIAccess = str | Callable[[dict], str]
CallOwner = Callable[[dict], Awaitable[Outcome]]
BrokerHandler = Callable[[dict, CallOwner], Awaitable[Outcome]]
PRIVATE_READ = "read_opening"
PRIVATE_SNAPSHOT = "function_snapshot"
PRIVATE_BATCH = "cycle_edit_batch"
_PRIVATE_NAMES = frozenset({PRIVATE_READ, PRIVATE_SNAPSHOT, PRIVATE_BATCH, "attach", "ready", "headless_owner"})


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    input_schema: InitVar[dict]
    handler: OwnerHandler | None = None
    gui_access: GUIAccess = "write"
    paged: bool = False
    broker_call: BrokerHandler | None = None
    page_text: Callable[[list, dict | None], str] | None = None
    edit_step: EditStep | None = None
    page_result: Callable[[list], dict] | None = None
    _schema_json: str = field(init=False, repr=False)

    def __post_init__(self, input_schema: dict):
        if not isinstance(self.name, str) or not self.name.isascii() or not self.name.isidentifier():
            raise ValueError(f"Invalid tool name: {self.name!r}")
        if not isinstance(self.description, str) or not self.description.strip():
            raise ValueError(f"{self.name}: a tool description is required.")
        if not isinstance(input_schema, dict) or input_schema.get("type") != "object":
            raise ValueError(f"{self.name}: the input schema must describe an object.")
        if type(self.paged) is not bool:
            raise ValueError(f"{self.name}: paged must be a boolean.")
        if self.page_text is not None and (not self.paged or not callable(self.page_text)):
            raise ValueError(f"{self.name}: page_text requires a paged tool and a callable renderer.")
        if self.page_result is not None and (not self.paged or not callable(self.page_result)):
            raise ValueError(f"{self.name}: page_result requires a paged tool and a callable renderer.")
        if not callable(self.gui_access) and self.gui_access not in ("read", "write"):
            raise ValueError(f"{self.name}: gui_access must specify or select 'read' or 'write'.")
        object.__setattr__(self, "_schema_json", json.dumps(input_schema, ensure_ascii=True, allow_nan=False))

    @property
    def schema(self) -> dict:
        return json.loads(self._schema_json)

    def is_continuation(self, arguments: dict) -> bool:
        return self.paged and set(arguments) == {"continuation"}


class Editor(Tool):
    """One public tool and the operation edit_batch can run under its own Undo."""

    def __init__(self, name: str, description: str, schema: dict, *, step: EditStep):
        super().__init__(name, description, schema, handler=self.execute, edit_step=step)

    def execute(self, owner: DatabaseOwner, arguments: dict, occurrence: str) -> Outcome:
        context = EditContext(owner, EditUndo(owner, self.name, occurrence))
        outcome = run_step(self.edit_step, context, arguments)
        return finish_edit(outcome, context)


def _validate_session(tool: Tool):
    schema = tool.schema
    properties = schema.get("properties")
    session = properties.get("session") if isinstance(properties, dict) else None
    if isinstance(session, dict) and "type" not in session and isinstance(target := session.get("$ref"), str):
        prefix = "#/$defs/"
        definitions = schema.get("$defs")
        if target.startswith(prefix) and isinstance(definitions, dict):
            session = definitions.get(target.removeprefix(prefix))
    required = schema.get("required")
    if not (isinstance(session, dict) and session.get("type") == "string"
            and isinstance(required, list) and "session" in required):
        raise ValueError(f"{tool.name}: a subject tool must require a string session. Use session_form.")


def _validate_handler(tool: Tool, handler, role: str, parameters: tuple[str, ...]):
    targets = (handler, getattr(handler, "__call__", None))
    if not callable(handler) or any(
        inspect.iscoroutinefunction(target) or inspect.isasyncgenfunction(target)
        or inspect.isgeneratorfunction(target) for target in targets
    ):
        raise TypeError(f"{tool.name}: {role} must be synchronous.")
    try:
        inspect.signature(handler).bind(*parameters)
    except (TypeError, ValueError) as exc:
        raise TypeError(f"{tool.name}: {role} must accept ({', '.join(parameters)}).") from exc


def assemble(builtins: Iterable[Tool], subject_tools: Iterable[Tool]) -> Mapping[str, Tool]:
    catalog: dict[str, Tool] = {}

    def add(tool: Tool, *, require_handler: bool):
        if not isinstance(tool, Tool):
            raise TypeError("Each catalog entry must be a Tool declaration.")
        if tool.name in _PRIVATE_NAMES or tool.name in catalog:
            raise ValueError(f"Duplicate or private tool name: {tool.name}")
        if tool.handler is not None or require_handler:
            _validate_handler(tool, tool.handler, "owner handler", ("owner", "arguments", "occurrence"))
        if tool.edit_step is not None:
            _validate_handler(tool, tool.edit_step, "edit step", ("context", "arguments"))
        if require_handler:
            _validate_session(tool)
        catalog[tool.name] = tool

    for builtin in builtins:
        add(builtin, require_handler=False)
    for subject in subject_tools:
        add(subject, require_handler=True)
    return MappingProxyType(catalog)
