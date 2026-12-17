"""Execute a single edit or an ordered batch under its outer Undo point."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from functools import cached_property
from itertools import chain

from ida_mcp_extended.idb import EditUndo, SelectionError, undo_edit
from ida_mcp_extended.idb.addresses import ImageAddresses
from ida_mcp_extended.idb.comments import CommentLines
from ida_mcp_extended.idb.decompilation import refresh_open_pseudocode
from ida_mcp_extended.idb.functions import resolve_function
from ida_mcp_extended.lifecycle.owner import DatabaseOwner
from ida_mcp_extended.outcome import Outcome, error, ok
from ida_mcp_extended.transport.results import ResultRows


@dataclass
class EditContext:
    owner: DatabaseOwner
    undo: EditUndo
    observation: dict | None = None
    comments: CommentLines | None = None
    edited_functions: set[int] = field(default_factory=set)
    types_changed: bool = False

    @cached_property
    def addresses(self) -> ImageAddresses:
        return ImageAddresses()

    def refresh_view(self) -> dict | None:
        if not (self.types_changed or self.edited_functions):
            return None
        import ida_kernwin

        if not ida_kernwin.is_idaq():
            return None
        try:
            return refresh_open_pseudocode(self.owner, None if self.types_changed else self.edited_functions)
        except Exception as exc:
            return {"message": str(exc)}


EditStep = Callable[[EditContext, dict], Outcome]


def run_step(step: EditStep, context: EditContext, arguments: dict) -> Outcome:
    try:
        return step(context, arguments)
    except SelectionError as exc:
        return error(exc.code, str(exc), **exc.details)


def finish_edit(outcome: Outcome, context: EditContext, *, rows: list[dict] | None = None) -> Outcome:
    extra = {}
    if context.undo.created is not None:
        extra["undo_point"] = context.undo.created
        if problem := context.refresh_view():
            extra["view_refresh_error"] = problem
    if outcome.status == "ok":
        payload = {**outcome.result, **extra}
        if rows is not None:
            return ok(ResultRows(chain((payload,), rows)))
        return ok(payload)
    if not extra or outcome.error is None:
        return outcome
    failure = outcome.error
    details = {**failure.get("details", {}), **extra}
    return replace(outcome, error={**failure, "details": details})


def edit_undo(owner: DatabaseOwner, arguments: dict, _occurrence: str) -> Outcome:
    target = arguments.get("occurrence_id")
    force = arguments.get("force") is True
    label = undo_edit(owner, target, force=force)
    if force:
        return ok({"undone_label": label})
    return ok({"undone_occurrence_id": target})


def _comment_group(context, steps, start):
    """Keep the original line numbers only across consecutive comments on one function."""
    target = steps[start]["arguments"].get("function")
    numbers = set()
    entry = None
    end = start
    while end < len(steps):
        step = steps[end]
        args = step["arguments"]
        if step["tool"] != "function_edit" or not ("comment" in args or "append_comment" in args):
            break
        if args["function"] != target:
            try:
                if entry is None:
                    entry = resolve_function(context.addresses, target, None, exact=True)[0]
                if resolve_function(context.addresses, args["function"], None, exact=True)[0] != entry:
                    break
            except SelectionError:
                break  # Let the step report its own error in order.
        if "pseudocode_line" in args:
            numbers.add(int(args["pseudocode_line"]))
        end += 1
    return max(start + 1, end), CommentLines(numbers) if numbers else None


def edit_batch(editors: Mapping[str, EditStep], owner: DatabaseOwner, arguments: dict, occurrence: str,
               *, receipt: list[dict] | None = None) -> Outcome:
    steps = arguments["steps"]
    undo = EditUndo(owner, "edit_batch", occurrence, label=f"Apply edit batch ({len(steps)} steps)")
    context = EditContext(owner, undo)

    rows = []
    group_end = 0
    for index, step in enumerate(steps):
        if receipt is not None:
            context.observation = {"step": index, "tool": step["tool"]}
            receipt.append(context.observation)
        writes = undo.attempts
        try:
            if index == group_end:
                group_end, context.comments = _comment_group(context, steps, index)
            outcome = run_step(editors[step["tool"]], context, step["arguments"])
        except Exception as exc:
            outcome = error("step_failed", str(exc) or "The edit step could not be completed.")
        failure = outcome.error
        if context.observation is not None:
            record = context.observation
            facts = failure.get("details", {}) if failure else outcome.result
            record["status"] = outcome.status
            if "changed" in facts:
                record.setdefault("changed", facts["changed"])
            elif undo.attempts == writes and failure and failure["code"] != "step_failed":
                record.setdefault("changed", [])
            if "changed" not in record or facts.get("unverified"):
                record["unverified"] = True
        if failure is not None:
            message = f"steps[{index}]: {failure['message']}"
            details = dict(failure.get("details", {}))
            previous_changes = [{"step": previous, "tool": steps[previous]["tool"], **row}
                                for previous, row in enumerate(rows) if row.get("changed") or row.get("other_locals")]
            if previous_changes:
                message += " See previous_changes for earlier edit results."
                details["previous_changes"] = previous_changes
            outcome = error(failure["code"], message, failed_step=index, **details)
            return finish_edit(outcome, context)
        rows.append(outcome.result)
    summary = ok({"kind": "edit_batch", "completed_steps": len(rows)})
    return finish_edit(summary, context, rows=rows)
