"""Edit a function comment or the native trailing comment of a pseudocode line."""

from ida_mcp_extended.idb import EditUndo, SelectionError
from ida_mcp_extended.idb.decompilation import decompile_function
from ida_mcp_extended.outcome import Outcome, error, ok


class CommentLines:
    """Resolve the requested tails before a comment can move the following lines."""

    def __init__(self, numbers):
        self.numbers = numbers
        self.locations = {}
        self.cfunc = None

    def prepare(self, owner, addresses, identity, entry):
        if self.cfunc is not None:
            return None
        cfunc = decompile_function(owner, addresses, identity, entry)
        if isinstance(cfunc, Outcome):
            return cfunc
        self.cfunc = cfunc
        for number in self.numbers:
            try:
                self.locations[number] = _select_line(cfunc, number)
            except SelectionError as exc:
                self.locations[number] = exc.with_traceback(None)
        return None


def edit_comment(owner, addresses, entry: int, identity: dict, arguments: dict, undo: EditUndo,
                 lines: CommentLines | None = None, *, observation: dict | None = None) -> Outcome:
    import ida_funcs

    result = {"function": identity}
    number = arguments.get("pseudocode_line")
    repeatable = arguments.get("repeatable", False)
    location = None
    cfunc = None
    try:
        if lines is None and number is not None:
            lines = CommentLines([int(number)])
        if lines is not None:
            failure = lines.prepare(owner, addresses, identity, entry)
            if failure:
                return failure
        if number is None:
            result["repeatable"] = repeatable
        else:
            number = int(number)
            result["pseudocode_line"] = number
            cfunc = lines.cfunc
            location = lines.locations[number]
            if isinstance(location, SelectionError):
                return error(location.code, str(location), **result, **location.details, changed=[])
        previous = _stored_comment(entry, location, repeatable)
    except Exception as exc:
        return error("source_unavailable", f"Could not read the comment before editing. {exc}".rstrip(), **result, changed=[])

    if "append_comment" in arguments:
        addition = arguments["append_comment"]
        requested = previous + "\n" + addition if previous else addition
    else:
        requested = arguments["comment"]
    result.update(comment=previous, changed=[])
    if previous != requested:
        try:
            undo.before_write(f"Edit comment in {identity['name']}")
        except Exception as exc:
            return error("comment_write_failed", str(exc) or "Could not prepare Undo.", **result)
        failure = None
        try:
            if location is not None:
                cfunc.set_user_cmt(location, requested or "")
                cfunc.save_user_cmts()
            elif not ida_funcs.set_func_cmt_ea(entry, requested or "", repeatable):
                failure = "IDA rejected the comment write."
        except Exception as exc:
            failure = str(exc) or "IDA raised an error writing the comment."
        try:
            actual = _stored_comment(entry, location, repeatable)
        except Exception as exc:
            message = f"Could not read back the stored comment. {exc}".rstrip()
            del result["comment"], result["changed"]
            return error("comment_write_failed" if failure else "comment_unconfirmed",
                         f"{failure} {message}" if failure else message, **result)
        result.update(comment=actual, changed=["comment"] if previous != actual else [])
        if observation is not None and result["changed"]:
            site = {"kind": "repeatable" if repeatable else "regular", "entry": identity["entry"]}
            if location is not None:
                site.update(kind="pseudocode", address=addresses.coordinate(location.ea), itp=location.itp)
            site["action"] = "remove" if not actual else "update" if previous else "add"
            observation["comment_site"] = site
        if failure or actual != requested:
            return error("comment_write_failed" if failure else "comment_unconfirmed",
                         failure or "The stored comment differs from the requested text.", **result)

    try:
        if location is not None and requested is not None:
            if result["changed"]:
                cfunc.refresh_func_ctext()
            if not _attached(cfunc, location, requested):
                return error("comment_display_unconfirmed",
                             "The comment is stored, but Hex-Rays did not use it at the selected location.", **result)
    except Exception as exc:
        return error("comment_display_unconfirmed",
                     f"Could not display the stored comment in pseudocode. {exc}".rstrip(), **result)
    return ok(result)


def _select_line(cfunc, number: int):
    import ida_hexrays as hr
    import ida_idaapi

    rows = cfunc.get_pseudocode()
    if not 1 <= number <= len(rows):
        raise SelectionError("invalid_scope", f"Pseudocode line {number} is outside the current function.",
                             total_lines=len(rows))
    tail = hr.ctree_item_t()
    # SDK 940: the return value concerns the cursor item; ptail is independent.
    cfunc.get_line_item(rows[number - 1].line, 0, number > cfunc.hdrlines, None, None, tail)
    if tail.citype != hr.VDI_TAIL or tail.loc.ea == ida_idaapi.BADADDR or tail.loc.itp == hr.ITP_EMPTY:
        if tail.citype == hr.VDI_FUNC:
            raise SelectionError("invalid_target", "Omit pseudocode_line to edit this function comment.")
        raise SelectionError("invalid_target", "Hex-Rays returned no trailing comment position for this line.")
    location = hr.treeloc_t()
    location.ea, location.itp = tail.loc.ea, tail.loc.itp
    return location


def _stored_comment(entry, location, repeatable):
    if location is None:
        import ida_funcs

        return ida_funcs.get_func_cmt_ea(entry, repeatable) or None

    import ida_hexrays as hr

    comments = hr.restore_user_cmts(entry)
    if comments is None:
        return None
    try:
        it = hr.user_cmts_find(comments, location)
        return None if it == hr.user_cmts_end(comments) else hr.user_cmts_second(it).c_str()
    finally:
        hr.user_cmts_free(comments)


def _attached(cfunc, location, text: str) -> bool:
    import ida_hexrays as hr

    # Generate the pseudocode so the SDK sets citem_cmt_t.used on the live map.
    cfunc.get_pseudocode()
    comments = cfunc.user_cmts
    if comments is None:
        return False
    it = hr.user_cmts_find(comments, location)
    if it == hr.user_cmts_end(comments):
        return False
    comment = hr.user_cmts_second(it)
    return comment.used and comment.c_str() == text
