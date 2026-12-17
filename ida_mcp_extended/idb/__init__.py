"""Shared operations on the current IDA database."""


class SelectionError(ValueError):
    def __init__(self, code: str, message: str, **details):
        super().__init__(message)
        self.code = code
        self.details = details


class EditUndo:
    """Create at most one IDA Undo point for a direct edit or a whole batch."""

    def __init__(self, owner, action: str, occurrence: str, *, label: str | None = None):
        self.owner = owner
        self.action = action
        self.occurrence = occurrence
        self.label = label
        self.created: bool | None = None
        self.attempts = 0

    @property
    def action_name(self):
        return f"{self.action}:{self.occurrence}"

    def before_write(self, label: str):
        self.attempts += 1
        if self.created is not None:
            return
        try:
            import ida_undo
        except ImportError:
            self.created = False
        else:
            label = self.label if self.label is not None else label
            label = f"{label} [{self.occurrence}]"
            self.created = bool(ida_undo.create_undo_point(self.action_name, label))
        if self.created:
            self.owner.undo_labels[self.occurrence] = label
        else:
            # A write without a new boundary can join an earlier group.
            self.owner.undo_labels.clear()


def undo_edit(owner, occurrence: str | None, *, force: bool) -> str:
    """Undo one group. Only an explicit force can select the top without an edit ID."""
    if force and occurrence is not None:
        raise SelectionError("invalid_arguments", "Provide either occurrence_id or force=true.")
    if not force and occurrence not in owner.undo_labels:
        raise SelectionError("undo_unavailable", "No unused Undo point for this edit in the current opening.")
    try:
        import ida_undo

        top = ida_undo.get_undo_action_label()
    except Exception as exc:
        raise SelectionError("undo_unavailable", f"Could not read IDA's Undo history. {exc}") from exc
    if top is None:
        raise SelectionError("undo_unavailable", "There is no group to undo in IDA.")
    if force:
        # A forced Undo can also consume one of our own points.
        occurrence = next((key for key, label in reversed(owner.undo_labels.items()) if label == top), None)
    elif top != owner.undo_labels[occurrence]:
        raise SelectionError("undo_not_on_top", f"The requested edit is not on top. IDA shows {top!r}.",
                             top_label=top)

    # A native attempt can change the IDB even if confirmation fails.
    if occurrence is not None:
        del owner.undo_labels[occurrence]
    owner.undo_in_progress = True
    try:
        undone = ida_undo.perform_undo()
        # Consecutive user actions can have identical labels.
        confirmed = (undone and ida_undo.get_redo_action_label() == top
                     and (force or ida_undo.get_undo_action_label() != top))
    except Exception as exc:
        raise SelectionError("undo_unconfirmed",
                             f"Could not confirm Undo. Read the affected objects again. {exc}") from exc
    finally:
        owner.undo_in_progress = False
    if not undone:
        raise SelectionError("undo_failed", "IDA declined the Undo attempt. Read the affected objects again.")
    if not confirmed:
        raise SelectionError("undo_unconfirmed",
                             "IDA did not confirm the move to Redo. Read the affected objects again.")
    return top
