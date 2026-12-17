"""Transient observations for the auditor. Reuse the snapshot's live SDK objects."""

import re

from ida_mcp_extended.idb.address_types import read_stored_function_prototype
from ida_mcp_extended.idb.calls import read_bound_slot
from ida_mcp_extended.idb.functions import is_exact_function_entry
from ida_mcp_extended.idb.locals import read_saved_locals, saved_local_properties
from ida_mcp_extended.idb.names import read_stored_global_name
from ida_mcp_extended.idb.type_templates import protected_properties, template_name


class AuditChecks:
    def __init__(self, addresses, entry):
        self.addresses = addresses
        self.saved_locals = read_saved_locals(entry)
        self.rows: list[dict] = []
        self.functions: set[int] = set()
        self.members: set[tuple[int, int, str]] = set()

    def function(self, entry, prototype, site=None):
        self.functions.add(entry)
        missing = []
        if not read_stored_global_name(entry):
            missing.append("name")
        if prototype is None or not prototype.is_func():
            missing.append("prototype")
        if missing:
            row = {"kind": "function", "address": self.addresses.coordinate(entry), "missing": missing}
            if site is not None:
                row["call_site"] = hex(site)
            self.rows.append(row)

    def call(self, site, form, target):
        if target is None:
            if form in ("register", "memory"):
                self.rows.append({"kind": "unresolved_indirect_call", "call_site": hex(site), "form": form})
        elif target not in self.functions and is_exact_function_entry(target):
            self.function(target, read_stored_function_prototype(target, require_readable=True), site)

    def variable(self, var, effective_type):
        argument = var.is_arg_var
        default_name = not var.name or re.fullmatch(r"a[0-9]+" if argument else r"v[0-9]+", var.name)
        # lvar_t is a locator. A saved name at that locator need not include a type.
        missing_type = (not argument and not var.is_result_var
                        and saved_local_properties(self.saved_locals, var).type is None)
        if not (default_name or missing_type):
            return
        row: dict = {"kind": "argument" if argument else "local"}
        row["default_like_name" if default_name else "name"] = var.name
        if missing_type:
            row.update(has_saved_type=False, type=effective_type.dstr())
        if not argument and (location := self.addresses.coordinate(var.defea)):
            row["definition"] = location
        self.rows.append(row)

    def data(self, item):
        if not item.name():
            self.rows.append({"kind": "unnamed_global", "address": self.addresses.coordinate(item.head)})

    def member(self, owner, member):
        ordinal = owner.get_final_ordinal() or owner.get_ordinal()
        key = ordinal, member.offset, member.name
        if not ordinal or key in self.members or member.is_gap() or not owner.is_struct():
            return
        self.members.add(key)
        offset, bit = divmod(member.offset, 8)
        field = {"ordinal": ordinal, "offset": hex(offset), "name": member.name}
        if member.name == template_name(offset):
            kind = "default_field_name" if protected_properties(member) else "template_field"
            self.rows.append({"kind": kind, **field, **({"bit": bit} if bit else {})})
        if not bit and member.type.is_ptr() and member.type.get_pointed_object().is_void():
            target = read_bound_slot(self.addresses, owner, offset, member.type.get_size())
            if target is not None:
                self.rows.append({"kind": "untyped_slot", **field, "target": self.addresses.coordinate(target)})
