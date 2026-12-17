"""Native vtable layouts, object pointers, instance addresses and per-slot bindings."""

from dataclasses import dataclass

from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.address_types import read_stored_function_prototype
from ida_mcp_extended.idb.functions import is_exact_function_entry, read_exact_function_entry
from ida_mcp_extended.idb.local_types import read_udt_fields
from ida_mcp_extended.idb.memory import octets_are_loaded
from ida_mcp_extended.idb.type_definitions import publish


def byte_offset(value):
    return int(value, 16) if isinstance(value, str) else int(value)


def table_name(owner, offset):
    return owner + (f"_{offset:04X}" if offset else "") + "_vtbl"


def pointer_to(tif):
    import ida_typeinf as ti

    ptr = ti.tinfo_t()
    if not ptr.create_ptr(tif):
        raise SelectionError("invalid_type", "IDA could not construct a pointer to the requested type.")
    return ptr


def unknown_slot():
    import ida_typeinf as ti

    return pointer_to(ti.tinfo_t(ti.BTF_VOID))


def slot_type(tif, width=None):
    if tif is None or not tif.is_ptr() or (width is not None and tif.get_size() != width):
        return False
    pointed = tif.get_pointed_object()
    return pointed is not None and (pointed.is_func() or pointed.is_void())


def check_slots(layout, size, width):
    if not len(layout) or size != width * len(layout):
        raise SelectionError("invalid_layout", "A vtable must be a nonempty array of pointer-sized slots.")
    for index, member in enumerate(layout):
        if (member.offset != index * width * 8 or member.size != width * 8 or member.is_baseclass()
                or member.is_gap() or member.is_method() or member.is_bitfield() or not slot_type(member.type, width)):
            raise SelectionError("invalid_layout", "Expected consecutive function pointers or void * slots.",
                                 member=member.name, bit_offset=member.offset)


def effective_table(owner, offset):
    import ida_typeinf as ti

    member = ti.udm_t()
    member.offset = offset * 8
    index = owner.find_udm(member, ti.STRMEM_OFFSET | ti.STRMEM_VFTABLE)
    if index >= 0 and member.offset == offset * 8 and member.is_vftable() and member.type.is_ptr():
        return member.type.get_pointed_object()
    return None


def pointer_offsets(owner):
    import ida_typeinf as ti

    pending = [(0, owner)]
    while pending:
        start, subtype = pending.pop()
        for member in read_udt_fields(subtype):
            if member.offset % 8:
                continue
            offset = start + member.offset // 8
            if member.is_baseclass():
                # member.type borrows storage from this SDK member vector.
                pending.append((offset, ti.tinfo_t(member.type)))
            elif member.is_vftable():
                yield offset


def cell_value(ea, width):
    import ida_bytes
    import ida_ida
    import ida_idaapi

    if (not 0 <= ea <= ida_idaapi.BADADDR - width or not ida_bytes.is_mapped(ea)
            or any(ida_bytes.nbits(ea + i) != 8 for i in range(width))):
        return None
    raw = ida_bytes.get_bytes_and_mask(ea, width, ida_bytes.GMB_READALL)
    if raw is None or len(raw[0]) != width or not octets_are_loaded(raw[1], width):
        return None
    return int.from_bytes(raw[0], "big" if ida_ida.inf_is_be() else "little")


def scan_table(ea, width):
    import ida_idaapi
    import ida_xref

    entries = []
    while True:
        cell = ea + width * len(entries)
        if cell >= ida_idaapi.BADADDR:
            reason = "end_of_loaded_data"
            break
        if entries and ida_xref.get_first_dref_to(cell) != ida_idaapi.BADADDR:
            reason = "incoming_data_reference"
            break
        target = cell_value(cell, width)
        if target is None:
            reason = "end_of_loaded_data"
            break
        entry = read_exact_function_entry(target)
        if entry is None:
            reason = "not_function_entry"
            break
        entries.append((target, entry[1]))
    if not entries:
        raise SelectionError("invalid_vtable", "The first cell does not contain a recognized function entry.",
                             native_ea=hex(ea), reason=reason)
    return entries, reason


def scanned_layout(entries, width):
    import ida_name
    import ida_typeinf as ti

    data = ti.udt_type_data_t()
    names = set()
    for index, (ea, name) in enumerate(entries):
        offset = index * width
        if not name or name in names or ida_name.validate_name(name, ida_name.VNT_UDTMEM, ida_name.SN_CHECK) != name:
            name = f"slot_{offset:X}"
            while name in names:
                name += "_"
        names.add(name)
        typ = read_stored_function_prototype(ea)
        if typ is None:
            guess = ti.tinfo_t()
            if ti.guess_tinfo(guess, ea) == ti.GUESS_FUNC_OK and guess.is_func():
                typ = guess
        data.push_back(ti.udm_t(name, unknown_slot() if typ is None else pointer_to(typ), offset * 8))
    return data


def table_address(ordinal):
    import ida_idaapi
    import ida_typeinf as ti

    ea = ti.get_vftable_ea(ordinal)
    if ea == ida_idaapi.BADADDR:
        return None
    reverse = ti.get_vftable_ordinal(ea)
    if reverse == ordinal:
        return ea
    if ea == 0:
        return None
    raise SelectionError("vtable_address_conflict", "The native vtable address pair is inconsistent.",
                         ordinal=ordinal, native_ea=hex(ea), reverse_ordinal=reverse)


def check_address(ordinal, ea):
    import ida_typeinf as ti

    current = table_address(ordinal) if ordinal is not None else None
    reverse = ti.get_vftable_ordinal(ea)
    if (current is not None and current != ea) or (reverse and (reverse != ordinal or current != ea)):
        raise SelectionError("vtable_address_conflict", "The table type or physical address is already bound.",
                             ordinal=ordinal, bound_ea=hex(current) if current is not None else None,
                             requested_ea=hex(ea), reverse_ordinal=reverse)
    return current


@dataclass
class Bindings:
    name: str
    ordinal: int | None
    named: list | None
    numbered: list | None

    @property
    def slots(self):
        return self.numbered if self.numbered is not None else self.named

    @classmethod
    def read(cls, name, ordinal):
        from ida_mcp_extended.idb.vtable_storage import Netnode, NetnodeCorruptError

        node = Netnode()
        try:
            named = node.get(name) if name else None
            numbered = node.get(ordinal) if ordinal is not None else None
        except NetnodeCorruptError as exc:
            raise SelectionError("invalid_bindings", str(exc), name=name, ordinal=ordinal) from exc
        for value in (numbered, named):
            if value is not None and (not isinstance(value, list)
                                      or any(v is not None and type(v) is not int for v in value)):
                raise SelectionError("invalid_bindings", "Invalid HRPT slot vector.", ordinal=ordinal, name=name)
        if named is not None and numbered is not None and numbered != named:
            raise SelectionError("vtable_binding_conflict", "Name and ordinal contain different slot bindings.",
                                 name=name, ordinal=ordinal, by_name=named, by_ordinal=numbered)
        return cls(name, ordinal, named, numbered)

    def padded(self, count):
        slots = self.slots or []
        if len(slots) > count:
            raise SelectionError("invalid_bindings", "The binding vector extends past the declared slots.",
                                 ordinal=self.ordinal, bindings=len(slots), slots=count)
        return slots + [None] * (count - len(slots))


def read_slot(addresses, bindings, ea, index, width):
    """Return the known entry and any evidence that prevents giving a unique target."""
    slots = bindings.slots or []
    saved = slots[index] if index < len(slots) else None
    target = addresses.base + saved if saved is not None else None
    physical = cell_value(ea + index * width, width) if ea is not None else None
    if target is not None and physical is not None and physical != target:
        return None, {"saved_function": addresses.coordinate(target), "cell_value": hex(physical)}
    entry = target if target is not None else physical
    if entry is not None and is_exact_function_entry(entry):
        return entry, None
    return None, None


class TableWrite:
    """Compose verified writes under the caller's Undo; retain progress on a later failure."""

    def __init__(self, context, **identity):
        self.context = context
        self.undo = context.undo
        self.result = {**identity, "changed": []}

    def __enter__(self):
        return self

    def __exit__(self, kind, exc, tb):
        if set(self.result["changed"]).intersection(("definition", "vptr", "vtables", "name")):
            self.context.types_changed = True
        if isinstance(exc, Exception):
            details = exc.details if isinstance(exc, SelectionError) else {}
            raise SelectionError(getattr(exc, "code", "vtable_write_failed"), str(exc),
                                 **{**self.result, **details}) from exc

    def changed(self, part):
        if part not in self.result["changed"]:
            self.result["changed"].append(part)

    def definition(self, change, part):
        reply = publish(change, self.undo, observation=self.context.observation)
        if reply.error:
            failure = reply.error
            stored = failure.get("details", {})
            if stored.get("changed"):
                self.changed(part)
            if "changed" not in stored:
                self.result["unverified"] = [part]
            if change.ordinal is None and "ordinal" in stored:
                self.result["ordinal"] = stored["ordinal"]
            raise SelectionError(failure["code"], failure["message"], write=stored, component=part)
        if reply.result["changed"]:
            self.changed(part)
        return reply.result

    def _record_slots(self, before, after, width):
        if self.context.observation is None or width is None:
            return
        previous = before.slots or []
        current = after or []
        changes = []
        for index in range(max(len(previous), len(current))):
            old = previous[index] if index < len(previous) else None
            new = current[index] if index < len(current) else None
            if old != new:
                changes.append({"offset": index * width, "before": old, "after": new})
        if changes:
            self.context.observation["slots"] = changes

    def bindings(self, before, slots, *, width=None):
        from ida_mcp_extended.idb.vtable_storage import Netnode

        if before.named is None and before.numbered == slots:
            return
        if Bindings.read(before.name, before.ordinal) != before:
            raise SelectionError("vtable_binding_conflict", "Slot bindings changed since the edit was prepared.",
                                 binding_name=before.name, binding_ordinal=before.ordinal)
        node = Netnode()
        self.undo.before_write("Update vtable slot bindings")
        try:
            if before.named is not None:
                if before.numbered is None:
                    node[before.ordinal] = before.named
                del node[before.name]
                if node.get(before.name) is not None:
                    raise RuntimeError("The old vtable name key is still present.")
            if node.get(before.ordinal) != slots:
                node[before.ordinal] = slots
        except Exception as exc:
            try:
                named, numbered = node.get(before.name), node.get(before.ordinal)
            except Exception as read_error:
                raise SelectionError("binding_write_unconfirmed", str(exc), unverified=["bindings"],
                                     read_error=str(read_error)) from exc
            if (named, numbered) != (before.named, before.numbered):
                self.changed("bindings")
                if named is not None and numbered is not None and named != numbered:
                    self.result["unverified"] = ["bindings"]
                else:
                    self._record_slots(before, numbered if numbered is not None else named, width)
            raise SelectionError("binding_write_failed", str(exc), binding_name=before.name, binding_ordinal=before.ordinal,
                                 by_name=named, by_ordinal=numbered) from exc
        # Netnode.__setitem__ reads back and compares the stored bytes before returning.
        self._record_slots(before, slots, width)
        self.changed("bindings")

    def bind_address(self, ordinal, ea, addresses):
        import ida_typeinf as ti

        if check_address(ordinal, ea) != ea:
            self.undo.before_write("Bind physical vtable")
            failure = None
            try:
                if not ti.set_vftable_ea(ordinal, ea):
                    failure = "IDA declined the requested address pair."
            except Exception as exc:
                failure = str(exc)
            try:
                forward, reverse = ti.get_vftable_ea(ordinal), ti.get_vftable_ordinal(ea)
            except Exception as exc:
                raise SelectionError("address_write_unconfirmed", failure or str(exc), unverified=["vtable_address"],
                                     read_error=str(exc)) from exc
            if reverse == ordinal or forward == ea and ea != 0:
                self.changed("vtable_address")
            if forward == ea and reverse == ordinal:
                self.result["vtable_address"] = addresses.coordinate(ea)
                if self.context.observation is not None:
                    self.context.observation["vtable_address"] = {"before": None, "after": addresses.coordinate(ea)}
            elif "vtable_address" in self.result["changed"]:
                self.result["unverified"] = ["vtable_address"]
            if failure or forward != ea or reverse != ordinal:
                raise SelectionError("address_write_failed", failure or "IDA did not confirm the requested address pair.",
                                     forward_ea=hex(forward), reverse_ordinal=reverse)
        self.result["vtable_address"] = addresses.coordinate(ea)
