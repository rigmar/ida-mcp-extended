"""Collect the current function's direct dependencies on the IDB owner thread."""

from collections import defaultdict

from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.address_types import read_address_type
from ida_mcp_extended.idb.audit import AuditChecks
from ida_mcp_extended.idb.calls import function_type, iter_call_instructions, read_vtable_function, resolve_call
from ida_mcp_extended.idb.decompilation import global_items, visit_expressions
from ida_mcp_extended.idb.functions import chunk_ranges
from ida_mcp_extended.idb.local_types import local_ordinals, signature_types


BY_VALUE = 1
ELEMENT_STRIDE = 2


class _TypeUses:
    """Collect only types that occur in the function, without expanding UDT definitions."""

    def __init__(self):
        import ida_typeinf

        self.til = ida_typeinf.get_idati()
        self.names = {}
        self.flags = {}
        self.fields = defaultdict(set)

    def ordinals(self, tif):
        return local_ordinals(self.til, tif, self.names)

    def use(self, tif, flags=0):
        while tif is not None and not tif.empty():
            for ordinal in self.ordinals(tif):
                self.flags[ordinal] = self.flags.get(ordinal, 0) | flags
            if tif.is_ptr():
                flags = 0
            elif not tif.is_array():
                break
            tif = tif.get_ptrarr_object()

    def signature(self, tif):
        func = function_type(tif)
        if func is not None:
            self.use(func)
            parts = signature_types(func)
            if parts is None:
                raise SelectionError("source_unavailable", "Could not read the function signature.")
            for part in parts:
                self.use(part, BY_VALUE)

    def stride(self, tif):
        if tif.is_ptr() or tif.is_array():
            self.use(tif.get_ptrarr_object(), ELEMENT_STRIDE)

    def member(self, expr, audit):
        import ida_hexrays

        base = expr.x.type
        owner = base.get_pointed_object() if expr.op == ida_hexrays.cot_memptr else base
        if owner is None or not (ordinals := self.ordinals(owner)):
            return
        # A union expression identifies a member by index. For a structure m is in bytes.
        index, member = owner.get_udm(expr.m) if owner.is_union() else owner.get_udm_by_offset(expr.m * 8)
        if member is None or index < 0:
            raise SelectionError("source_unavailable", "Could not identify a referenced member.")
        if audit is not None:
            audit.member(owner, member)
        for ordinal in ordinals:
            self.flags.setdefault(ordinal, 0)
            self.fields[ordinal].add(member.offset)

    def rows(self):
        return [[n, self.flags[n], sorted(self.fields.get(n, ()))] for n in sorted(self.flags)]


def _extent(addresses, start, end):
    span = addresses.extent(start, end)
    try:
        return [int(span[key]["rva"], 16) for key in ("start", "end")]
    except (TypeError, KeyError) as exc:
        raise SelectionError("source_unavailable", "A dependency has no main-image range.", extent=span) from exc


def collect_snapshot(addresses, entry, end, cfunc, *, audit: AuditChecks | None = None):
    import ida_hexrays as h

    chunks = chunk_ranges(addresses, entry, end)
    uses = _TypeUses()
    prototype = read_address_type(entry, require_readable=True)
    uses.signature(prototype)
    if audit is not None:
        audit.function(entry, prototype)
    uses.signature(cfunc.type)
    for var in cfunc.get_lvars():
        if var.used or var.is_arg_var:
            effective_type = var.type()
            uses.use(effective_type, BY_VALUE)
            if audit is not None:
                audit.variable(var, effective_type)

    objects = []
    slots = defaultdict(set)

    def collect(expr):
        uses.use(expr.type)
        if expr.op in (h.cot_memptr, h.cot_memref):
            uses.member(expr, audit)
        elif expr.op == h.cot_obj:
            objects.append(expr)
        elif expr.op == h.cot_call:
            uses.signature(expr.a.functype)
            if (target := read_vtable_function(addresses, expr.x)) is not None:
                slots[expr.ea].add(target)
        elif expr.op in (h.cot_idx, h.cot_preinc, h.cot_predec, h.cot_postinc, h.cot_postdec):
            uses.stride(expr.x.type)
        elif expr.op in (h.cot_add, h.cot_sub, h.cot_asgadd, h.cot_asgsub):
            uses.stride(expr.x.type)
            uses.stride(expr.y.type)
        return 0

    visit_expressions(cfunc, collect)
    data = {}
    for _, item in global_items(objects):
        if item is not None and item.head not in data:
            data[item.head] = item.end
            if audit is not None:
                audit.data(item)

    calls = []
    for insn, metapc in iter_call_instructions(addresses, chunks):
        site = addresses.rva(insn.ea)
        if site is None:
            raise SelectionError("source_unavailable", "A call instruction has no main-image address.")
        form, target = resolve_call(insn, metapc=metapc, slots=slots.get(insn.ea, set()),
                                    check_import=audit is not None)
        calls.append([site, addresses.rva(target) if target is not None else None])
        if audit is not None:
            audit.call(site, form, target)

    return {"entry": addresses.rva(entry), "chunks": [_extent(addresses, a, b) for a, b in chunks],
            "types": uses.rows(), "globals": [_extent(addresses, a, data[a]) for a in sorted(data)],
            "calls": calls}
