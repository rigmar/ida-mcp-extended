"""Build and recognize the same replaceable template members on every edit path."""

from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.declarations import same_c_type


def uint_type(width):
    import ida_typeinf as ti

    return ti.tinfo_t({1: ti.BTF_UINT8, 2: ti.BTF_UINT16, 4: ti.BTF_UINT32, 8: ti.BTF_UINT64}[width])


def template_width(args):
    import ida_typeinf as ti

    if "field_size" in args:
        return int(args["field_size"])
    pointer = ti.tinfo_t()
    width = pointer.get_size() if pointer.create_ptr(ti.tinfo_t(ti.BTF_VOID)) else None
    if width not in (1, 2, 4, 8):
        raise SelectionError("field_size_unavailable", "Specify field_size for this IDB.")
    return width


def template_name(offset: int) -> str:
    return f"field_{offset:X}"


def template_fields(start, end, width):
    """Fill the byte interval. The short tail consists of individual bytes."""
    import ida_typeinf as ti

    full, tail = divmod(end - start, width)
    for count, step in ((full, width), (tail, 1)):
        typ = uint_type(step)
        for _ in range(count):
            yield ti.udm_t(template_name(start), typ, start * 8)
            start += step


def protected_properties(member):
    if member.is_gap():
        return []
    width, remainder = divmod(member.size, 8)
    reasons = []
    if member.name != template_name(member.offset // 8):
        reasons.append("name")
    if (remainder or width not in (1, 2, 4, 8) or member.offset % 8 or member.type.is_typeref()
            or not same_c_type(member.type, uint_type(width))):
        reasons.append("type")
    if member.cmt:
        reasons.append("comment")
    if member.tafld_bits or member.fda or not member.repr.empty():
        reasons.append("member attributes")
    return reasons
