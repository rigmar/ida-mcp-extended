"""Compare owner-thread Local Types readings. Keep changed rows, never SDK objects."""

from ida_mcp_extended.idb import SelectionError
from ida_mcp_extended.idb.local_types import enclosing_ordinals, local_type_kind, read_local_type_ordinal, read_udt_fields
from ida_mcp_extended.idb.type_cards import member_row, read_local_type_card
from ida_mcp_extended.idb.type_templates import protected_properties


def _state(name, ordinal, tif):
    kind = local_type_kind(tif)
    header = {"name": name, "ordinal": ordinal, "kind": kind, "comment": tif.get_type_cmt() or ""}
    rows = {}
    if tif.is_forward_decl() and kind != "typedef":
        header["forward"] = True
    elif kind in ("struct", "union"):
        fields = read_udt_fields(tif)
        header.update(size_bytes=tif.get_size(), alignment=tif.get_alignment(), packing_code=fields.pack,
                      cppobj=fields.is_cppobj(), vftable=fields.is_vftable(), flags=fields.taudt_bits)
        for member in fields:
            if member.is_method():
                continue
            if (kind == "struct" and not member.is_gap()
                    and protected_properties(member) in ([], ["comment"])):
                row = {"kind": "template", "bit_offset": member.offset, "bit_size": member.size,
                       "comment": member.cmt}
            else:
                row = member_row(member)
                row.update(flags=member.tafld_bits, alignment_code=member.fda)
            rows[member.offset, member.name] = row
    else:
        card, *entries = read_local_type_card(name, ordinal, kind, tif)
        if card.get("status"):
            raise SelectionError("source_unavailable", "Incomplete Local Types definition.", ordinal=ordinal)
        if kind == "enum":
            header.update(size_bytes=card["size_bytes"], signed=card["signed"], bitmask=card["bitmask"])
            rows = {(row["kind"], row["name"]): row for row in entries}
        else:
            header["declaration"] = "\n".join(row["text"] for row in entries)
    return header, rows


def _read(til, ordinal):
    return _state(*read_local_type_ordinal(til, ordinal))


def capture_definitions(til, original, change):
    """For a geometry change retain the previous containing types just for this write."""
    if change.ordinal is None:
        return {}
    name, ordinal, tif = original
    states = {ordinal: _state(name, ordinal, tif)}
    if tif.get_size() != change.value.get_size() or tif.get_alignment() != change.value.get_alignment():
        for parent in sorted(enclosing_ordinals(til, ordinal)):
            states[parent] = _read(til, parent)
    return states


def _difference(state, other):
    if state is None:
        return None
    header, rows = state
    reference, previous = other if other is not None else ({}, {})
    result = {k: v for k, v in header.items() if k != "comment"}
    if header["comment"] != reference.get("comment", ""):
        result["has_comment"] = bool(header["comment"])
    fields: list[dict] = []
    for key, row in rows.items():
        prior = previous.get(key)
        if row == prior:
            continue
        comment_changed = bool(row.get("comment") or (prior or {}).get("comment")) and (
            row.get("comment") != (prior or {}).get("comment"))
        if row["kind"] == "template" and not comment_changed:
            start, width = row["bit_offset"], row["bit_size"]
            if fields and fields[-1].get("step_bits") == width and fields[-1]["bit_end"] == start:
                fields[-1]["bit_end"] += width
            else:
                fields.append({"kind": "template", "bit_offset": start, "bit_end": start + width, "step_bits": width})
            continue
        part = {k: v for k, v in row.items() if k != "comment"}
        if comment_changed:
            part["has_comment"] = bool(row.get("comment"))
        fields.append(part)
    if fields:
        result["elements"] = fields
    return result


def _properties(before, after):
    if before is None:
        return ["definition"]
    old, old_rows = before
    new, new_rows = after
    changed = [key for key in old.keys() | new.keys() if old.get(key) != new.get(key)]
    if old_rows.keys() != new_rows.keys():
        changed.append("fields")
    else:
        for key, row in old_rows.items():
            other = new_rows[key]
            if row == other:
                continue
            if row.get("comment") != other.get("comment"):
                changed.append("comment")
            if any(row.get(k) != other.get(k) for k in row.keys() | other.keys() if k != "comment"):
                changed.append("fields")
    return sorted(set(changed))


def compare_definitions(observation, til, old, name, ordinal, stored):
    actual = _state(name, ordinal, stored)
    for key in (ordinal, *(n for n in old if n != ordinal)):
        before = old.get(key)
        after = actual if key == ordinal else _read(til, key)
        if before == after:
            continue
        observation.setdefault("definitions", []).append({
            "ordinal": key, "changed": _properties(before, after),
            "before": _difference(before, after), "after": _difference(after, before),
        })
