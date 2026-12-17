"""Summarize one loaded image after its current autoanalysis work finishes."""

from datetime import datetime, timezone
import os

from ida_mcp_extended.idb.addresses import ImageAddresses
from ida_mcp_extended.idb.image import (
    count_exports, read_image_metadata, string_catalog_summary,
    walk_import_modules,
)
from ida_mcp_extended.idb.functions import read_function_identity
from ida_mcp_extended.idb.listing import SegmentWalkError, iter_segment_info
from ida_mcp_extended.lifecycle.owner import DatabaseOwner
from ida_mcp_extended.outcome import Outcome, ok
from ida_mcp_extended.tools.registry import Tool
from ida_mcp_extended.tools.contracts.objects import IMAGE_OVERVIEW
from ida_mcp_extended.transport.results import ResultRows


def image_overview(owner: DatabaseOwner, _arguments: dict, _occurrence: str) -> Outcome:
    import ida_funcs
    import ida_ida

    collected_at = datetime.now(timezone.utc).isoformat()
    addresses = ImageAddresses()
    image = _image(addresses)
    segments = _segments(addresses)
    imports, modules = _imports()
    summary = {
        "kind": "summary", "collected_at": collected_at, "image": image,
        "start": _entry(addresses, ida_ida.inf_get_start_ea()),
        "main": _entry(addresses, ida_ida.inf_get_main()),
        "counts": {
            "segments": len(segments), "functions": ida_funcs.get_func_qty(),
            "strings": string_catalog_summary(), "imports": imports, "exports": {"count": count_exports()},
        },
    }
    problems = _problems(addresses.badaddr)
    owner.require_opening()
    return ok(ResultRows([summary, *segments, *modules, *problems]))


def _loader() -> dict:
    # IDAPython 9.4 SP1 has no wrapper for the SDK's get_loader_name().
    if os.name != "nt":
        return {"name": None, "reason": "The native loader name adapter requires Windows."}
    import ctypes

    kernel = ctypes.WinDLL("kernel32")
    get_module_handle = kernel.GetModuleHandleW
    get_module_handle.argtypes = (ctypes.c_wchar_p,)
    get_module_handle.restype = ctypes.c_void_p
    handle = get_module_handle("ida.dll")
    if handle:
        try:
            native = ctypes.WinDLL("ida.dll", handle=handle).get_loader_name
            native.argtypes = (ctypes.POINTER(ctypes.c_char), ctypes.c_size_t)
            native.restype = ctypes.c_ssize_t
            buffer = ctypes.create_string_buffer(1024)
            count = native(buffer, len(buffer))
            if count == -1:
                return {"name": None, "reason": "IDA reports no external loader."}
            if 0 < count < len(buffer) - 1:
                return {"name": buffer.value.decode("utf-8")}
        except (AttributeError, OSError, UnicodeDecodeError):
            pass
    return {"name": None, "reason": "The loaded IDA runtime did not provide a complete loader name."}


def _image(addresses: ImageAddresses) -> dict:
    import ida_ida
    import ida_loader
    import ida_nalt
    import ida_typeinf

    compiler = ida_ida.inf_get_cc_id()
    md5 = ida_nalt.retrieve_input_file_md5()
    metadata = read_image_metadata(base=addresses.base)
    return {
        "idb_path": ida_loader.get_path(ida_loader.PATH_TYPE_IDB),
        "input_path": metadata.input_path,
        "name": ida_nalt.get_root_filename(),
        "filetype": ida_ida.inf_get_filetype(),
        "format": ida_loader.get_file_type_name(),
        "loader": _loader(),
        "processor": metadata.processor,
        "bitness": metadata.bitness,
        "endianness": "big" if ida_ida.inf_is_be() else "little",
        "base": hex(metadata.base) if 0 <= metadata.base < addresses.badaddr else None,
        "abi": {
            "name": ida_typeinf.get_abi_name(),
            "compiler_id": compiler,
            "compiler": ida_typeinf.get_compiler_name(compiler),
            "cc_cm": ida_ida.inf_get_cc_cm(),
            "sizes": {
                "int": ida_ida.inf_get_cc_size_i(),
                "bool": ida_ida.inf_get_cc_size_b(),
                "enum": ida_ida.inf_get_cc_size_e(),
                "short": ida_ida.inf_get_cc_size_s(),
                "long": ida_ida.inf_get_cc_size_l(),
                "long_long": ida_ida.inf_get_cc_size_ll(),
                "long_double": ida_ida.inf_get_cc_size_ldbl(),
            },
        },
        "input_file": {
            "size": ida_nalt.retrieve_input_file_size(),
            "crc32": f"{ida_nalt.retrieve_input_file_crc32():08x}",
            "md5": md5.hex() if md5 and len(md5) == 16 else None,
            "sha256": metadata.sha256,
        },
    }


def _entry(addresses: ImageAddresses, ea: int) -> dict:
    address = addresses.coordinate(ea)
    entry = {"address": address}
    if address is not None and (identity := read_function_identity(addresses, ea, address=address)) is not None:
        entry["function"] = identity
    return entry


def _segments(addresses: ImageAddresses) -> list[dict]:
    import ida_segment

    rows = []
    fields = ida_segment.GSI_NAME | ida_segment.GSI_SCLASS
    try:
        for _, _, info in iter_segment_info(fields=fields):
            permission = info.get_perm()
            rows.append({
                "kind": "segment", "name": info.get_name(), "class": info.get_sclass(),
                "range": addresses.extent(info.start_ea, info.end_ea),
                "length": info.end_ea - info.start_ea,
                "bitness": 16 << info.get_bitness(),
                "permissions": {
                    "read": bool(permission & ida_segment.SEGPERM_READ),
                    "write": bool(permission & ida_segment.SEGPERM_WRITE),
                    "execute": bool(permission & ida_segment.SEGPERM_EXEC),
                } if permission else None,
            })
    except SegmentWalkError as exc:
        if exc.stalled:
            raise ValueError("IDA segment iteration did not advance.") from exc
        raise ValueError(f"IDA could not read the segment at {exc.ea:#x}.") from exc
    return rows


def _imports() -> tuple[dict, list[dict]]:
    rows = []
    complete_modules = 0
    observed_imports = 0
    for module in walk_import_modules():
        observed = module.observed_count
        row = {"kind": "import_module", "index": module.index, "name": module.name}
        if module.complete:
            complete_modules += 1
            row.update(count=observed, coverage="complete")
        else:
            row.update(count=None, observed_count=observed, coverage="partial" if observed else "unavailable",
                       reason=f"IDA import enumeration returned {module.status}.")
        observed_imports += observed
        rows.append(row)
    summary = {"modules": len(rows), "complete_modules": complete_modules}
    if complete_modules == len(rows):
        summary.update(count=observed_imports, coverage="complete")
    else:
        summary.update(count=None, observed_count=observed_imports,
                       coverage="partial" if complete_modules or observed_imports else "unavailable")
    return summary, rows


def _problems(badaddr: int) -> list[dict]:
    import ida_problems

    rows = []
    for category in range(ida_problems.PR_NOBASE, ida_problems.PR_END):
        count = 0
        low = 0
        while low < badaddr:
            ea = ida_problems.get_problem(category, low)
            if ea == badaddr:
                break
            if ea < low:
                raise ValueError(f"IDA problem iteration did not advance for category {category}.")
            low = ea + 1
            count += 1
        if count:
            rows.append({"kind": "problem", "category_id": category,
                         "category": ida_problems.get_problem_name(category, True), "count": count})
    return rows


TOOL = Tool(
    "image_overview",
    "Wait for IDA's current autoanalysis and summarize the image, segments, IDA import groups, "
    "the entry catalog count, and IDA problems.",
    IMAGE_OVERVIEW,
    image_overview,
    gui_access="write",
    paged=True,
)
