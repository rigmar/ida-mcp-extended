"""Metadata, analysis state and loader catalogs of the current image."""

from collections.abc import Callable, Iterator
from dataclasses import dataclass


@dataclass(frozen=True)
class ImageMetadata:
    input_path: str
    sha256: str | None
    processor: str
    base: int
    bitness: int | None


def read_image_metadata(*, base: int | None = None, strict_bitness: bool = False) -> ImageMetadata:
    import ida_ida
    import ida_nalt

    digest = ida_nalt.retrieve_input_file_sha256()
    if base is None:
        base = ida_nalt.get_imagebase()
    bitness = ida_ida.inf_get_app_bitness()
    if strict_bitness and bitness == 64 and ida_ida.inf_is_16bit():
        # Preserve the opening's null bitness when the legacy 16- and 64-bit tests both pass.
        bitness = None
    return ImageMetadata(
        input_path=ida_nalt.get_input_file_path(),
        sha256=digest.hex() if digest and len(digest) == 32 else None,
        processor=ida_ida.inf_get_procname(),
        base=base,
        bitness=bitness,
    )


def analysis_ready() -> bool:
    import ida_auto

    return ida_auto.auto_is_ok() and ida_auto.get_auto_state() == ida_auto.AU_NONE


def analysis_enabled() -> bool:
    import ida_auto
    import ida_ida

    return ida_ida.inf_is_auto_enabled() and ida_auto.is_auto_enabled()


def enable_analysis() -> None:
    """Enable both the saved IDB setting and the current IDAlib process."""
    import ida_auto
    import ida_ida

    if not ida_ida.inf_is_auto_enabled():
        ida_ida.inf_set_auto_enabled(True)
    if not ida_auto.is_auto_enabled():
        ida_auto.enable_auto(True)
    if not analysis_enabled():
        raise RuntimeError("IDA did not enable autoanalysis.")


@dataclass(frozen=True)
class ImportModule:
    index: int
    name: str | None
    status: int
    observed_count: int

    @property
    def complete(self) -> bool:
        return self.status == 1


def identified_import(ea: int) -> bool:
    """Look up one static cell without walking the import catalog."""
    import ida_nalt

    entry = ida_nalt.import_entry_t()
    return ida_nalt.get_import_entry(entry, ea) and bool(entry.name or len(entry.ordinals))


def walk_import_modules(
    *,
    module: str | None = None,
    visit: Callable[[str | None, int, str | None, int], None] | None = None,
) -> Iterator[ImportModule]:
    """Enumerate each selected module and optionally visit each delivered entry."""
    import ida_nalt

    for index in range(ida_nalt.get_import_module_qty()):
        module_name = ida_nalt.get_import_module_name(index)
        if module is not None and module_name != module:
            continue

        observed_count = 0
        failure: BaseException | None = None

        def on_import(ea: int, name: str | None, ordinal: int) -> bool:
            nonlocal observed_count, failure
            try:
                observed_count += 1
                if visit is not None:
                    visit(module_name, ea, name, ordinal)
            except BaseException as exc:
                # Stop the native walk and propagate the failure on the Python stack.
                failure = exc
                return False
            return True

        status = ida_nalt.enum_import_names(index, on_import)
        if failure is not None:
            raise failure
        yield ImportModule(index, module_name, status, observed_count)


@dataclass(frozen=True)
class Export:
    ea: int
    name: str | None
    ordinal: int | None
    forwarder: str | None


def count_exports() -> int:
    import ida_entry

    return ida_entry.get_entry_qty()


def iter_exports() -> Iterator[Export]:
    import ida_entry

    for index in range(count_exports()):
        key = ida_entry.get_entry_ordinal(index)
        ea = ida_entry.get_entry(key)
        # IDA uses the address itself as the key when there is no separate ordinal.
        ordinal = key if key != ea else None
        yield Export(ea, ida_entry.get_entry_name(key) or None, ordinal,
                     ida_entry.get_entry_forwarder(key) or None)


@dataclass(frozen=True)
class StringEntry:
    ea: int
    string_type: int
    length_bytes: int
    text: str | None
    reason: str | None = None


def string_catalog_count() -> int:
    import ida_strlist

    # IDA may load or build the catalog lazily. It provides no freshness marker.
    return ida_strlist.get_strlist_qty()


def string_catalog_summary() -> dict:
    import ida_strlist

    options = ida_strlist.get_strlist_options()
    settings = {
        "strtypes": list(options.strtypes),
        "minlen": options.minlen,
        "display_only_existing_strings": bool(options.display_only_existing_strings),
        "only_7bit": bool(options.only_7bit),
        "ignore_heads": bool(options.ignore_heads),
    }
    return {"count": string_catalog_count(), "settings": settings, "freshness": "unknown"}


def iter_string_entries() -> Iterator[StringEntry]:
    """Yield catalog entries in order, preserving entries without readable text."""
    import ida_bytes
    import ida_idaapi
    import ida_nalt
    import ida_strlist

    info = ida_strlist.string_info_ex_t()
    for index in range(string_catalog_count()):
        if not ida_strlist.get_strlist_item_ex(info, index):
            raise ValueError(f"IDA could not read Strings catalog entry at index {index}.")

        ea, string_type, length = info.ea, info.type, info.length
        text = None
        reason = None
        try:
            if string_type == ida_nalt.STRTYPE_DECOMP:
                text = info.decompiler_string
                if text is not None:
                    text.encode("utf-8")
            elif 0 <= ea < ida_idaapi.BADADDR and length >= 0:
                contents = ida_bytes.get_strlit_contents(ea, length, string_type)
                if contents is not None:
                    text = contents.decode("utf-8")
            else:
                reason = "The catalog entry has an invalid address or length."
        except UnicodeError:
            text = None
            reason = "IDA did not provide valid Unicode string text."
        if text is None and reason is None:
            reason = "IDA could not read string text."
        yield StringEntry(ea, string_type, length, text, reason)
