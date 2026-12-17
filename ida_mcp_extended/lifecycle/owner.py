"""Operations that run in the current IDA database owner thread."""

import os
from pathlib import Path
import tempfile
from threading import get_ident

from ida_mcp_extended.idb.image import analysis_enabled, analysis_ready, read_image_metadata
from ida_mcp_extended.outcome import Outcome, error as fail, ok


def has_working_set(path: Path) -> bool:
    return path.with_suffix(".id0").is_file()


def packed_file(path: Path) -> bool:
    if path.suffix.lower() != ".i64":
        return False
    try:
        with path.open("rb") as stream:
            header = stream.read(30)
    except FileNotFoundError:
        return False
    return header[:4] == b"IDA2" and header[26:30] == b"\xdd\xcc\xbb\xaa"


def path_key(path: Path | str) -> str:
    return os.path.normcase(os.fspath(Path(path).resolve()))


class DatabaseOwner:
    """Native operations for a single opening in IDAlib or GUI IDA."""

    def __init__(self, opening: str, *, expected_path: Path | None = None):
        import ida_loader

        self.opening = opening
        self._thread = get_ident()
        self.path = expected_path if expected_path is not None else Path(ida_loader.get_path(ida_loader.PATH_TYPE_IDB))
        self._live = True
        self.undo_labels: dict[str, str] = {}
        self.undo_in_progress = False
        if not self.path.is_absolute():
            raise ValueError("There is no current IDB with an absolute working path.")
        self._path_key = path_key(self.path)

    def invalidate(self):
        self._live = False

    def require_opening(self):
        import ida_loader

        if get_ident() != self._thread:
            raise RuntimeError("The operation must run on the IDB owner thread.")
        raw = ida_loader.get_path(ida_loader.PATH_TYPE_IDB) if self._live else None
        if not raw or path_key(raw) != self._path_key:
            raise RuntimeError("The selected opening is no longer current.")

    def read(self, _arguments: dict, _occurrence: str) -> Outcome:
        import ida_auto
        import ida_idaapi

        self.require_opening()
        metadata = read_image_metadata(strict_bitness=True)
        return ok({
            "opening": self.opening, "pid": os.getpid(),
            "database": {"path": str(self.path), "packed_exists": self.path.is_file()},
            "image": {
                "input_path": metadata.input_path,
                "input_sha256": metadata.sha256,
                "base": metadata.base if metadata.base != ida_idaapi.BADADDR else None,
                "processor": metadata.processor,
                "bitness": metadata.bitness,
            },
            "autoanalysis": {"queues_empty": ida_auto.auto_is_ok()},
        })

    def check_static_opening(self) -> Outcome | None:
        import ida_dbg

        self.require_opening()
        if ida_dbg.get_process_state() != ida_dbg.DSTATE_NOTASK:
            return fail("debugger_active", "End the IDA debugging session before using static IDB tools.")
        return None

    def prepare_read(self) -> Outcome | None:
        """Finish pending work before a fresh static read or a packed save."""
        import ida_auto

        if blocked := self.check_static_opening():
            return blocked
        if analysis_ready():
            return None
        if not analysis_enabled():
            return fail("analysis_not_ready", "IDA has unfinished autoanalysis work and autoanalysis is disabled.")
        completed = ida_auto.auto_wait()
        # Waiting can process GUI events, including a change of database.
        if blocked := self.check_static_opening():
            return blocked
        if not completed:
            return fail("analysis_cancelled", "IDA cancelled the autoanalysis wait.")
        if not analysis_enabled() or not analysis_ready():
            return fail("analysis_not_ready", "IDA did not finish autoanalysis with analysis enabled.")
        return None

    def save(self, arguments: dict, _occurrence: str) -> Outcome:
        import ida_ida
        import ida_loader

        requested = arguments.get("path")
        if requested is None or requested == "":
            target = self.path
        elif isinstance(requested, (str, Path)):
            target = Path(requested)
        else:
            return fail("invalid_path", "An absolute .i64 path is required.")
        working = path_key(target) == self._path_key
        replace = working or arguments.get("replace_existing") is True
        detail = {
            "requested_path": str(target), "destination": "working" if working else "copy",
        }
        if not target.is_absolute() or target.suffix.lower() != ".i64":
            return fail("invalid_path", "An absolute .i64 path is required.", **detail)
        if target.exists() and not replace:
            return fail("replace_required", "Confirm replacement of the existing file.", **detail)
        if blocked := self.prepare_read():
            return blocked
        mode = ida_ida.inf_get_pack_mode()
        restored = True
        try:
            with tempfile.TemporaryDirectory(prefix=".ida-save-", dir=target.parent) as directory:
                staged = Path(directory) / "checkpoint.i64"
                if mode == ida_ida.IDB_UNPACKED:
                    ida_ida.inf_set_pack_mode(ida_ida.IDB_PACKED)
                try:
                    saved = ida_loader.save_database(str(staged), ida_loader.DBFL_COMP)
                finally:
                    if ida_ida.inf_get_pack_mode() != mode:
                        ida_ida.inf_set_pack_mode(mode)
                    restored = ida_ida.inf_get_pack_mode() == mode
                if not saved or not packed_file(staged):
                    return fail("save_failed", "IDA did not confirm a packed file.", **detail, pack_mode_restored=restored)
                self.require_opening()
                if replace:
                    os.replace(staged, target)
                elif os.name == "nt":
                    os.rename(staged, target)
                else:
                    os.link(staged, target)
        except FileExistsError:
            return fail("replace_required", "Confirm replacement of the existing file.", **detail, pack_mode_restored=restored)
        except OSError as error:
            return fail("save_failed", str(error), **detail, pack_mode_restored=restored)
        return ok({**detail, "path": str(target), "pack_mode_restored": restored})
