"""Resolve addresses in an open IDB."""

from typing import TYPE_CHECKING

from ida_mcp_extended.idb import SelectionError

if TYPE_CHECKING:
    from ida_segment import segment_info_t


HEX_ADDRESS = "0[xX][0-9a-fA-F]{1,16}"
NATIVE_EA = "native_ea"
RVA = "rva"


class ImageAddresses:
    """Address evidence from the current image base and IDB segments."""

    def __init__(self):
        import ida_idaapi
        import ida_nalt

        self.base = ida_nalt.get_imagebase()
        self.badaddr = ida_idaapi.BADADDR

    @staticmethod
    def segment_info(ea: int) -> "segment_info_t | None":
        import ida_segment

        segment = ida_segment.segment_info_t()
        return segment if ida_segment.get_segment_info(segment, ea) else None

    def _main_image_segment(self, ea: int, segment: "segment_info_t | None" = None) -> "segment_info_t | None":
        import ida_bytes
        import ida_segment

        if not 0 <= self.base <= ea < self.badaddr or not ida_bytes.is_mapped(ea):
            return None
        if segment is None:
            segment = self.segment_info(ea)
        if (segment is None or not segment.start_ea <= ea < segment.end_ea
                or not segment.is_loader_segm() or segment.get_flags() & ida_segment.SFL_DEBUG):
            return None
        if ida_segment.is_spec_segm(segment.get_type()):
            import ida_loader

            # Confirm file-backed import cells in special segments such as XTRN.
            offset = ida_loader.get_fileregion_offset(ea)
            if offset < 0 or ida_loader.get_fileregion_ea(offset) != ea:
                return None
        return segment

    def rva(self, ea: int, *, segment: "segment_info_t | None" = None) -> int | None:
        return ea - self.base if self._main_image_segment(ea, segment) is not None else None

    @staticmethod
    def coordinate_from_rva(rva: int) -> dict[str, str]:
        """Format an RVA already established by the caller's source."""
        return {RVA: hex(rva)}

    def coordinate(self, ea: int, *, segment: "segment_info_t | None" = None) -> dict[str, str] | None:
        """Format an address, reusing segment info for this EA when available."""
        if not 0 <= ea < self.badaddr:
            return None
        rva = self.rva(ea, segment=segment)
        if rva is None:
            return {NATIVE_EA: hex(ea)}
        return self.coordinate_from_rva(rva)

    def extent(self, start: int, end: int, *, start_coordinate: dict[str, str] | None = None) -> dict:
        if start_coordinate is None:
            start_coordinate = self.coordinate(start)
        end_coordinate = self.coordinate(end)
        # A half-open endpoint can be just past the last mapped byte.
        if start < end < self.badaddr and start_coordinate is not None and "rva" in start_coordinate:
            last_segment = self._main_image_segment(end - 1) if end > start + 1 else None
            if end == start + 1 or (last_segment is not None and last_segment.start_ea <= start):
                end_coordinate = self.coordinate_from_rva(end - self.base)
        return {"start": start_coordinate, "end": end_coordinate}

    def resolve_boundary(self, coordinate: dict) -> int:
        """Translate a numeric range boundary, allowing BADADDR as an exclusive end."""
        if "rva" not in coordinate:
            ea = int(coordinate["native_ea"], 16)
            if not 0 <= ea <= self.badaddr:
                raise SelectionError("invalid_scope", "The boundary is outside IDA's address space.", native_ea=hex(ea))
            return ea
        rva = int(coordinate["rva"], 16)
        ea = self.base + rva
        if not (0 <= self.base < self.badaddr and self.base <= ea <= self.badaddr):
            raise SelectionError("invalid_scope", "The RVA boundary is outside IDA's address space.",
                                 rva=hex(rva))
        return ea

    def resolve_with_segment(self, coordinate: dict) -> "tuple[int, segment_info_t | None]":
        """Return the EA and the segment already checked when resolving an RVA."""
        if "rva" not in coordinate:
            ea = int(coordinate["native_ea"], 16)
            if not 0 <= ea < self.badaddr:
                raise SelectionError("invalid_scope", "Expected an address inside IDA's address space.", native_ea=hex(ea))
            return ea, None
        rva = int(coordinate["rva"], 16)
        ea = self.base + rva
        segment = self._main_image_segment(ea)
        if segment is None:
            raise SelectionError("invalid_scope", "The RVA is outside the verified main image.",
                                 rva=hex(rva))
        return ea, segment

    def resolve_coordinate(self, coordinate: dict) -> int:
        ea, _ = self.resolve_with_segment(coordinate)
        return ea

    def entry_identity(self, ea: int, name: str, *, address: dict[str, str] | None = None) -> dict:
        if address is None:
            address = self.coordinate(ea)
        return {"name": name, "entry": address}
