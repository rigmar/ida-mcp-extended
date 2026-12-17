"""Retain immutable continuation blocks until delivery, expiry, or the opening closes."""

import asyncio
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from ida_mcp_extended.journal.requests import RequestTrace
from ida_mcp_extended.outcome import Outcome, error as fail
from ida_mcp_extended.transport.results import PageFits, PagedResult, decode_page_block, prepare_page_blocks


_PAGE_TTL = 300
_PageKey = tuple[str, str, str]


@dataclass
class _PageSnapshot:
    """Keep replayable rows and the rest of the continuation.

    The first send has no request cursor. Its rows come from preparation,
    so the first retained block already belongs to the second page.
    """

    opening: str
    blocks: deque[bytes] = field(default_factory=deque)
    current_request_cursor: int | None = None
    next_cursor: int | None = None
    next_cursor_issued: bool = False
    sends_in_flight: int = 0
    expires: float | None = None
    timer: asyncio.TimerHandle | None = None

    def admit_cursor(self, input_cursor: int) -> bool:
        if type(input_cursor) is not int:
            return False
        if input_cursor != self.current_request_cursor:
            if not self.next_cursor_issued or input_cursor != self.next_cursor:
                return False
            # Using the issued next cursor confirms the previous page.
            if self.current_request_cursor is not None:
                self.blocks.popleft()
            self.current_request_cursor = input_cursor
            self.next_cursor = input_cursor + len(self.blocks[0]) if len(self.blocks) > 1 else None
            self.next_cursor_issued = False
            self.sends_in_flight = 0
        self.sends_in_flight += 1
        return True

    def settle_delivery(self, input_cursor: int | None) -> bool:
        if not self.sends_in_flight or input_cursor != self.current_request_cursor:
            return False
        self.sends_in_flight -= 1
        return True


@dataclass(frozen=True)
class PageDelivery:
    key: _PageKey
    input_cursor: int | None


@dataclass(frozen=True)
class Page:
    rows: list
    next_cursor: int | None = None
    remaining_pages: int | None = None
    delivery: PageDelivery | None = None


class PageStore:
    def __init__(self, opening_is_live: Callable[[str], bool], confirm_opening: Callable[[str], Awaitable[bool]]):
        self._opening_is_live = opening_is_live
        self._confirm_opening = confirm_opening
        self._snapshots: dict[_PageKey, _PageSnapshot] = {}

    async def first(self, client: str, operation: str, occurrence: str, opening: str,
                     result: PagedResult, max_bytes: int, fits: PageFits) -> Page | Outcome:
        key = (client, operation, occurrence)
        if key in self._snapshots:
            return self._unavailable_page()
        # Reserve before preparing the blocks so close can invalidate this attempt.
        snapshot = _PageSnapshot(opening)
        self._snapshots[key] = snapshot
        try:
            rows, next_cursor, blocks = await asyncio.to_thread(prepare_page_blocks, result, max_bytes, fits)
            if not blocks:
                return Page(rows)
            if not await self._confirm_opening(opening) or self._snapshots.get(key) is not snapshot:
                return self._unavailable_page()
            snapshot.blocks = blocks
            snapshot.next_cursor = next_cursor
            snapshot.sends_in_flight = 1
            return Page(rows, next_cursor, len(blocks), PageDelivery(key, input_cursor=None))
        finally:
            # Until delivery takes ownership, every exit releases our own reservation.
            if not snapshot.sends_in_flight and self._snapshots.get(key) is snapshot:
                self._discard_page(key)

    async def continuation(self, client: str, operation: str, occurrence: str, input_cursor: int,
                           *, trace: RequestTrace | None = None) -> Page | Outcome:
        key = (client, operation, occurrence)
        loop = asyncio.get_running_loop()
        snapshot = self._snapshots.get(key)
        if snapshot is None or snapshot.expires is None:
            return self._expired_page()
        opening = snapshot.opening
        if not self._opening_is_live(opening):
            return self._expired_page()
        if loop.time() >= snapshot.expires:
            if not snapshot.sends_in_flight:
                self._discard_page(key)
            return self._expired_page()
        if not snapshot.admit_cursor(input_cursor):
            return self._expired_page()
        next_cursor = snapshot.next_cursor
        remaining = len(snapshot.blocks) - 1
        block = snapshot.blocks[0]
        delivery = PageDelivery(key, input_cursor)
        del snapshot
        try:
            if trace is not None:
                await trace.bind(opening)
            rows = await asyncio.to_thread(decode_page_block, block)
            if not await self._confirm_opening(opening) or key not in self._snapshots:
                return self._expired_page()
        except BaseException:
            self.finish_delivery(delivery, False)
            raise
        return Page(rows, next_cursor, remaining, delivery)

    def finish_delivery(self, delivery: PageDelivery, delivered: bool):
        key = delivery.key
        snapshot = self._snapshots.get(key)
        if snapshot is None or not snapshot.settle_delivery(delivery.input_cursor):
            return
        loop = asyncio.get_running_loop()
        if not delivered:
            if snapshot.expires is None or (not snapshot.sends_in_flight and loop.time() >= snapshot.expires):
                self._discard_page(key)
            return
        if not self._opening_is_live(snapshot.opening):
            return
        if snapshot.next_cursor is None:
            self._discard_page(key)
            return
        snapshot.next_cursor_issued = True
        snapshot.expires = loop.time() + _PAGE_TTL
        if snapshot.timer is not None:
            snapshot.timer.cancel()
        snapshot.timer = loop.call_at(snapshot.expires, self._expire, key)

    @staticmethod
    def _unavailable_page() -> Outcome:
        return fail("page_unavailable", "The previous result is unavailable for this instrument.")

    @staticmethod
    def _expired_page() -> Outcome:
        return fail("page_expired", "The continuation is no longer available.")

    def _discard_page(self, key: _PageKey):
        snapshot = self._snapshots.pop(key, None)
        if snapshot is not None:
            snapshot.blocks.clear()
            if snapshot.timer is not None:
                snapshot.timer.cancel()

    def _expire(self, key: _PageKey):
        snapshot = self._snapshots.get(key)
        if snapshot is None or snapshot.expires is None:
            return
        loop = asyncio.get_running_loop()
        if loop.time() < snapshot.expires:
            snapshot.timer = loop.call_at(snapshot.expires, self._expire, key)
        elif not snapshot.sends_in_flight:
            self._discard_page(key)
        else:
            # A request admitted before expiry may still complete and renew it.
            snapshot.timer = None

    def close_client(self, client: str):
        for key in list(self._snapshots):
            if key[0] == client:
                self._discard_page(key)

    def clear(self):
        for key in list(self._snapshots):
            self._discard_page(key)

    def close_opening(self, opening: str):
        for key, snapshot in list(self._snapshots.items()):
            if snapshot.opening == opening:
                self._discard_page(key)
