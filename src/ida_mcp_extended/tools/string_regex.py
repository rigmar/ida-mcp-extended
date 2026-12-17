"""Filter one owner-thread Strings snapshot in a disposable Python process."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager, suppress
from io import BytesIO
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ida_mcp_extended.outcome import Outcome


STRING_REGEX_TIMEOUT_SECONDS = 5
_PIPE_CHUNK_BYTES = 64 * 1024


async def search_string_regex(pattern: str, read_snapshot: Callable[[], Awaitable[Outcome]]) -> Outcome:
    """Run preflight, the ordinary owner read, and matching under one deadline."""
    # This file also runs directly as the standard-library-only matcher.
    from ida_mcp_extended.outcome import error

    loop = asyncio.get_running_loop()
    deadline = loop.time() + STRING_REGEX_TIMEOUT_SECONDS
    try:
        async with asyncio.timeout_at(deadline):
            async with _matcher_process() as process:
                outcome = await _search(process, pattern, read_snapshot)
            if loop.time() >= deadline:
                raise TimeoutError
            return outcome
    except TimeoutError:
        return error("string_regex_timeout", "String regex search exceeded its time limit.",
                     timeout_seconds=STRING_REGEX_TIMEOUT_SECONDS)
    except _MatcherFailure as exc:
        return error("string_regex_failed", str(exc))


class _MatcherFailure(Exception):
    pass


@asynccontextmanager
async def _matcher_process():
    try:
        process = await asyncio.create_subprocess_exec(
            # A Windows venv launcher may spawn its own Python child. Start
            # the base interpreter directly so process.kill() stops the matcher.
            sys._base_executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, NotImplementedError) as exc:
        raise _MatcherFailure(f"Could not start the string regex matcher: {exc}") from exc
    try:
        yield process
    finally:
        if process.returncode is None:
            with suppress(ProcessLookupError):
                process.kill()
            process.stdin.close()
            # Drain the closed child's pipe before waiting for its transport.
            with suppress(BrokenPipeError, ConnectionResetError):
                await process.stdout.read()
            await process.wait()


async def _search(process, pattern, read_snapshot):
    from ida_mcp_extended.outcome import ok
    from ida_mcp_extended.transport.results import PagedResult

    # The matcher acknowledges compilation before this process can request an IDB read.
    header = await asyncio.to_thread(_encode_line, pattern)
    await _write(process.stdin, header)
    validation = await _read_status(process.stdout)
    if validation.status == "error":
        return validation

    snapshot = await read_snapshot()
    if snapshot.status != "ok":
        return snapshot
    if not isinstance(snapshot.result, PagedResult):
        raise _MatcherFailure("The IDA worker did not return a Strings catalog snapshot.")

    await _write(process.stdin, snapshot.result.data)
    process.stdin.close()
    filtered = await _read_status(process.stdout)
    rows = await process.stdout.read()
    if await process.wait() != 0:
        raise _MatcherFailure("The string regex matcher exited unexpectedly.")
    if filtered.status == "error":
        return filtered
    return ok(PagedResult(rows))


async def _write(writer, data):
    try:
        for offset in range(0, len(data), _PIPE_CHUNK_BYTES):
            writer.write(data[offset:offset + _PIPE_CHUNK_BYTES])
            await writer.drain()
    except (BrokenPipeError, ConnectionResetError):
        # A matcher rejecting input can already have returned its error.
        pass


async def _read_status(reader):
    from ida_mcp_extended.outcome import Outcome

    try:
        return Outcome.from_wire(json.loads(await reader.readline()))
    except (ValueError, OSError) as exc:
        raise _MatcherFailure("The string regex matcher returned an invalid response.") from exc


def _encode_line(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n"


def _success():
    return {"status": "ok", "result": None}


def _failure(code, message, **details):
    return {"status": "error", "error": {"code": code, "message": message, "details": details}}


def _match_catalog(regex, source, output):
    with BytesIO() as rows:
        for index, line in enumerate(source):
            row = json.loads(line.decode("utf-8"))
            if row["kind"] != "string":
                raise ValueError("The snapshot contains a non-string row.")
            if row["text"] is None:
                output.write(_encode_line(_failure(
                    "string_text_unavailable", f"Could not read the text of Strings catalog entry {index}.",
                    index=index, address=row["address"], reason=row["reason"],
                )))
                return
            if regex.search(row["text"]) is not None:
                rows.write(line)
        output.write(_encode_line(_success()))
        output.write(rows.getbuffer())


def _run_matcher():
    source, output = sys.stdin.buffer, sys.stdout.buffer
    pattern = json.loads(source.readline())
    try:
        regex = re.compile(pattern)
    except (re.error, OverflowError, RecursionError) as exc:
        reason = getattr(exc, "msg", str(exc))[:2000]
        position = getattr(exc, "pos", None)
        details = {"reason": reason}
        if position is not None:
            details["position"] = position
        location = f" at position {position}" if position is not None else ""
        output.write(_encode_line(_failure(
            "invalid_regex", f"Invalid Python regular expression{location}: {reason}", **details,
        )))
        return
    output.write(_encode_line(_success()))
    output.flush()
    try:
        _match_catalog(regex, source, output)
    except (ValueError, KeyError, TypeError, RecursionError, RuntimeError, OverflowError) as exc:
        output.write(_encode_line(_failure("string_regex_failed", f"Could not match the Strings catalog: {exc}")))


if __name__ == "__main__":
    _run_matcher()
