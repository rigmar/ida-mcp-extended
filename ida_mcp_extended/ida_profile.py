"""Enable Hex-Rays field xrefs in one working or test profile before IDA starts."""

import argparse
import os
from pathlib import Path
import re
import sys
from tempfile import NamedTemporaryFile


_CONFIG = Path("cfg/hexrays.cfg")
_DEFINE = re.compile(r"(?m)^[ \t]*#define[ \t]+HO_COPY_XREFS_TO_IDB[ \t]+(0[xX][\da-fA-F]+|\d+)[ \t]*$")
_OPTION = re.compile(r"(?i)^\s*HEXOPTIONS\s*=\s*(0x[0-9a-f]+|[0-9]+)\s*$")


def _without_comments(text: str) -> str:
    # Keep offsets into the original lines so even an inline comment survives.
    return re.sub(r"//[^\r\n]*|/\*.*?\*/", lambda m: re.sub(r"[^\r\n]", " ", m[0]), text, flags=re.S)


def _enable(text: str, bit: int) -> tuple[str, bool, list[str]]:
    """Keep local text intact and collect the installed defaults with their #if branches."""
    lines = text.splitlines(keepends=True)
    defaults = []
    depth = 0
    unconditional = False
    for i, line in enumerate(_without_comments(text).splitlines()):
        directive = line.strip()
        if directive.startswith("#include"):
            raise ValueError(f"Cannot determine HEXOPTIONS through an include at line {i + 1}")
        if directive.startswith(("#if", "#elif", "#else", "#endif")):
            if directive.startswith("#if"):
                depth += 1
            elif directive.startswith("#endif"):
                depth -= 1
            defaults.append(directive)
        elif directive.upper().startswith("HEXOPTIONS"):
            match = _OPTION.fullmatch(line)
            if not match:
                raise ValueError(f"Expected a numeric HEXOPTIONS mask at line {i + 1}")
            mask = int(match[1], 0)
            if not mask & bit:
                start, end = match.span(1)
                lines[i] = lines[i][:start] + f"0x{mask | bit:08X}" + lines[i][end:]
            if depth == 0:
                unconditional = True
            defaults.append(f"HEXOPTIONS = 0x{mask | bit:08X}")
    if depth:
        raise ValueError("Unbalanced conditionals in hexrays.cfg")
    return "".join(lines), unconditional, defaults


def prepare_profile(ida_dir: Path, ida_user: Path, *, check: bool = False) -> str:
    """Return ready, updated, or (in check-only mode) disabled."""
    source = (ida_dir / _CONFIG).resolve(strict=True)
    target = ida_user / _CONFIG
    if target.resolve() == source or target.is_symlink():
        raise ValueError(f"Expected a separate user configuration: {target}")
    installed = source.read_text(encoding="utf-8-sig")
    match = _DEFINE.search(_without_comments(installed))
    if not match:
        raise ValueError(f"Missing HO_COPY_XREFS_TO_IDB in {source}")
    bit = int(match[1], 0)
    if not bit or bit & (bit - 1):
        raise ValueError(f"Expected a single HO_COPY_XREFS_TO_IDB bit in {source}")
    old = target.read_bytes() if target.exists() else b""
    text = old.decode("utf-8-sig")
    updated, has_base, _ = _enable(text, bit)
    if not has_base:
        enabled, base, defaults = _enable(installed, bit)
        if not base:
            raise ValueError(f"No default HEXOPTIONS in {source}")
        if enabled != installed:
            newline = "\r\n" if "\r\n" in text else "\n"
            updated = newline.join(defaults) + newline + updated
    if updated == text:
        return "ready"
    if check:
        return "disabled"
    encoding = "utf-8-sig" if old.startswith(b"\xef\xbb\xbf") else "utf-8"
    target.parent.mkdir(parents=True, exist_ok=True)
    stream = NamedTemporaryFile(dir=target.parent, delete=False)
    tmp = Path(stream.name)
    try:
        with stream:
            stream.write(updated.encode(encoding))
        tmp.replace(target)
    finally:
        tmp.unlink(missing_ok=True)
    return "updated"


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8", errors="backslashreplace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ida-dir", type=Path, default=os.getenv("IDADIR"))
    parser.add_argument("--ida-user", type=Path, default=os.getenv("IDAUSR"))
    parser.add_argument("--check", action="store_true", help="Only check the profile. Exit 1 if disabled.")
    args = parser.parse_args()
    if not args.ida_dir:
        parser.error("Provide --ida-dir or IDADIR.")
    user = args.ida_user
    if user is None:
        user = Path(os.environ["APPDATA"]) / "Hex-Rays/IDA Pro" if os.name == "nt" else Path.home() / ".idapro"
    if not user.is_absolute() or os.pathsep in str(user):
        parser.error("Provide a single absolute --ida-user directory.")
    try:
        status = prepare_profile(args.ida_dir, user, check=args.check)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(f"HO_COPY_XREFS_TO_IDB {status} in {user / _CONFIG}")
    return int(status == "disabled")


if __name__ == "__main__":
    raise SystemExit(main())
