"""Normalize JSON integer inputs without depending on the IDA runtime."""

import re


INTEGER_SYNTAX = r"^[+-]?(?:0[xX][0-9a-fA-F]+|[0-9]+)(?![\s\S])"
SAFE_JSON_INTEGER = 2**53 - 1


def json_integer(value: object) -> int | None:
    """Use JSON Schema's integer rule without accepting booleans."""
    if type(value) is int:
        return value
    if type(value) is float and value.is_integer():
        return int(value)
    return None


def parse_immediate(value: int | float | str) -> int:
    if isinstance(value, str) and re.fullmatch(INTEGER_SYNTAX, value):
        digits = value.lstrip("+-")
        if digits.lower().startswith("0x"):
            digits, radix, max_digits = digits[2:], 16, 16
        else:
            radix, max_digits = 10, 20
        digits = digits.lstrip("0") or "0"
        if len(digits) <= max_digits:
            parsed = int(digits, radix)
            if value.startswith("-"):
                parsed = -parsed
            if -(2**63) <= parsed < 2**64:
                return parsed
    elif (integer := json_integer(value)) is not None and -SAFE_JSON_INTEGER <= integer <= SAFE_JSON_INTEGER:
        return integer
    raise ValueError("Use a safe JSON integer or decimal or hex string in the signed or unsigned 64-bit range.")
