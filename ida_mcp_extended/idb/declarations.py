"""Parse single declarations with IDA's C type parser."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from ida_mcp_extended.idb import SelectionError

if TYPE_CHECKING:
    import ida_typeinf


_COMMENTS = re.compile(r'''(?P<literal>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|/\*.*?\*/|//[^\r\n]*''', re.DOTALL)
_STORAGE_CLASS = re.compile(r"(?:extern|static)\s+")
_POINTER_GROUP = re.compile(r"\(\s*(?:__\w+\s+)?[*&]\s*(?:__\w+\s*)?")
_RETURN_REGISTER = re.compile(r"@<[^<>]+>\s*$")


def same_c_type(
    left: ida_typeinf.tinfo_t | None, right: ida_typeinf.tinfo_t | None, *,
    left_text: str | None = None, right_text: str | None = None,
) -> bool:
    """Compare native types and their rendered declarations, including parameter names."""
    if left is None or right is None:
        return left is right
    return left.equals_to(right) and (
        (left.dstr() if left_text is None else left_text) == (right.dstr() if right_text is None else right_text)
    )


def declaration_text(source: str) -> str:
    return _COMMENTS.sub(lambda match: match["literal"] or " ", source).strip().removesuffix(";").rstrip()


def definition_tokens(source: str) -> tuple[str, list[str]]:
    # parse_decl can silently truncate a block after the first declaration.
    source = declaration_text(source)
    tokens = re.findall(r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\w+|[^\s]''', source)
    stack = []
    for token in tokens:
        if token in ("#", "\\") or (not stack and token in (",", ";")):
            raise SelectionError("invalid_declaration", "Provide one type declaration.")
        if token in ("{", "[", "("):
            stack.append({"{": "}", "[": "]", "(": ")"}[token])
        elif token in ("}", "]", ")") and (not stack or stack.pop() != token):
            raise SelectionError("invalid_declaration", "Unbalanced declaration.")
    if stack or not tokens:
        raise SelectionError("invalid_declaration", "Provide a complete declaration.")
    return source, tokens


def single_declaration(source: str) -> str | None:
    declaration = declaration_text(source)
    return declaration if declaration and not any(character in declaration for character in ";{}") else None


def parse_declaration(declaration: str, flags: int = 0) -> tuple[str | None, ida_typeinf.tinfo_t]:
    import ida_typeinf

    tif = ida_typeinf.tinfo_t()
    name = ida_typeinf.parse_decl(
        tif, ida_typeinf.get_idati(), declaration + ";", flags | ida_typeinf.PT_SIL | ida_typeinf.PT_NDC,
    )
    return name, tif


def parse_as_single_parameter(declaration: str) -> tuple[str, ida_typeinf.tinfo_t] | None:
    """Make IDA reject inputs which it would otherwise truncate at a second declarator."""
    import ida_typeinf

    marker = "__extended_declaration"
    name, outer = parse_declaration(f"void {marker}({declaration})", ida_typeinf.PT_RAWARGS)
    if name != marker:
        return None
    details = ida_typeinf.func_type_data_t()
    if (not outer.is_func() or not outer.get_func_details(details, ida_typeinf.GTD_NO_ARGLOCS)
            or len(details) != 1 or details.is_vararg_cc()):
        return None
    return details[0].name, ida_typeinf.tinfo_t(details[0].type)


def parse_object_type(source: str) -> ida_typeinf.tinfo_t | None:
    import ida_typeinf

    declaration = single_declaration(source)
    if declaration is None:
        return None
    parameter = parse_as_single_parameter(declaration)
    if parameter is None or parameter[0]:
        return None
    # Read the object type outside parameter context so arrays keep their width.
    name, tif = parse_declaration(declaration, ida_typeinf.PT_TYP)
    if name == "" and not tif.is_func() and not tif.is_void() and 0 < tif.get_size() < ida_typeinf.BADSIZE:
        return tif
    return None


def _named_abstract_signature(declaration: str) -> str | None:
    """Supply a declarator name in the unnamed signature formats printed by SDK 940."""
    parameters = declaration.find("(")
    if parameters < 0:
        return None
    # A pointer return adds a grouped declarator before the argument list.
    while group := _POINTER_GROUP.match(declaration, parameters):
        parameters = group.end()
    if declaration[parameters:parameters + 1] != "(":
        return None
    if location := _RETURN_REGISTER.search(declaration[:parameters]):
        parameters = location.start()
    return declaration[:parameters].rstrip() + " __extended_signature" + declaration[parameters:]


def _parse_single_parameter(declaration: str) -> ida_typeinf.tinfo_t | None:
    parameter = parse_as_single_parameter(declaration)
    return parameter[1] if parameter is not None and parameter[1].is_func() else None


def parse_function_prototype(source: str) -> ida_typeinf.tinfo_t | None:
    """Parse a signature without changing the address name or Local Types."""
    import ida_typeinf

    declaration = single_declaration(source)
    if declaration is None:
        return None
    storage = ""
    if prefix := _STORAGE_CLASS.match(declaration):
        storage = prefix[0]
        declaration = declaration[prefix.end():]
    prototype = _parse_single_parameter(declaration)
    if prototype is None:
        named = _named_abstract_signature(declaration)
        if named is None:
            return None
        declaration = named
        prototype = _parse_single_parameter(declaration)
    if prototype is not None and storage:
        # A storage class is forbidden on the wrapper parameter, so apply it
        # only in the SDK parse of the validated single declaration.
        name, prototype = parse_declaration(storage + declaration, ida_typeinf.PT_RAWARGS)
        if name is None or not prototype.is_func():
            return None
    return prototype
