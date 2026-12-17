"""Render the existing closed forms for both Cycles instructions and rejection messages."""

import json
from pathlib import Path


def guide():
    path = Path(__file__).resolve().parents[2] / "skills/ida-mcp-static/SKILL.md"
    _, delimiter, body = path.read_text(encoding="utf-8").partition("\n---\n")
    if not delimiter or not body.strip():
        raise ValueError(f"Missing skill body in {path}")
    return body.strip()


def required_choices(cases):
    """The presence condition emitted by form(at_least_one=...)."""
    if not all(isinstance(case, dict) and set(case) == {"required"} and len(case["required"]) == 1
               for case in cases):
        return []
    return [entry["required"][0] for entry in cases]


def signature(schema, *, omit=()):
    if "$ref" in schema:
        return schema["$ref"].rsplit("/", 1)[-1]
    if "const" in schema:
        return json.dumps(schema["const"], ensure_ascii=False)
    if "enum" in schema:
        return "|".join(json.dumps(v, ensure_ascii=False) for v in schema["enum"])
    cases = schema.get("oneOf") or schema.get("anyOf")
    if cases:
        return " | ".join(signature(case, omit=omit) for case in cases)
    kind = schema.get("type")
    if kind == "array":
        return "[" + signature(schema["items"]) + "]"
    if kind == "object" and "properties" in schema:
        fields = []
        for key, prop in schema["properties"].items():
            if key in omit:
                continue
            label = key if key in schema.get("required", ()) else key + "?"
            value = signature(prop)
            fields.append(label if value == key else label + ":" + value)
        text = "{" + ", ".join(fields) + "}"
        needs = required_choices(schema.get("then", {}).get("anyOf", ()))
        if needs:
            text += " (at least one of " + ", ".join(needs) + ")"
        return text
    return "|".join(kind) if isinstance(kind, list) else kind or "any"


def editor_forms(editors):
    """Pair each step's arguments with its Extended description. Share selector definitions."""
    definitions = {}
    lines = []
    for editor in editors:
        schema = editor.schema
        lines.append(editor.name + " " + signature(schema, omit=("session",)))
        lines.append(editor.description)
        lines.append("")
        for key, definition in schema.get("$defs", {}).items():
            if key == "session":
                continue
            if definitions.setdefault(key, definition) != definition:
                raise ValueError(f"Different editor definitions for {key}")
    lines.extend(key + " = " + signature(value) for key, value in definitions.items())
    return "\n".join(lines)
