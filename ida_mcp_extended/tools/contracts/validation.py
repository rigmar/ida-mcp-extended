"""Validate public calls. Only report facts established by the registered contract."""

from collections.abc import Collection, Mapping
import json

import jsonschema
from jsonschema.protocols import Validator
from jsonschema.validators import validator_for

from ida_mcp_extended.outcome import Outcome, error as fail
from ida_mcp_extended.tools.contracts.usage import required_choices, signature


def prepare_validator(name: str, schema: dict) -> Validator:
    try:
        validator_class = validator_for(schema)
        validator_class.check_schema(schema)
        return validator_class(schema)
    except (jsonschema.SchemaError, TypeError, ValueError) as exc:
        raise ValueError(f"Invalid input schema for {name!r}: {exc}") from exc


def validation_error(arguments: dict, validator: Validator, *, prefix: tuple[str | int, ...] = ()) -> Outcome | None:
    if not prefix:
        try:
            json.dumps(arguments, ensure_ascii=False).encode("utf-8")
        except UnicodeEncodeError:
            return fail("invalid_arguments", "The request contains invalid Unicode.")
    issue = next(validator.iter_errors(arguments), None)
    if issue is None:
        return None
    return fail("invalid_arguments", "Input validation error: " + _explain(issue, prefix))


def batch_validation_error(arguments: dict, validators: Mapping[str, Validator], editors: Collection[str]) -> Outcome | None:
    for index, step in enumerate(arguments["steps"]):
        tool = step["tool"]
        if tool not in editors or tool not in validators:
            return fail("invalid_arguments",
                        f"Input validation error: steps[{index}].tool must be one of {', '.join(editors)}.")
        values = step["arguments"]
        for field in ("session", "continuation"):
            if field in values:
                return fail("invalid_arguments", f'Input validation error: Unsupported field "{field}" in steps[{index}].arguments.')
        invalid = validation_error({**values, "session": arguments["session"]}, validators[tool],
                                   prefix=("steps", index, "arguments"))
        if invalid is not None:
            return invalid
    return None


def _path(parts):
    text = ""
    for key in parts:
        if isinstance(key, int):
            text += f"[{key}]"
        else:
            text += ("." if text else "") + str(key)[:40]
    return text[:120] or "arguments"


def _variants(issue, prefix):
    """Report alternatives unless supplied keys and selectors determine a single form."""
    forms = issue.validator_value
    path = (*prefix, *issue.absolute_path)
    if isinstance(issue.instance, dict) and all(
            isinstance(case, dict) and case.get("additionalProperties") is False
            and "properties" in case for case in forms):
        # Only a selector required in every variant can constrain the whole group.
        invalid = {(e.schema_path[0], e.path[0]) for e in issue.context
                   if len(e.path) == 1 and e.validator in ("const", "enum")}
        active = dict(enumerate(forms))
        selector_error = None
        for key in forms[0].get("required", ()):
            if not all(key in f.get("required", ()) and f["properties"][key].keys() & {"const", "enum"}
                       for f in active.values()):
                continue
            matches = {i: f for i, f in active.items() if (i, key) not in invalid}
            if key not in issue.instance or not matches:
                values = dict.fromkeys(signature(f["properties"][key]) for f in active.values())
                selector_error = _path((*path, key)) + " must be one of " + " | ".join(values) + "."
                break
            active = matches

        keys = dict.fromkeys(k for case in active.values() for k in case["properties"])
        extra = [k for k in issue.instance if k not in keys]
        if extra:
            return _unsupported(_path(path), extra, keys, prefix)
        if selector_error:
            return selector_error
        compatible = {i: f for i, f in active.items() if issue.instance.keys() <= f["properties"].keys()
                      and not any((i, k) in invalid for k in issue.instance)}
        if len(compatible) == 1:
            child = next((e for e in issue.context if e.schema_path[0] in compatible), None)
            if child is not None:
                return _explain(child, prefix)
        forms = (compatible or active).values()
    omit = ("session",) if prefix else ()
    options = " | ".join(signature(case, omit=omit) for case in forms)
    return f"{_path(path)} does not match a unique form. Forms: {options}."


def _unsupported(path, extra, allowed, prefix):
    keys = [k for k in allowed if not prefix or k != "session"]
    names = ", ".join(json.dumps(k[:40], ensure_ascii=False) for k in extra)
    return f"Unsupported fields in {path}: {names[:180]}. Known keys: {', '.join(keys)}."


def _explain(issue, prefix):
    path = _path((*prefix, *issue.absolute_path))
    rule, expected = issue.validator, issue.validator_value
    if rule in ("oneOf", "anyOf"):
        if rule == "anyOf" and (choices := required_choices(expected)):
            return f"{path} requires at least one of {', '.join(choices)}."
        return _variants(issue, prefix)
    if rule == "required":
        missing = [key for key in expected if key not in issue.instance]
        if len(missing) == 1:
            return _path((*prefix, *issue.absolute_path, missing[0])) + " is required."
        return f"{path} missing required fields: {', '.join(missing)}."
    if rule == "additionalProperties":
        allowed = issue.schema.get("properties", {})
        return _unsupported(path, [k for k in issue.instance if k not in allowed], allowed, prefix)
    if rule in ("enum", "const", "type"):
        return f"{path} expected {json.dumps(expected, ensure_ascii=False)}."
    if rule in ("minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems"):
        return f"{path} violates {rule} {expected}."
    if rule == "uniqueItems":
        return f"{path} contains duplicate items."
    return f"{path} does not match the required format."
