"""Plain values captured on the owner thread. Never retain SDK objects across steps."""


def record_change(observation: dict | None, key: str, before, after):
    """Keep the original input and the last confirmed state of a property within this step."""
    if observation is not None:
        observation.setdefault("before", {}).setdefault(key, before)
        observation.setdefault("after", {})[key] = after


def record_type(observation: dict | None, key: str, old_text, old_explicit, new_text, new_explicit):
    if observation is not None:
        record_change(observation, key, {"declaration": old_text, "explicit": old_explicit},
                      {"declaration": new_text, "explicit": new_explicit})
