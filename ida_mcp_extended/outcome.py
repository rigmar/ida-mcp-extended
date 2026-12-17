"""The explicit operation reply shared by the broker and IDA owners."""

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Outcome:
    status: str
    result: Any = None
    error: dict | None = None

    def wire(self) -> dict:
        if self.status == "ok":
            return {"status": "ok", "result": self.result}
        return {"status": "error", "error": self.error}

    @classmethod
    def from_wire(cls, value: object) -> "Outcome":
        if isinstance(value, dict):
            if value.get("status") == "ok" and "result" in value and "error" not in value:
                return ok(value["result"])
            error = value.get("error")
            if (value.get("status") == "error" and "result" not in value and isinstance(error, dict)
                    and isinstance(error.get("code"), str) and isinstance(error.get("message"), str)):
                return cls("error", error=error)
        raise ValueError("The worker returned an invalid operation outcome.")


def ok(result: Any) -> Outcome:
    return Outcome("ok", result)


def error(code: str, message: str, **details) -> Outcome:
    failure: dict[str, Any] = {"code": code, "message": message}
    if details:
        failure["details"] = details
    return Outcome("error", error=failure)


def observed(outcome: Outcome, source: str, stage: str) -> Outcome:
    if outcome.error is None:
        return outcome
    return Outcome("error", error={**outcome.error, "source": source, "stage": stage})
