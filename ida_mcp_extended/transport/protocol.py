"""Wire format and endpoint identity shared by both ends of a worker connection."""

from dataclasses import dataclass, field
import hmac
import json
import os
import secrets


ROWS_TYPE = "application/x-ndjson"
JSON_TYPE = "application/json; charset=utf-8"
_SESSION_ENV = "EXTENDED_WORKER_SESSION"
_TOKEN_ENV = "EXTENDED_WORKER_TOKEN"
_PORT_ENV = "EXTENDED_WORKER_PORT"


def worker_proof(secret: bytes, opening: str, challenge: bytes) -> str:
    message = b"extended-worker-v1\0" + opening.encode("ascii") + b"\0" + challenge
    return hmac.digest(secret, message, "sha256").hex()


def encode_message(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode(
        "utf-8", errors="backslashreplace",
    )


@dataclass(frozen=True)
class WorkerEndpoint:
    opening: str
    token: str = field(repr=False)
    port: int = 0

    @classmethod
    def create(cls, port: int = 0):
        return cls(secrets.token_urlsafe(24), secrets.token_urlsafe(32), port)

    @classmethod
    def from_environment(cls):
        return cls(os.environ[_SESSION_ENV], os.environ[_TOKEN_ENV], int(os.environ[_PORT_ENV]))

    @classmethod
    def from_registration(cls, expected: str, fields: dict):
        opening, port, token = fields["opening"], fields["port"], fields["token"]
        if (opening != expected or not opening.isascii() or not token.isascii() or len(token) < 32
                or type(port) is not int or not 1 <= port <= 65535):
            raise ValueError("Invalid worker endpoint registration.")
        return cls(opening, token, port)

    def environment(self) -> dict[str, str]:
        return {_SESSION_ENV: self.opening, _TOKEN_ENV: self.token, _PORT_ENV: str(self.port)}
