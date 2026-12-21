"""Error model mirroring the TypeScript SDK: six failure classes, a stable
kebab-case ``code``, a human message, and the API's own fields when present.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

FailureClass = Literal[
    "invalid", "missing", "conflict", "exhausted", "forbidden", "unavailable"
]

FAILURE_CLASSES: tuple[str, ...] = (
    "invalid", "missing", "conflict", "exhausted", "forbidden", "unavailable",
)

# gRPC status -> failure class, same mapping the TS wire uses.
GRPC_STATUS_TO_CLASS = {
    3: "invalid",        # INVALID_ARGUMENT
    5: "missing",        # NOT_FOUND
    9: "conflict",       # FAILED_PRECONDITION
    8: "exhausted",      # RESOURCE_EXHAUSTED
    7: "forbidden",      # PERMISSION_DENIED
    14: "unavailable",   # UNAVAILABLE
    4: "unavailable",    # DEADLINE_EXCEEDED
    1: "unavailable",    # CANCELLED
}


@dataclass(frozen=True)
class Failure:
    cls: FailureClass
    code: str
    message: str
    fields: dict[str, Any] = field(default_factory=dict)
    proposed: bool = False  # True when this SDK, not the API, named the code


class VirtaxError(Exception):
    """Every failure a caller can act on. Match on ``failure.cls``/``code``."""

    def __init__(self, failure: Failure):
        super().__init__(failure.message)
        self.failure = failure

    @property
    def cls(self) -> str:
        return self.failure.cls

    @property
    def code(self) -> str:
        return self.failure.code


def fail(cls: FailureClass, code: str, message: str, **fields: Any) -> VirtaxError:
    return VirtaxError(Failure(cls, code, message, fields, proposed=True))


def failed(error: object, cls: str | None = None) -> bool:
    return isinstance(error, VirtaxError) and (cls is None or error.cls == cls)
