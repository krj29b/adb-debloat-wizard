"""Cooperative cancellation and metadata-only events shared by audit frontends."""

from collections.abc import Callable
from dataclasses import dataclass, field
from threading import Event
from typing import Literal

type Stage = Literal[
    "dump",
    "profile",
    "services",
    "dumped",
    "preparing",
    "analysis",
    "attempt",
    "provider_error",
    "validation_error",
    "validated",
    "exporting",
    "history",
    "planning",
]


@dataclass(frozen=True, slots=True)
class Progress:
    stage: Stage
    attempt: int = 0
    total: int = 0
    profiles: tuple[str, ...] = ()
    empty_profiles: tuple[str, ...] = ()
    services: int = 0
    timeout: int | None = None


class AuditCancelled(Exception):
    """Stop before starting another operation, leaving in-flight calls bounded by their timeout."""


@dataclass(slots=True)
class AuditControl:
    notify: Callable[[Progress], None] | None = None
    cancelled: Event = field(default_factory=Event)

    def checkpoint(self) -> None:
        if self.cancelled.is_set():
            raise AuditCancelled

    def emit(self, progress: Progress) -> None:
        self.checkpoint()
        if self.notify is not None:
            self.notify(progress)
        self.checkpoint()
