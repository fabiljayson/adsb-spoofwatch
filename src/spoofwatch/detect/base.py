"""Detection rule base types: events, alerts and the rule interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Literal

from spoofwatch.decoder.adsb import Decoded
from spoofwatch.track.tracker import AircraftState, Fix

__all__ = [
    "SEVERITY_ORDER",
    "Alert",
    "Event",
    "Rule",
    "Severity",
]

Severity = Literal["low", "medium", "high"]

SEVERITY_ORDER: dict[str, int] = {"low": 1, "medium": 2, "high": 3}


@dataclass(slots=True)
class Event:
    """One decoded (or CRC-failed) frame handed to the rules."""

    ts: float
    decoded: Decoded | None = None
    fix: Fix | None = None
    crc_ok: bool = True
    line_no: int = 0


@dataclass(frozen=True, slots=True)
class Alert:
    """A single rule finding.  ``score`` is filled in by the scorer."""

    ts: float
    icao: str
    rule: str
    severity: Severity
    score: int
    evidence: dict[str, float | str]
    line_no: int = 0
    rule_version: str = "1.0"


class Rule(ABC):
    """Interface implemented by every detection rule."""

    rule_id: str = ""
    severity: Severity = "medium"

    @abstractmethod
    def observe(self, event: Event, state: AircraftState) -> list[Alert]:
        """Return zero or more alerts for this event."""
