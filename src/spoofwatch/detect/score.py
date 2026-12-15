"""Per-track risk scoring (0-100) from rule hits."""

from __future__ import annotations

from spoofwatch.detect.base import Alert

__all__ = ["RULE_WEIGHTS", "Scorer"]

#: Points contributed by each rule the first time it fires for a track.
#: Repeated alerts from the same rule do not add more, so one chatty rule
#: cannot drown the signal of a second, independent rule.
RULE_WEIGHTS: dict[str, int] = {
    "TELEPORT": 35,
    "ICAO_DUPLICATE": 35,
    "GHOST_SPAWN": 30,
    "FLOOD": 25,
    "ALTITUDE_JUMP": 25,
    "INVALID_ICAO": 25,
    "VELOCITY_MISMATCH": 20,
    "CRC_STORM": 20,
    "OUT_OF_RANGE": 15,
}


class Scorer:
    """Accumulate rule hits per ICAO and cap the track score at 100."""

    def __init__(self) -> None:
        self._rules: dict[str, set[str]] = {}

    def add(self, alert: Alert) -> int:
        """Record ``alert`` and return the track's score after it."""
        seen = self._rules.setdefault(alert.icao, set())
        seen.add(alert.rule)
        return min(100, sum(RULE_WEIGHTS.get(rule, 10) for rule in seen))

    def score_for(self, icao: str) -> int:
        seen = self._rules.get(icao, set())
        return min(100, sum(RULE_WEIGHTS.get(rule, 10) for rule in seen))

    def scores(self) -> dict[str, int]:
        return {icao: self.score_for(icao) for icao in self._rules}
