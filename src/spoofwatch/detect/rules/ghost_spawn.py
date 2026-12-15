"""GHOST_SPAWN: a track first appears close to the receiver at cruise altitude."""

from __future__ import annotations

from spoofwatch.config import Receiver, RuleConfig
from spoofwatch.detect.base import Alert, Event, Rule
from spoofwatch.geo import haversine_nm
from spoofwatch.track.tracker import AircraftState

__all__ = ["GhostSpawnRule"]


class GhostSpawnRule(Rule):
    rule_id = "GHOST_SPAWN"
    severity = "high"

    def __init__(self, cfg: RuleConfig, receiver: Receiver | None) -> None:
        self._receiver = receiver
        self._spawn_radius_nm = cfg.float_param("spawn_radius_nm")
        self._min_alt_ft = cfg.float_param("min_alt_ft")

    def observe(self, event: Event, state: AircraftState) -> list[Alert]:
        fix = event.fix
        if fix is None or self._receiver is None:
            return []
        # Only the first fix of a track counts: a track that flew over the
        # receiver later is normal traffic.
        if len(state.positions) != 1:
            return []
        if fix.alt_ft is None or fix.alt_ft <= self._min_alt_ft:
            return []
        dist = haversine_nm(self._receiver.lat, self._receiver.lon, fix.lat, fix.lon)
        if dist >= self._spawn_radius_nm:
            return []
        return [
            Alert(
                ts=fix.ts,
                icao=state.icao,
                rule=self.rule_id,
                severity=self.severity,
                score=0,
                evidence={
                    "dist_nm": round(dist, 1),
                    "alt_ft": fix.alt_ft,
                    "spawn_radius_nm": self._spawn_radius_nm,
                },
                line_no=event.line_no,
            )
        ]
