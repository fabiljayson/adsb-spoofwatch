"""OUT_OF_RANGE: fix farther from the receiver than the radio horizon allows."""

from __future__ import annotations

import math

from spoofwatch.config import Receiver, RuleConfig
from spoofwatch.detect.base import Alert, Event, Rule
from spoofwatch.geo import haversine_nm
from spoofwatch.track.tracker import AircraftState

__all__ = ["OutOfRangeRule"]


class OutOfRangeRule(Rule):
    rule_id = "OUT_OF_RANGE"
    severity = "medium"

    def __init__(self, cfg: RuleConfig, receiver: Receiver | None) -> None:
        self._receiver = receiver
        self._max_range_nm = cfg.float_param("max_range_nm")
        self._cooldown_s = 30.0
        self._cos_receiver_lat = (
            math.cos(math.radians(receiver.lat)) if receiver is not None else 1.0
        )

    def observe(self, event: Event, state: AircraftState) -> list[Alert]:
        fix = event.fix
        if fix is None or self._receiver is None:
            return []
        # Cheap equirectangular screen: only the far side needs haversine.
        dy = (fix.lat - self._receiver.lat) * 60.0
        dx = (fix.lon - self._receiver.lon) * 60.0 * self._cos_receiver_lat
        approx = (dx * dx + dy * dy) ** 0.5
        if approx < self._max_range_nm * 0.9:
            return []
        dist = haversine_nm(self._receiver.lat, self._receiver.lon, fix.lat, fix.lon)
        if dist <= self._max_range_nm:
            return []
        mem = state.rule_mem.setdefault(self.rule_id, {})
        last_alert = float(mem.get("last_alert", -1e18))
        if fix.ts - last_alert < self._cooldown_s:
            return []
        mem["last_alert"] = fix.ts
        return [
            Alert(
                ts=fix.ts,
                icao=state.icao,
                rule=self.rule_id,
                severity=self.severity,
                score=0,
                evidence={
                    "dist_nm": round(dist, 1),
                    "max_range_nm": self._max_range_nm,
                },
                line_no=event.line_no,
            )
        ]
