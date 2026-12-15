"""ICAO_DUPLICATE: one ICAO address seen at two persistent distant places."""

from __future__ import annotations

from spoofwatch.config import RuleConfig
from spoofwatch.detect.base import Alert, Event, Rule
from spoofwatch.geo import haversine_nm
from spoofwatch.track.tracker import AircraftState

__all__ = ["IcaoDuplicateRule"]


class IcaoDuplicateRule(Rule):
    rule_id = "ICAO_DUPLICATE"
    severity = "high"

    def __init__(self, cfg: RuleConfig) -> None:
        self._separation_nm = cfg.float_param("separation_nm")
        self._window_s = cfg.float_param("window_s")
        self._cluster_nm = 15.0
        self._cooldown_s = 5.0

    def observe(self, event: Event, state: AircraftState) -> list[Alert]:
        fix = event.fix
        if fix is None:
            return []
        recent = [p for p in state.positions if fix.ts - p.ts <= self._window_s]
        if len(recent) < 4:
            return []

        near = 0
        near_times: list[float] = []
        far_distances: list[float] = []
        far_times: list[float] = []
        for point in recent:
            dist = haversine_nm(fix.lat, fix.lon, point.lat, point.lon)
            if dist <= self._cluster_nm:
                near += 1
                near_times.append(point.ts)
            elif dist > self._separation_nm:
                far_distances.append(dist)
                far_times.append(point.ts)
        if near < 2 or len(far_distances) < 2:
            return []
        # Two "persistent" clusters: the near cluster must have been seen for
        # at least 1 s (a teleport pair only stays 1 s per location), and the
        # far cluster must still be reporting within the last second.
        if fix.ts - min(near_times) < 1.0:
            return []
        if fix.ts - max(far_times) > 1.0:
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
                    "separation_nm": round(max(far_distances), 1),
                    "near_fixes": near,
                    "far_fixes": len(far_distances),
                    "window_s": self._window_s,
                },
                line_no=event.line_no,
            )
        ]
