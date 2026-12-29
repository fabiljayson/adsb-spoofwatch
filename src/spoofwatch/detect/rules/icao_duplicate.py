"""ICAO_DUPLICATE: one ICAO address seen at two persistent distant places."""

from __future__ import annotations

import math

from spoofwatch.config import RuleConfig
from spoofwatch.detect.base import Alert, Event, Rule
from spoofwatch.geo import haversine_nm
from spoofwatch.track.tracker import AircraftState

__all__ = ["IcaoDuplicateRule"]

_NM_PER_DEG_LAT = 60.0
_DEG = math.pi / 180.0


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
        mem = state.rule_mem.setdefault(self.rule_id, {})
        last_check = float(mem.get("last_check", -1e18))
        if fix.ts - last_check < 0.6:
            return []
        mem["last_check"] = fix.ts
        cutoff = fix.ts - self._window_s
        lat = fix.lat
        lon = fix.lon
        cos_lat = math.cos(lat * _DEG)
        cluster_lo_sq = (self._cluster_nm * 0.85) ** 2
        cluster_hi_sq = (self._cluster_nm * 1.15) ** 2
        sep_lo = self._separation_nm * 0.85
        sep_hi = self._separation_nm * 1.15

        recent = 0
        near = 0
        min_near_ts = float("inf")
        far = 0
        max_far_ts = -float("inf")
        max_far_nm = 0.0
        for point in state.positions:
            if point.ts < cutoff:
                continue
            recent += 1
            dy = (point.lat - lat) * _NM_PER_DEG_LAT
            dx = (point.lon - lon) * _NM_PER_DEG_LAT * cos_lat
            approx_sq = dx * dx + dy * dy
            if approx_sq <= cluster_lo_sq:
                near += 1
                if point.ts < min_near_ts:
                    min_near_ts = point.ts
                continue
            approx = approx_sq**0.5
            if approx < sep_lo:
                if approx_sq < cluster_hi_sq:
                    dist = haversine_nm(lat, lon, point.lat, point.lon)
                    if dist <= self._cluster_nm:
                        near += 1
                        if point.ts < min_near_ts:
                            min_near_ts = point.ts
                continue
            if approx < sep_hi and approx_sq < cluster_hi_sq:
                dist = haversine_nm(lat, lon, point.lat, point.lon)
                if dist <= self._cluster_nm:
                    near += 1
                    if point.ts < min_near_ts:
                        min_near_ts = point.ts
                continue
            dist = haversine_nm(lat, lon, point.lat, point.lon)
            if dist <= self._cluster_nm:
                near += 1
                if point.ts < min_near_ts:
                    min_near_ts = point.ts
            elif dist > self._separation_nm:
                far += 1
                if dist > max_far_nm:
                    max_far_nm = dist
                if point.ts > max_far_ts:
                    max_far_ts = point.ts

        if recent < 4 or near < 2 or far < 2:
            return []
        # Two "persistent" clusters: the near cluster must have been seen for
        # at least 1 s (a teleport pair only stays 1 s per location), and the
        # far cluster must still be reporting within the last second.
        if fix.ts - min_near_ts < 1.0:
            return []
        if fix.ts - max_far_ts > 1.0:
            return []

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
                    "separation_nm": round(max_far_nm, 1),
                    "near_fixes": near,
                    "far_fixes": far,
                    "window_s": self._window_s,
                },
                line_no=event.line_no,
            )
        ]
