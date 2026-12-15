"""TELEPORT: consecutive fixes imply an impossible speed (> 1,000 kt)."""

from __future__ import annotations

from spoofwatch.config import RuleConfig
from spoofwatch.detect.base import Alert, Event, Rule
from spoofwatch.geo import haversine_nm
from spoofwatch.track.tracker import AircraftState

__all__ = ["TeleportRule"]


class TeleportRule(Rule):
    rule_id = "TELEPORT"
    severity = "high"

    def __init__(self, cfg: RuleConfig) -> None:
        self._implied_kt = cfg.float_param("implied_speed_kt")
        self._min_consecutive = int(cfg.float_param("min_consecutive"))
        self._cooldown_s = 5.0

    def observe(self, event: Event, state: AircraftState) -> list[Alert]:
        fix = event.fix
        if fix is None or len(state.positions) < 2:
            return []
        prev = state.positions[-2]
        dt = fix.ts - prev.ts
        if dt <= 0.0:
            return []
        dist_nm = haversine_nm(prev.lat, prev.lon, fix.lat, fix.lon)
        implied_kt = dist_nm * 3600.0 / dt

        mem = state.rule_mem.setdefault(self.rule_id, {})
        # Skip tiny intervals: at 50 Hz a CPR quantisation step (~3 m) already
        # implies thousands of knots and would trip the rule.
        if dt < 0.2 or dist_nm < 1.0:
            return []
        if implied_kt <= self._implied_kt:
            mem["count"] = 0
            return []
        count = int(mem.get("count", 0)) + 1
        mem["count"] = count
        if count < self._min_consecutive:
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
                    "implied_kt": round(implied_kt, 1),
                    "dist_nm": round(dist_nm, 2),
                    "dt_s": round(dt, 3),
                },
                line_no=event.line_no,
            )
        ]
