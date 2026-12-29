"""VELOCITY_MISMATCH: reported velocity disagrees with the position track."""

from __future__ import annotations

from spoofwatch.config import RuleConfig
from spoofwatch.detect.base import Alert, Event, Rule
from spoofwatch.geo import bearing_deg, haversine_nm
from spoofwatch.track.tracker import AircraftState

__all__ = ["VelocityMismatchRule"]


class VelocityMismatchRule(Rule):
    rule_id = "VELOCITY_MISMATCH"
    severity = "medium"

    def __init__(self, cfg: RuleConfig) -> None:
        self._speed_delta_kt = cfg.float_param("speed_delta_kt")
        self._track_delta_deg = cfg.float_param("track_delta_deg")
        self._min_duration_s = cfg.float_param("min_duration_s")
        self._min_consecutive = int(cfg.float_param("min_consecutive"))
        self._recent_s = 5.0
        self._cooldown_s = 10.0

    def observe(self, event: Event, state: AircraftState) -> list[Alert]:
        fix = event.fix
        if fix is None:
            return []
        mem = state.rule_mem.setdefault(self.rule_id, {})
        last_check = float(mem.get("last_check", -1e18))
        if fix.ts - last_check < 0.6:
            return []
        mem["last_check"] = fix.ts
        # Need a recent reported ground speed and track.
        reported = None
        for vel in reversed(state.velocities):
            if fix.ts - vel.ts > self._recent_s:
                break
            if vel.gs_kt is not None and vel.track_deg is not None:
                reported = vel
                break
        if reported is None or reported.gs_kt is None or reported.track_deg is None:
            return []

        # Newest fix that is at least min_duration_s old (the ~10 s window).
        old = None
        for point in reversed(state.positions):
            if fix.ts - point.ts >= self._min_duration_s:
                old = point
                break
        if old is None or old is fix:
            return []
        dt = fix.ts - old.ts
        if dt < self._min_duration_s or dt <= 0.0 or dt > self._min_duration_s + 5.0:
            return []

        dist_nm = haversine_nm(old.lat, old.lon, fix.lat, fix.lon)
        derived_kt = dist_nm * 3600.0 / dt
        derived_track = bearing_deg(old.lat, old.lon, fix.lat, fix.lon)
        speed_delta = abs(derived_kt - reported.gs_kt)
        track_delta = abs((derived_track - reported.track_deg + 180.0) % 360.0 - 180.0)

        violated = speed_delta > self._speed_delta_kt or track_delta > self._track_delta_deg
        if not violated:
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
                    "reported_kt": round(reported.gs_kt, 1),
                    "derived_kt": round(derived_kt, 1),
                    "speed_delta_kt": round(speed_delta, 1),
                    "track_delta_deg": round(track_delta, 1),
                    "dt_s": round(dt, 2),
                },
                line_no=event.line_no,
            )
        ]
