"""ALTITUDE_JUMP: impossible climb rate, or altitude disagrees with vertical rate."""

from __future__ import annotations

from spoofwatch.config import RuleConfig
from spoofwatch.detect.base import Alert, Event, Rule
from spoofwatch.track.tracker import AircraftState

__all__ = ["AltitudeJumpRule"]


class AltitudeJumpRule(Rule):
    rule_id = "ALTITUDE_JUMP"
    severity = "high"

    def __init__(self, cfg: RuleConfig) -> None:
        self._climb_rate_fpm = cfg.float_param("climb_rate_fpm")
        self._vr_disagreement_fpm = cfg.float_param("vr_disagreement_fpm")
        self._recent_vr_s = 15.0
        self._min_vr_window_s = 8.0
        self._cooldown_s = 10.0

    def observe(self, event: Event, state: AircraftState) -> list[Alert]:
        fix = event.fix
        if fix is None or fix.alt_ft is None or len(state.positions) < 2:
            return []
        prev = state.positions[-2]
        if prev.alt_ft is None:
            return []
        dt = fix.ts - prev.ts
        if dt <= 0.0:
            return []

        mem = state.rule_mem.setdefault(self.rule_id, {})
        if float(mem.get("last_alert", -1e18)) > fix.ts - self._cooldown_s:
            return []

        change = fix.alt_ft - prev.alt_ft
        rate_fpm = abs(change) * 60.0 / dt
        if rate_fpm > self._climb_rate_fpm and abs(change) >= 500:
            mem["last_alert"] = fix.ts
            return [
                Alert(
                    ts=fix.ts,
                    icao=state.icao,
                    rule=self.rule_id,
                    severity=self.severity,
                    score=0,
                    evidence={
                        "rate_fpm": round(rate_fpm, 1),
                        "alt_change_ft": change,
                        "dt_s": round(dt, 3),
                        "alt_ft": fix.alt_ft,
                    },
                    line_no=event.line_no,
                )
            ]

        # Second branch: altitude trend versus reported vertical rate.
        reported_vr = None
        for vel in reversed(state.velocities):
            if fix.ts - vel.ts > self._recent_vr_s:
                break
            if vel.vr_fpm is not None:
                reported_vr = vel.vr_fpm
                break
        if reported_vr is None:
            return []
        old = None
        for point in state.positions:
            if point.alt_ft is not None and fix.ts - point.ts >= self._min_vr_window_s:
                old = point
                break
        if old is None or old is fix or old.alt_ft is None:
            return []
        window_s = fix.ts - old.ts
        if window_s <= 0.0:
            return []
        derived_fpm = (fix.alt_ft - old.alt_ft) * 60.0 / window_s
        disagreement = abs(derived_fpm - reported_vr)
        if disagreement <= self._vr_disagreement_fpm:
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
                    "reported_vr_fpm": reported_vr,
                    "derived_fpm": round(derived_fpm, 1),
                    "disagreement_fpm": round(disagreement, 1),
                    "window_s": round(window_s, 2),
                },
                line_no=event.line_no,
            )
        ]
