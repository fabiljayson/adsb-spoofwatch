"""FLOOD: one ICAO emits more than the allowed position messages per second."""

from __future__ import annotations

from spoofwatch.config import RuleConfig
from spoofwatch.detect.base import Alert, Event, Rule
from spoofwatch.track.tracker import AircraftState

__all__ = ["FloodRule"]


class FloodRule(Rule):
    rule_id = "FLOOD"
    severity = "high"

    def __init__(self, cfg: RuleConfig) -> None:
        self._max_rate = cfg.float_param("max_position_msgs_per_s")
        self._window_s = cfg.float_param("window_s")
        self._cooldown_s = 2.0

    def observe(self, event: Event, state: AircraftState) -> list[Alert]:
        decoded = event.decoded
        if decoded is None or decoded.kind != "position":
            return []
        cutoff = event.ts - self._window_s
        count = 0
        for t in reversed(state.msg_times):
            if t <= cutoff:
                break
            count += 1
        rate = count / self._window_s
        if rate <= self._max_rate:
            return []
        mem = state.rule_mem.setdefault(self.rule_id, {})
        last_alert = float(mem.get("last_alert", -1e18))
        if event.ts - last_alert < self._cooldown_s:
            return []
        mem["last_alert"] = event.ts
        return [
            Alert(
                ts=event.ts,
                icao=state.icao,
                rule=self.rule_id,
                severity=self.severity,
                score=0,
                evidence={
                    "msgs_per_s": round(rate, 1),
                    "count": count,
                    "window_s": self._window_s,
                },
                line_no=event.line_no,
            )
        ]
