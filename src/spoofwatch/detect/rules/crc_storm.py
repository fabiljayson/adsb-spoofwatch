"""CRC_STORM: too many CRC failures in a rolling time window."""

from __future__ import annotations

from collections import deque

from spoofwatch.config import RuleConfig
from spoofwatch.detect.base import Alert, Event, Rule
from spoofwatch.track.tracker import AircraftState

__all__ = ["CrcStormRule"]

_GLOBAL_ICAO = "------"


class CrcStormRule(Rule):
    rule_id = "CRC_STORM"
    severity = "high"

    def __init__(self, cfg: RuleConfig) -> None:
        self._failure_ratio = cfg.float_param("failure_ratio")
        self._window_s = cfg.float_param("window_s")
        self._min_frames = int(cfg.float_param("min_frames"))
        self._max_window_samples = 4096

    def observe(self, event: Event, state: AircraftState) -> list[Alert]:
        mem = state.rule_mem.setdefault(self.rule_id, {})
        window: deque[tuple[float, bool]] | None = mem.get("window")
        if window is None:
            window = deque(maxlen=self._max_window_samples)
            mem["window"] = window
        window.append((event.ts, event.crc_ok))
        cutoff = event.ts - self._window_s
        while window and window[0][0] < cutoff:
            window.popleft()
        total = len(window)
        if total < self._min_frames:
            return []
        failures = sum(1 for _, ok in window if not ok)
        ratio = failures / total
        if ratio <= self._failure_ratio:
            return []
        last_alert = float(mem.get("last_alert", -1e18))
        if event.ts - last_alert < self._window_s:
            return []
        mem["last_alert"] = event.ts
        return [
            Alert(
                ts=event.ts,
                icao=_GLOBAL_ICAO,
                rule=self.rule_id,
                severity=self.severity,
                score=0,
                evidence={
                    "crc_failure_ratio": round(ratio, 3),
                    "failures": float(failures),
                    "frames": float(total),
                    "window_s": self._window_s,
                },
                line_no=event.line_no,
            )
        ]
