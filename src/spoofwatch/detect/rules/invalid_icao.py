"""INVALID_ICAO: reserved or unallocated ICAO 24-bit address."""

from __future__ import annotations

from spoofwatch.config import RuleConfig
from spoofwatch.decoder.icao_blocks import is_allocated
from spoofwatch.detect.base import Alert, Event, Rule, Severity
from spoofwatch.track.tracker import AircraftState

__all__ = ["InvalidIcaoRule"]


class InvalidIcaoRule(Rule):
    rule_id = "INVALID_ICAO"
    severity = "medium"

    def __init__(self, cfg: RuleConfig) -> None:
        blocked = cfg.params.get("blocked", ["000000", "FFFFFF"])
        if isinstance(blocked, list):
            self._blocked = {str(item).upper() for item in blocked}
        else:
            self._blocked = {"000000", "FFFFFF"}
        check_allocation = cfg.params.get("check_allocation", True)
        self._check_allocation = check_allocation if isinstance(check_allocation, bool) else True

    def observe(self, event: Event, state: AircraftState) -> list[Alert]:
        if event.decoded is None:
            return []
        icao = state.icao
        mem = state.rule_mem.setdefault(self.rule_id, {})
        if mem.get("alerted"):
            return []
        if icao in self._blocked:
            reason = "blocked"
            severity: Severity = "high"
        elif self._check_allocation and not is_allocated(icao):
            reason = "unallocated"
            severity = self.severity
        else:
            return []
        mem["alerted"] = True
        return [
            Alert(
                ts=event.ts,
                icao=icao,
                rule=self.rule_id,
                severity=severity,
                score=0,
                evidence={"reason": reason, "icao": icao},
                line_no=event.line_no,
            )
        ]
