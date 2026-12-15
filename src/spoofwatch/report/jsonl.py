"""JSON Lines alert output (one object per alert, fields per docs/Architecture.md)."""

from __future__ import annotations

import json

from spoofwatch.detect.base import Alert

__all__ = ["alert_record", "to_jsonl"]


def alert_record(alert: Alert, *, input_sha256: str, config_sha256: str) -> dict[str, object]:
    """Build the JSONL object for one alert, field order as documented."""
    return {
        "ts": round(alert.ts, 3),
        "icao": alert.icao,
        "rule": alert.rule,
        "severity": alert.severity,
        "score": alert.score,
        "evidence": dict(alert.evidence),
        "input_sha256": input_sha256,
        "line_no": alert.line_no,
        "rule_version": alert.rule_version,
        "config_sha256": config_sha256,
    }


def to_jsonl(
    alerts: list[Alert],
    *,
    input_sha256: str,
    config_sha256: str,
) -> str:
    """Serialise alerts as JSON Lines (trailing newline when non-empty)."""
    lines = [
        json.dumps(
            alert_record(alert, input_sha256=input_sha256, config_sha256=config_sha256),
            ensure_ascii=True,
            sort_keys=False,
            separators=(",", ":"),
        )
        for alert in alerts
    ]
    return "\n".join(lines) + ("\n" if lines else "")
