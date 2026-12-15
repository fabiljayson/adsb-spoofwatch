"""Rich terminal output: severity words + symbols, no colour-only meaning."""

from __future__ import annotations

from rich.console import Console
from rich.table import Table
from rich.text import Text

from spoofwatch.detect.base import Alert
from spoofwatch.eval.harness import EvalResult

__all__ = [
    "SEVERITY_SYMBOLS",
    "alerts_table",
    "eval_table",
    "evidence_text",
    "format_time",
    "format_value",
    "plain_line",
    "severity_label",
]

SEVERITY_SYMBOLS: dict[str, str] = {"high": "▲", "medium": "●", "low": "○"}
SEVERITY_STYLES: dict[str, str] = {"high": "bold red", "medium": "yellow", "low": "cyan"}

#: The single most telling evidence value per rule for ``--plain`` lines.
PRIMARY_EVIDENCE: dict[str, str] = {
    "TELEPORT": "implied_kt",
    "VELOCITY_MISMATCH": "speed_delta_kt",
    "ALTITUDE_JUMP": "rate_fpm",
    "ICAO_DUPLICATE": "separation_nm",
    "OUT_OF_RANGE": "dist_nm",
    "GHOST_SPAWN": "dist_nm",
    "FLOOD": "msgs_per_s",
    "INVALID_ICAO": "reason",
    "CRC_STORM": "crc_failure_ratio",
}


def format_time(ts: float) -> str:
    """``HH:MM:SS`` from the start of the recording."""
    seconds = int(max(0.0, ts))
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def format_value(value: float | int | str) -> str:
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value == value and value not in (float("inf"), float("-inf")):
            return f"{value:g}"
        return str(value)
    return str(value)


def severity_label(severity: str) -> str:
    return f"{severity.upper()} {SEVERITY_SYMBOLS.get(severity, '?')}"


def severity_text(severity: str) -> Text:
    return Text(
        severity_label(severity),
        style=SEVERITY_STYLES.get(severity, ""),
        no_wrap=True,
    )


def evidence_text(alert: Alert, *, primary_only: bool = False) -> str:
    if primary_only:
        key = PRIMARY_EVIDENCE.get(alert.rule)
        if key is None or key not in alert.evidence:
            key = next(iter(sorted(alert.evidence)), None)
        if key is None:
            return ""
        return f"{key}={format_value(alert.evidence[key])}"
    return ", ".join(f"{k}={format_value(v)}" for k, v in alert.evidence.items())


def plain_line(alert: Alert) -> str:
    """One finding per line: ``ICAO RULE severity score=N key=value at HH:MM:SS``."""
    parts = [
        alert.icao,
        alert.rule,
        alert.severity,
        f"score={alert.score}",
    ]
    evidence = evidence_text(alert, primary_only=True)
    if evidence:
        parts.append(evidence)
    parts.append(f"at {format_time(alert.ts)}")
    return " ".join(parts)


def alerts_table(alerts: list[Alert]) -> Table:
    table = Table(title="SpoofWatch findings", show_lines=False, header_style="bold")
    table.add_column("Time", no_wrap=True)
    table.add_column("ICAO", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Score", justify="right")
    table.add_column("Evidence")
    for alert in alerts:
        table.add_row(
            format_time(alert.ts),
            alert.icao,
            alert.rule,
            severity_text(alert.severity),
            str(alert.score),
            evidence_text(alert),
        )
    return table


def _status_label(passed: bool) -> Text:
    return Text("PASS", style="bold green") if passed else Text("FAIL", style="bold red")


def eval_table(result: EvalResult) -> Table:
    table = Table(title="SpoofWatch evaluation", header_style="bold")
    table.add_column("Attack type", no_wrap=True)
    table.add_column("Labels", justify="right")
    table.add_column("Detected", justify="right")
    table.add_column("Recall", justify="right")
    table.add_column("Precision", justify="right")
    table.add_column("Target", justify="right")
    table.add_column("Verdict", no_wrap=True)
    for attack_type, metrics in result.per_type.items():
        if metrics.target is not None:
            ok = metrics.labels > 0 and metrics.recall >= metrics.target
            target_s = f"≥ {metrics.target:.2f}"
            verdict = _status_label(ok)
        else:
            target_s = "—"
            verdict = Text("—")
        table.add_row(
            attack_type,
            str(metrics.labels),
            str(metrics.detected),
            f"{metrics.recall:.3f}",
            f"{metrics.precision:.3f}",
            target_s,
            verdict,
        )
    fp_ok = result.clean_aircraft == 0 or result.fp_rate < 0.02
    table.add_row(
        "CLEAN (FP rate)",
        str(result.clean_aircraft),
        str(result.clean_aircraft - result.clean_aircraft_flagged),
        f"{result.fp_rate:.3f}",
        "—",
        "< 0.02",
        _status_label(fp_ok),
    )
    return table


def print_plain(console: Console, alerts: list[Alert]) -> None:
    for alert in alerts:
        console.print(plain_line(alert), soft_wrap=True, markup=False, highlight=False)
