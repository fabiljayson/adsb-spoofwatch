"""Report tests: table helpers, JSONL and the HTML report renderer."""

from __future__ import annotations

from spoofwatch.config import Receiver
from spoofwatch.detect.base import Alert
from spoofwatch.detect.pipeline import AircraftSummary, AnalysisResult
from spoofwatch.report.html import render_html, template_environment
from spoofwatch.report.table import (
    alerts_table,
    evidence_text,
    format_time,
    format_value,
    plain_line,
    severity_label,
)


def _alert(**over: object) -> Alert:
    base = {
        "ts": 3725.0,
        "icao": "4840D6",
        "rule": "TELEPORT",
        "severity": "high",
        "score": 92,
        "evidence": {"implied_kt": 4210.4, "dist_nm": 120.5},
        "line_no": 42,
    }
    base.update(over)
    return Alert(**base)  # type: ignore[arg-type]


def test_format_time() -> None:
    assert format_time(0) == "00:00:00"
    assert format_time(3661) == "01:01:01"
    assert format_time(-5) == "00:00:00"


def test_format_value() -> None:
    assert format_value(3) == "3"
    assert format_value(2.5) == "2.5"
    assert format_value(float("nan")) == "nan"
    assert format_value("x") == "x"


def test_severity_label_has_word_and_symbol() -> None:
    assert severity_label("high") == "HIGH ▲"
    assert severity_label("medium") == "MEDIUM ●"
    assert severity_label("low") == "LOW ○"
    assert severity_label("weird") == "WEIRD ?"


def test_evidence_text_primary_and_full() -> None:
    alert = _alert()
    assert "implied_kt=4210.4" in evidence_text(alert, primary_only=True)
    assert "dist_nm=120.5" in evidence_text(alert)
    # Unknown rule falls back to first sorted key.
    other = _alert(rule="UNKNOWN", evidence={"b": 1, "a": 2})
    assert evidence_text(other, primary_only=True) == "a=2"
    empty = _alert(evidence={})
    assert evidence_text(empty, primary_only=True) == ""


def test_plain_line_format() -> None:
    line = plain_line(_alert())
    assert line.startswith("4840D6 TELEPORT high score=92")
    assert "implied_kt=4210.4" in line
    assert line.endswith("at 01:02:05")


def test_alerts_table_and_eval_table_render() -> None:
    from rich.console import Console

    console = Console(record=True, width=120)
    console.print(alerts_table([_alert()]))
    out = console.export_text()
    assert "TELEPORT" in out and "HIGH ▲" in out


def _result(alerts: list[Alert] | None = None) -> AnalysisResult:
    alert_list = alerts if alerts is not None else [_alert()]
    return AnalysisResult(
        alerts=alert_list,
        aircraft=[
            AircraftSummary(
                icao="4840D6",
                callsign="BAW123",
                fixes=42,
                first_seen=0.0,
                last_seen=100.0,
                max_alt_ft=35000,
                score=92,
                rules=("TELEPORT",),
                track=((52.0, 4.0), (52.5, 4.5)),
            ),
            AircraftSummary(
                icao="40621D",
                callsign=None,
                fixes=10,
                first_seen=0.0,
                last_seen=50.0,
                max_alt_ft=None,
                score=0,
                rules=(),
                track=(),
            ),
        ],
        stats={"frames": 100, "crc_failures": 3, "malformed": 1},
        input_name="/tmp/secret-dir/flight.avr",
        input_sha256="deadbeef",
        config_sha256="cafebabe",
        receiver=Receiver(lat=3.7226, lon=11.5533),
        duration_s=100.0,
        rule_versions={"TELEPORT": "1.0"},
    )


def test_render_html_structure_and_csp() -> None:
    html = render_html(_result())
    assert "Content-Security-Policy" in html
    assert "default-src &#39;none&#39;" in html or "default-src 'none'" in html
    assert "<h1" in html
    assert "findings-table" in html
    assert "aria-sort" in html
    assert 'role="img"' in html
    assert "tabindex" in html
    assert "skip" in html.lower()
    # Basename only: the directory must not leak into the report.
    assert "secret-dir" not in html
    assert "flight.avr" in html


def test_render_html_escapes_attacker_controlled_fields() -> None:
    evil = _alert(
        icao="<img src=x onerror=alert(1)>",
        evidence={"note": "<script>alert(1)</script>"},
    )
    html = render_html(_result([evil]))
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html or "&lt;img" in html


def test_render_html_empty_result() -> None:
    result = _result([])
    result.aircraft = []
    html = render_html(result)
    assert "No findings" in html or "findings-table" in html


def test_template_environment_autoescapes() -> None:
    env = template_environment()
    assert env.autoescape is True or env.autoescape is not False
