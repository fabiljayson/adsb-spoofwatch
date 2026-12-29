from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from spoofwatch import __version__
from spoofwatch.cli import app

runner = CliRunner()


def test_help_exits_zero() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "decode" in result.stdout
    assert "simulate" in result.stdout
    assert "analyze" in result.stdout
    assert "evaluate" in result.stdout


def test_version_flag() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.stdout


def test_no_args_shows_help() -> None:
    result = runner.invoke(app, [])
    assert result.exit_code == 2  # usage error, per docs/Accessibility.md
    assert "Usage" in result.stdout


def test_decode_prints_ident_fields() -> None:
    result = runner.invoke(app, ["decode", "8D4840D6202CC371C32CE0576098"])
    assert result.exit_code == 0
    assert "icao: 4840D6" in result.stdout
    assert "callsign: KLM1023" in result.stdout


def test_decode_json_format() -> None:
    result = runner.invoke(app, ["decode", "8D40621D58C382D690C8AC2863A7", "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["icao"] == "40621D"
    assert payload["alt_ft"] == 38000
    assert payload["cpr_odd"] is False


@pytest.mark.parametrize("frame", ["zz", "8D48", "8D4840D6202CC371C32CE057609"])
def test_decode_rejects_bad_input(frame: str) -> None:
    result = runner.invoke(app, ["decode", frame])
    assert result.exit_code == 2


def test_simulate_analyze_evaluate_end_to_end(tmp_path: Path) -> None:
    avr = tmp_path / "flight.avr"
    sim = runner.invoke(
        app,
        [
            "simulate",
            "--minutes",
            "2",
            "--aircraft",
            "8",
            "--attacks",
            "all",
            "--seed",
            "42",
            "-o",
            str(avr),
        ],
    )
    assert sim.exit_code == 0, sim.output
    assert avr.is_file()
    labels = avr.with_suffix(".labels.json")
    assert labels.is_file()
    assert len(json.loads(labels.read_text())["attacks"]) == 6

    # Deterministic output: regenerating the same seed gives identical bytes.
    first = avr.read_bytes()
    avr2 = tmp_path / "again.avr"
    sim2 = runner.invoke(
        app,
        [
            "simulate",
            "--minutes",
            "2",
            "--aircraft",
            "8",
            "--attacks",
            "all",
            "--seed",
            "42",
            "-o",
            str(avr2),
        ],
    )
    assert sim2.exit_code == 0
    assert avr2.read_bytes() == first

    report = tmp_path / "report.html"
    jsonl = tmp_path / "alerts.jsonl"
    an = runner.invoke(
        app,
        [
            "analyze",
            str(avr),
            "--receiver",
            "3.7226,11.5533",
            "--report",
            str(report),
            "--jsonl",
            str(jsonl),
            "--plain",
        ],
    )
    assert an.exit_code == 0, an.output
    assert report.is_file()
    assert jsonl.is_file()
    html = report.read_text()
    assert "Content-Security-Policy" in html
    assert "default-src &#39;none&#39;" in html
    assert flight_name_is_basename(html)
    assert "\x1b[" not in an.stdout
    lines = [line for line in an.stdout.splitlines() if line.strip()]
    assert lines
    record = json.loads(jsonl.read_text().splitlines()[0])
    assert set(record) == {
        "ts",
        "icao",
        "rule",
        "severity",
        "score",
        "evidence",
        "input_sha256",
        "line_no",
        "rule_version",
        "config_sha256",
    }

    # Existing report is refused without --force and allowed with it.
    refused = runner.invoke(
        app, ["analyze", str(avr), "--receiver", "3.7226,11.5533", "--report", str(report)]
    )
    assert refused.exit_code == 3
    forced = runner.invoke(
        app,
        [
            "analyze",
            str(avr),
            "--receiver",
            "3.7226,11.5533",
            "--report",
            str(report),
            "--force",
        ],
    )
    assert forced.exit_code == 0

    # --fail-on returns 1 when findings reach the threshold.
    failing = runner.invoke(
        app,
        ["analyze", str(avr), "--receiver", "3.7226,11.5533", "--fail-on", "high", "--plain"],
    )
    assert failing.exit_code == 1

    ev = runner.invoke(
        app,
        [
            "evaluate",
            "--seed",
            "42",
            "--runs",
            "1",
            "--minutes",
            "2",
            "--aircraft",
            "8",
            "--format",
            "json",
        ],
    )
    assert ev.exit_code == 0, ev.output
    payload = json.loads(ev.stdout)
    assert payload["runs"] == 1
    assert "TELEPORT" in payload["per_type"]
    assert payload["passed"] is True


def flight_name_is_basename(html: str) -> bool:
    # Only the basename appears; the temporary directory path is not echoed.
    return "<title>SpoofWatch report — flight.avr</title>" in html and "tmp" not in html


def test_analyze_missing_input_exits_3(tmp_path: Path) -> None:
    result = runner.invoke(app, ["analyze", str(tmp_path / "absent.avr")])
    assert result.exit_code == 3
    assert "not found" in result.stderr


def test_analyze_invalid_receiver_is_usage_error(tmp_path: Path) -> None:
    avr = tmp_path / "tiny.avr"
    avr.write_text("*8D4840D6202CC371C32CE0576098;\n")
    result = runner.invoke(app, ["analyze", str(avr), "--receiver", "999,0"])
    assert result.exit_code == 2


def test_ui_help() -> None:
    result = runner.invoke(app, ["ui", "--help"])
    assert result.exit_code == 0
    # typer's rich help may inject ANSI styling inside option names on
    # colour-capable CI runners; compare against the stripped text.
    plain = re.sub(r"\x1b\[[0-9;]*m", "", result.stdout)
    assert "--source" in plain
    assert "--port" in plain


def test_ui_rejects_bad_source() -> None:
    result = runner.invoke(app, ["ui", "--source", "bogus"])
    assert result.exit_code == 2
