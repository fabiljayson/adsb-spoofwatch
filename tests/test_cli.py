from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from spoofwatch import __version__
from spoofwatch.cli import app

runner = CliRunner()
REPO = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _config(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SPOOFWATCH_CONFIG", str(REPO / "spoofwatch.toml"))
    monkeypatch.setenv("NO_COLOR", "1")


def test_help_exits_zero() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ("decode", "simulate", "analyze", "evaluate"):
        assert command in result.stdout


def test_version_flag() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.stdout


def test_no_args_shows_help() -> None:
    result = runner.invoke(app, [])
    assert result.exit_code == 2  # usage error, per docs/Accessibility.md
    assert "Usage" in result.stdout


def test_decode_ident_frame() -> None:
    result = runner.invoke(app, ["decode", "8D4840D6202CC371C32CE0576098"])
    assert result.exit_code == 0
    assert "4840D6" in result.stdout
    assert "KLM1023" in result.stdout


def test_decode_json() -> None:
    result = runner.invoke(app, ["decode", "8D4840D6202CC371C32CE0576098", "--format", "json"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["icao"] == "4840D6"
    assert data["callsign"] == "KLM1023"


def test_decode_bad_hex_is_input_error() -> None:
    result = runner.invoke(app, ["decode", "8D4840D"])
    assert result.exit_code == 3


def test_analyze_missing_file_is_input_error(tmp_path: Path) -> None:
    result = runner.invoke(app, ["analyze", str(tmp_path / "nope.avr")])
    assert result.exit_code == 3


def test_analyze_bad_fail_on_is_usage_error(tmp_path: Path) -> None:
    result = runner.invoke(app, ["analyze", str(tmp_path / "x.avr"), "--fail-on", "loud"])
    assert result.exit_code == 2


def test_simulate_then_analyze_round_trip(tmp_path: Path) -> None:
    avr = tmp_path / "sim.avr"
    sim = runner.invoke(
        app,
        ["simulate", "--minutes", "5", "--aircraft", "8", "--seed", "7", "-o", str(avr)],
    )
    assert sim.exit_code == 0, sim.output
    assert avr.exists()
    assert avr.with_suffix(".labels.json").exists()

    # Refuses to overwrite without --force.
    again = runner.invoke(app, ["simulate", "--minutes", "1", "-o", str(avr)])
    assert again.exit_code == 2

    report = tmp_path / "report.html"
    alerts = tmp_path / "alerts.jsonl"
    result = runner.invoke(
        app,
        [
            "analyze",
            str(avr),
            "--report",
            str(report),
            "--jsonl",
            str(alerts),
            "--plain",
            "--fail-on",
            "high",
        ],
    )
    assert result.exit_code == 1, result.output  # injected attacks are high severity
    assert report.read_text(encoding="utf-8").lstrip().lower().startswith("<!doctype html")
    rules = {json.loads(line)["rule"] for line in alerts.read_text().splitlines()}
    assert "TELEPORT" in rules


def test_evaluate_json_single_run() -> None:
    result = runner.invoke(app, ["evaluate", "--runs", "1", "--minutes", "3", "--format", "json"])
    assert result.exit_code in (0, 1)
    data = json.loads(result.stdout)
    assert "recall" in data
    assert "TELEPORT" in data["per_type"]
