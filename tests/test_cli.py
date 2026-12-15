from __future__ import annotations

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


def test_decode_stub() -> None:
    result = runner.invoke(app, ["decode", "8D4840D6202CC371C32CE0576098"])
    assert result.exit_code == 0
    assert "not implemented yet" in result.stdout


def test_analyze_stub() -> None:
    result = runner.invoke(app, ["analyze", "input.avr"])
    assert result.exit_code == 0
    assert "not implemented yet" in result.stdout
