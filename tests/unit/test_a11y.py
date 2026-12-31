"""Accessibility tests per docs/Accessibility.md.

Covers the palette contrast ratios (WCAG 2.2 AA), HTML report structure,
CLI colour suppression and the --plain output snapshot.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from spoofwatch.cli import app
from spoofwatch.detect.base import Alert
from spoofwatch.detect.pipeline import (
    AircraftSummary,
    AnalysisResult,
)
from spoofwatch.report.html import render_html

runner = CliRunner()
REPO_CONFIG = "spoofwatch.toml"
FIXTURE_AVR = Path("tests/fixtures/plain_teleport.avr")
FIXTURE_PLAIN = Path("tests/fixtures/plain_teleport.txt")
TEMPLATE = Path(__file__).resolve().parents[2] / "src/spoofwatch/report/templates/report.html.j2"


# ── WCAG contrast ─────────────────────────────────────────────


def _lum(hex_color: str) -> float:
    c = [int(hex_color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    c = [x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def _ratio(fg: str, bg: str) -> float:
    la, lb = _lum(fg), _lum(bg)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


def _palette() -> dict[str, dict[str, str]]:
    """Parse the :root and dark-scheme custom properties from the template."""
    css = TEMPLATE.read_text()
    root_block = css.split(":root {", 1)[1].split("}", 1)[0]
    dark_marker = "@media (prefers-color-scheme: dark)"
    dark_section = css.split(dark_marker, 1)[1]
    dark_block = dark_section.split(":root {", 1)[1].split("}", 1)[0]

    def parse(block: str) -> dict[str, str]:
        return dict(re.findall(r"(--[\w-]+):\s*(#[0-9a-fA-F]{6})", block))

    light = parse(root_block)
    dark = {**light, **parse(dark_block)}
    return {"light": light, "dark": dark}


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_text_contrast_aa(scheme: str) -> None:
    pal = _palette()[scheme]
    surfaces = [pal["--surface"], pal["--card"], pal["--surface-muted"]]
    # Body text and accent text must hit 4.5:1 on every surface.
    for fg_key in ("--text", "--accent-text"):
        for bg in surfaces:
            assert _ratio(pal[fg_key], bg) >= 4.5, f"{scheme} {fg_key} on {bg}"
    # Severity badge pairs.
    badge_pairs = [
        ("#ffffff", pal["--danger"]),  # sev-high
        ("#ffffff", pal["--warning"]),  # sev-medium
        ("#ffffff", pal["--primary-strong"]),  # sev-low
    ]
    for fg, bg in badge_pairs:
        assert _ratio(fg, bg) >= 4.5, f"{scheme} badge {fg} on {bg}"


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_graphics_contrast_aa(scheme: str) -> None:
    """Non-text UI: tracks, flags, focus ring, receiver marker need 3:1."""
    pal = _palette()[scheme]
    surfaces = [pal["--surface"], pal["--card"]]
    for key in ("--track", "--flag", "--ok", "--border"):
        for bg in surfaces:
            assert _ratio(pal[key], bg) >= 3.0, f"{scheme} {key} on {bg}"
    # Flag colour is also used for SVG track labels (11px text): needs 4.5:1.
    for bg in surfaces:
        assert _ratio(pal["--flag"], bg) >= 4.5, f"{scheme} --flag text on {bg}"


# ── HTML report structure ─────────────────────────────────────


def _result() -> AnalysisResult:
    alert = Alert(
        ts=1.0,
        icao="0340A1",
        rule="TELEPORT",
        severity="high",
        score=92,
        evidence={"implied_kt": 4210},
    )
    return AnalysisResult(
        alerts=[alert],
        aircraft=[
            AircraftSummary(
                icao="0340A1",
                callsign="SWA123",
                fixes=10,
                first_seen=0.0,
                last_seen=60.0,
                max_alt_ft=33000,
                score=92,
                rules=("TELEPORT",),
                track=((3.7, 11.5), (4.0, 12.0)),
            )
        ],
        stats={},
        input_name="demo.avr",
        input_sha256="x" * 64,
        config_sha256="y" * 64,
        receiver=None,
        duration_s=60.0,
    )


def test_html_landmarks_and_semantics() -> None:
    html = render_html(_result())
    assert '<html lang="en">' in html
    assert "<main" in html and "</main>" in html
    assert "<nav" in html and 'aria-label="Report sections"' in html
    assert 'class="skip-link" href="#findings"' in html
    assert "<h1" in html and html.count("<h1") == 1
    for heading in ("Summary", "Findings", "Aircraft", "Map", "Method"):
        assert f">{heading}<" in html or f">{heading} " in html or heading in html


def test_html_findings_table_accessible() -> None:
    html = render_html(_result())
    assert "<caption>" in html
    assert 'scope="col"' in html
    assert 'aria-sort="ascending"' in html
    assert 'aria-label="Findings table, scrolls horizontally"' in html
    assert 'tabindex="0"' in html


def test_html_map_text_alternative_and_tracks() -> None:
    html = render_html(_result())
    assert 'role="img"' in html and "aria-labelledby" in html
    assert '<desc id="map-desc">' in html
    assert 'tabindex="0"' in html and "aria-label=" in html
    assert "stroke-dasharray" in html  # flagged tracks are dashed, not colour-only
    assert "prefers-reduced-motion" in html
    assert ":focus-visible" in html


# ── CLI colour behaviour ──────────────────────────────────────


def test_no_color_env_strips_ansi() -> None:
    result = runner.invoke(
        app,
        ["analyze", str(FIXTURE_AVR), "--plain"],
        env={"NO_COLOR": "1"},
    )
    assert result.exit_code == 0, result.stderr or result.stdout
    assert "\x1b[" not in result.stdout
    assert "\x1b[" not in result.stderr


def test_non_tty_has_no_ansi() -> None:
    # CliRunner captures piped output: colour must be off automatically.
    result = runner.invoke(app, ["analyze", str(FIXTURE_AVR)])
    assert result.exit_code == 0, result.stderr or result.stdout
    assert "\x1b[" not in result.stdout


def test_plain_output_has_no_box_drawing() -> None:
    result = runner.invoke(app, ["analyze", str(FIXTURE_AVR), "--plain", "--no-color"])
    assert result.exit_code == 0, result.stderr or result.stdout
    for ch in "│─┌┐└┘├┤┬┴┼▲●○":
        assert ch not in result.stdout


# ── --plain snapshot ──────────────────────────────────────────


def test_plain_snapshot() -> None:
    result = runner.invoke(app, ["analyze", str(FIXTURE_AVR), "--plain", "--no-color"])
    assert result.exit_code == 0, result.stderr or result.stdout
    expected = FIXTURE_PLAIN.read_text()
    assert result.stdout == expected
