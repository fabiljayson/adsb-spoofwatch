"""Security hardening tests (docs/security.md).

Covers: input fuzzing, XSS escaping in the HTML report, resource limits,
output path refusal, and the documented slow-ghost detection gap.
"""

from __future__ import annotations

import io
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from typer.testing import CliRunner

from spoofwatch.cli import app
from spoofwatch.config import Receiver, load_config
from spoofwatch.detect.base import Alert
from spoofwatch.detect.pipeline import AircraftSummary, AnalysisResult, Detector
from spoofwatch.io.reader import FrameReader, RawFrame
from spoofwatch.report.html import render_html
from spoofwatch.sim.encoder import encode_position
from spoofwatch.track.tracker import Tracker

runner = CliRunner()
REPO_CONFIG = "spoofwatch.toml"


# ── Fuzzing: hostile input never raises ───────────────────────


@given(st.binary())
def test_reader_never_raises_on_arbitrary_bytes(payload: bytes) -> None:
    reader = FrameReader(io.BytesIO(payload), close_stream=False, max_file_mb=1)
    for _ in reader:
        pass  # consume; stats may count anything, must not raise


def test_reader_1mb_single_line_rejected() -> None:
    payload = b"A" * (1024 * 1024) + b"\n"
    reader = FrameReader(
        io.BytesIO(payload), close_stream=False, max_line_chars=128, max_file_mb=64
    )
    frames = list(reader)
    assert frames == []
    assert reader.stats.malformed == 1


# ── XSS: attacker-controlled strings are escaped ──────────────


def _evil_result() -> AnalysisResult:
    alert = Alert(
        ts=1.0,
        icao="<img src=x onerror=alert(1)>",
        rule="TELEPORT",
        severity="high",
        score=50,
        evidence={"note": "<script>alert(1)</script>", "icao": "<svg onload=alert(2)>"},
    )
    return AnalysisResult(
        alerts=[alert],
        aircraft=[
            AircraftSummary(
                icao=alert.icao,
                callsign="<script>alert(3)</script>",
                fixes=1,
                first_seen=0.0,
                last_seen=1.0,
                max_alt_ft=None,
                score=50,
                rules=("TELEPORT",),
                track=((1.0, 2.0),),
            )
        ],
        stats={},
        input_name="evil<input>.avr",
        input_sha256="x",
        config_sha256="y",
        receiver=None,
        duration_s=1.0,
    )


def test_html_report_escapes_xss() -> None:
    html = render_html(_evil_result())
    assert "<script>alert(1)</script>" not in html
    assert "<script>alert(3)</script>" not in html
    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;script&gt;" in html or "&lt;img" in html


def test_callsign_charset_blocks_html() -> None:
    # The ADS-B 6-bit charset can only produce '#', never '<' or '>'.
    from spoofwatch.decoder.adsb import decode_frame
    from spoofwatch.sim.encoder import encode_ident

    decoded = decode_frame(encode_ident(0x40621D, "AB1 "))
    assert decoded.callsign is not None
    assert all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 #" for c in decoded.callsign)


# ── Resource bounds ───────────────────────────────────────────


def test_lru_cap_bounds_aircraft_memory() -> None:
    cfg = load_config(REPO_CONFIG)
    from dataclasses import replace

    cfg = replace(cfg, limits={**cfg.limits, "max_aircraft": 200})
    tracker = Tracker(cfg, Receiver(lat=3.7, lon=11.5))
    for i in range(5000):
        icao = 0x34000 + (i % 0x3FF)
        frame = encode_position(icao, 4.0 + (i % 50) * 0.01, 11.0, bool(i % 2), 30000)
        decoded = __import__("spoofwatch.decoder.adsb", fromlist=["decode_frame"]).decode_frame(
            frame, ts=float(i) * 0.5
        )
        tracker.update(decoded)
    assert len(tracker) <= 200
    assert tracker.evictions > 0


def test_decode_cache_is_bounded() -> None:
    cfg = load_config(REPO_CONFIG)
    detector = Detector(cfg, Receiver(lat=3.7, lon=11.5))
    detector._CACHE_LIMIT = 8
    for i in range(20):
        detector.process(RawFrame(ts=float(i), data=bytes([i]) * 14, line_no=i))
    # Cache never exceeds the limit by more than one clear cycle.
    assert len(detector._decode_cache) <= 8


# ── Path refusal ──────────────────────────────────────────────


def test_report_path_refuses_directory(tmp_path: Path) -> None:
    avr = tmp_path / "x.avr"
    avr.write_text("*8D4840D6202CC371C32CE0576098;\n")
    result = runner.invoke(
        app,
        [
            "analyze",
            str(avr),
            "--receiver",
            "3.7226,11.5533",
            "--report",
            str(tmp_path),
            "--force",
        ],
    )
    assert result.exit_code == 3


def test_existing_output_not_overwritten(tmp_path: Path) -> None:
    avr = tmp_path / "x.avr"
    avr.write_text("*8D4840D6202CC371C32CE0576098;\n")
    report = tmp_path / "r.html"
    report.write_text("sentinel")
    result = runner.invoke(
        app,
        [
            "analyze",
            str(avr),
            "--receiver",
            "3.7226,11.5533",
            "--report",
            str(report),
        ],
    )
    assert result.exit_code == 3
    assert report.read_text() == "sentinel"


def test_symlink_outside_cwd_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    outside = tmp_path / "outside.html"
    link = Path.cwd() / "link-report.html"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("symlinks unavailable")
    try:
        avr = tmp_path / "x.avr"
        avr.write_text("*8D4840D6202CC371C32CE0576098;\n")
        result = runner.invoke(
            app,
            [
                "analyze",
                str(avr),
                "--receiver",
                "3.7226,11.5533",
                "--report",
                str(link),
            ],
        )
        assert result.exit_code == 3
        assert "symlink" in result.stderr.lower() or "refus" in result.stderr.lower()
    finally:
        link.unlink(missing_ok=True)


def test_max_file_mb_env_rejects_bad_value(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SPOOFWATCH_MAX_FILE_MB", "not-a-number")
    result = runner.invoke(app, ["analyze", "-"])
    assert result.exit_code == 2


# ── Slow-ghost evasion (documents the known gap) ──────────────


def test_slow_ghost_gap_is_documented() -> None:
    """A ghost that appears far away and drifts in slowly triggers no rule.

    docs/security.md lists this as a known limitation: physically consistent
    tracks are indistinguishable from real traffic without RF metadata.
    This test pins the behaviour so the gap stays visible.
    """
    cfg = load_config(REPO_CONFIG)
    receiver = cfg.receiver
    from spoofwatch.detect.pipeline import detect_frames
    from spoofwatch.sim.encoder import encode_ident, encode_position, encode_velocity
    from spoofwatch.sim.traffic import Aircraft, SimFrame

    # Ghost starts ~150 NM out (outside GHOST_SPAWN radius) at FL100 exactly
    # boundary-safe altitude and flies a smooth 300 kt track toward the
    # receiver — every individual frame is plausible.
    ghost = Aircraft(
        icao=0x0343FD,
        callsign="SLOW1",
        start_lat=5.5,
        start_lon=11.55,
        bearing=180.0,
        speed_kt=300.0,
        alt_ft=10000,
        start_ts=0.0,
    )
    frames = []
    for i in range(120):
        t = i * 0.5
        lat, lon = ghost.position_at(t)
        frames.append(
            SimFrame(
                ts=t,
                icao=ghost.icao,
                data=encode_position(ghost.icao, lat, lon, bool(i % 2), ghost.alt_ft),
                seq=i,
            )
        )
    for i in range(60):
        t = i + 0.25
        lat, lon = ghost.position_at(t)
        frames.append(
            SimFrame(
                ts=t,
                icao=ghost.icao,
                data=encode_velocity(ghost.icao, ghost.speed_kt, ghost.track_at(t), 0),
                seq=1000 + i,
            )
        )
    frames.append(
        SimFrame(ts=0.0, icao=ghost.icao, data=encode_ident(ghost.icao, "SLOW1"), seq=2000)
    )
    raw = [RawFrame(ts=f.ts, data=f.data, line_no=i + 1) for i, f in enumerate(frames)]
    alerts, _ = detect_frames(raw, cfg, receiver)
    ghost_alerts = [a for a in alerts if a.icao == "0343FD"]
    # Documented gap: no rule fires on a smooth in-range track.
    assert ghost_alerts == []
