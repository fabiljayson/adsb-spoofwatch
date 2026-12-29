"""Detector pipeline tests: CRC path, rule dispatch, suppression, scoring."""

from __future__ import annotations

from spoofwatch.config import Receiver, SpoofwatchConfig, load_config
from spoofwatch.detect.pipeline import Detector, analyze_frames, severity_at_least
from spoofwatch.io.reader import FrameReader, RawFrame
from spoofwatch.report.jsonl import alert_record, to_jsonl
from spoofwatch.sim.encoder import encode_ident, encode_position

REPO_CONFIG = "spoofwatch.toml"
RECEIVER = Receiver(lat=3.7226, lon=11.5533)


def _config() -> SpoofwatchConfig:
    return load_config(REPO_CONFIG)


def _raw(data: bytes, ts: float, line_no: int = 1) -> RawFrame:
    return RawFrame(ts=ts, data=data, line_no=line_no)


def _frames_bytes(*args: tuple[bytes, float]) -> list[RawFrame]:
    return [_raw(data, ts, i + 1) for i, (data, ts) in enumerate(args)]


ICAO = 0x40621D


def test_crc_failure_counts_and_skips_decode() -> None:
    detector = Detector(_config(), RECEIVER)
    good = encode_position(ICAO, 52.0, 4.0, False, 30000)
    bad = bytearray(good)
    bad[5] ^= 0x01
    detector.process(_raw(bytes(bad), 0.0))
    assert detector.crc_failures == 1
    assert detector.tracker.get("40621D") is None
    detector.process(_raw(good, 0.5))
    assert detector.tracker.get("40621D") is not None


def test_non_adsb_frames_ignored() -> None:
    detector = Detector(_config(), RECEIVER)
    detector.process(_raw(b"\x00" * 14, 0.0))  # DF=0
    detector.process(_raw(b"\x10" * 7, 0.0))  # wrong length
    assert detector.ignored == 2
    assert detector.frames_seen == 2


def test_ident_flows_to_callsign() -> None:
    detector = Detector(_config(), RECEIVER)
    detector.process(_raw(encode_ident(ICAO, "BAW123"), 0.0))
    state = detector.tracker.get("40621D")
    assert state is not None and state.callsign == "BAW123"


def test_clean_traffic_produces_no_alerts() -> None:
    """A short clean even/odd stream stays silent."""
    detector = Detector(_config(), RECEIVER)
    lat, lon = 5.5, 13.5  # ~150 NM from FKYS: in range, not a ghost spawn
    t = 0.0
    for i in range(40):
        odd = bool(i % 2)
        detector.process(
            _raw(encode_position(ICAO, lat, lon, odd, 30000 + (i // 10) * 25), t + i * 0.5)
        )
    alerts = detector.finalize()
    assert alerts == []


def test_synthetic_time_disables_time_rules() -> None:
    detector = Detector(_config(), RECEIVER)
    detector.set_synthetic_time()
    rule_ids = {r.rule_id for r in detector.rules}
    assert "TELEPORT" not in rule_ids
    assert "CRC_STORM" not in rule_ids
    # Non-time rules survive.
    assert "INVALID_ICAO" in rule_ids


def test_analyze_frames_end_to_end(tmp_path=None) -> None:
    import io

    lines = []
    for i in range(10):
        lines.append(
            f"@{round((i * 0.5) * 12_000_000):012X}"
            f"{encode_position(ICAO, 3.9, 11.6, bool(i % 2), 30000).hex().upper()};\n"
        )
    stream = io.BytesIO("".join(lines).encode())
    reader = FrameReader(stream, close_stream=False)
    result = analyze_frames(reader, _config(), RECEIVER, input_name="mem.avr")
    assert result.stats["frames"] == 10
    assert result.input_sha256 == reader.stats.input_sha256
    assert result.aircraft
    first = result.aircraft[0]
    assert first.icao == "40621D"
    assert first.fixes >= 1


def test_severity_at_least() -> None:
    assert severity_at_least("high", "medium")
    assert not severity_at_least("low", "medium")
    assert not severity_at_least("high", "none")
    assert severity_at_least("low", "none") is False


def test_alert_record_and_jsonl() -> None:
    from spoofwatch.detect.base import Alert

    alert = Alert(
        ts=1.23456,
        icao="4840D6",
        rule="TELEPORT",
        severity="high",
        score=92,
        evidence={"implied_kt": 4210.4},
        line_no=7,
    )
    record = alert_record(alert, input_sha256="abc", config_sha256="def")
    assert record["ts"] == 1.235
    assert record["input_sha256"] == "abc"
    assert record["config_sha256"] == "def"
    text = to_jsonl([alert], input_sha256="abc", config_sha256="def")
    assert text.endswith("\n")
    assert to_jsonl([], input_sha256="a", config_sha256="b") == ""


def test_decode_cache_reuses_frames() -> None:
    detector = Detector(_config(), RECEIVER)
    frame = encode_ident(ICAO, "BAW123")
    detector.process(_raw(frame, 0.0))
    detector.process(_raw(frame, 0.5))
    assert len(detector._decode_cache) == 1
