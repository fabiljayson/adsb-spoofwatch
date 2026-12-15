from __future__ import annotations

from pathlib import Path

import pytest

from spoofwatch.config import ConfigError, Receiver, load_config, parse_receiver

REPO_CONFIG = Path(__file__).resolve().parents[1] / "spoofwatch.toml"


def test_load_repo_config() -> None:
    cfg = load_config(REPO_CONFIG)
    assert cfg.receiver.lat == pytest.approx(3.7226)
    assert cfg.receiver.lon == pytest.approx(11.5533)
    assert len(cfg.rules) == 9
    assert cfg.rule("TELEPORT").float_param("implied_speed_kt") == 1000.0
    assert cfg.rule("CRC_STORM").float_param("failure_ratio") == pytest.approx(0.30)
    assert len(cfg.sha256) == 64


def test_missing_config_raises(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="config file not found"):
        load_config(tmp_path / "nope.toml")


def test_invalid_toml_raises(tmp_path: Path) -> None:
    bad = tmp_path / "spoofwatch.toml"
    bad.write_text("not = valid = toml", encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid TOML"):
        load_config(bad)


def test_receiver_range_validation() -> None:
    with pytest.raises(ConfigError, match="latitude"):
        Receiver(lat=91.0, lon=0.0)
    with pytest.raises(ConfigError, match="longitude"):
        Receiver(lat=0.0, lon=181.0)


def test_parse_receiver_accepts_valid() -> None:
    r = parse_receiver("3.7226, 11.5533")
    assert r.lat == pytest.approx(3.7226)
    assert r.lon == pytest.approx(11.5533)


@pytest.mark.parametrize("text", ["", "1", "1,2,3", "abc,def"])
def test_parse_receiver_rejects_garbage(text: str) -> None:
    with pytest.raises(ConfigError):
        parse_receiver(text)


def test_missing_receiver_table(tmp_path: Path) -> None:
    cfg = tmp_path / "spoofwatch.toml"
    cfg.write_text("[limits]\nmax_file_mb = 1\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="receiver"):
        load_config(cfg)


def test_env_receiver_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SPOOFWATCH_RECEIVER", "10.0,20.0")
    cfg = load_config(REPO_CONFIG)
    assert cfg.receiver == Receiver(lat=10.0, lon=20.0)


def test_unknown_rule_lookup_raises() -> None:
    cfg = load_config(REPO_CONFIG)
    with pytest.raises(ConfigError, match="unknown rule"):
        cfg.rule("NOPE")
