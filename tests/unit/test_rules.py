"""Unit tests for the nine detection rules: >=1 positive and >=1 negative each."""

from __future__ import annotations

from typing import Any

from spoofwatch.config import Receiver, RuleConfig
from spoofwatch.decoder.adsb import Decoded
from spoofwatch.detect.base import Event
from spoofwatch.detect.rules import RULE_IDS, build_rules
from spoofwatch.track.tracker import AircraftState, Fix, VelFix

RECEIVER = Receiver(lat=3.7226, lon=11.5533)


def _cfg(name: str, **params: Any) -> RuleConfig:
    defaults: dict[str, dict[str, Any]] = {
        "TELEPORT": {"implied_speed_kt": 1000.0, "min_consecutive": 2},
        "VELOCITY_MISMATCH": {
            "speed_delta_kt": 150.0,
            "track_delta_deg": 45.0,
            "min_duration_s": 10.0,
            "min_consecutive": 2,
        },
        "ALTITUDE_JUMP": {"climb_rate_fpm": 10000.0, "vr_disagreement_fpm": 4000.0},
        "ICAO_DUPLICATE": {"separation_nm": 50.0, "window_s": 5.0},
        "OUT_OF_RANGE": {"max_range_nm": 300.0},
        "GHOST_SPAWN": {"spawn_radius_nm": 20.0, "min_alt_ft": 10000.0},
        "FLOOD": {"max_position_msgs_per_s": 10.0, "window_s": 1.0},
        "INVALID_ICAO": {"blocked": ["000000", "FFFFFF"], "check_allocation": True},
        "CRC_STORM": {"failure_ratio": 0.30, "window_s": 10.0, "min_frames": 20},
    }
    merged = {**defaults[name], **params}
    return RuleConfig(name=name, enabled=True, version="1.0", params=merged)


def _rule(name: str, receiver: Receiver | None = RECEIVER, **params: Any) -> Any:
    cfg = _cfg(name, **params)
    rules = build_rules(_config_with(cfg), receiver)
    for rule in rules:
        if rule.rule_id == name:
            return rule
    raise AssertionError(f"rule {name} not built")


class _Config:
    """Minimal stand-in for SpoofwatchConfig consumed by build_rules."""

    def __init__(self, rule: RuleConfig) -> None:
        self.rules = {rule.name: rule}


def _config_with(rule: RuleConfig) -> Any:
    return _Config(rule)


def _state(icao: str = "4840D6") -> AircraftState:
    return AircraftState(icao=icao)


def _decoded(ts: float, kind: str = "position", icao: str = "4840D6") -> Decoded:
    tc = 11 if kind == "position" else 4
    return Decoded(ts=ts, icao=icao, df=17, tc=tc, kind=kind)  # type: ignore[arg-type]


def _event(
    ts: float,
    fix: Fix | None = None,
    *,
    decoded: Decoded | None = None,
    crc_ok: bool = True,
) -> Event:
    return Event(ts=ts, decoded=decoded, fix=fix, crc_ok=crc_ok, line_no=1)


# ── TELEPORT ──────────────────────────────────────────────────


def test_teleport_positive() -> None:
    rule = _rule("TELEPORT")
    state = _state()
    # Two consecutive impossible jumps: ~120 NM in 1 s -> >1000 kt implied.
    far = Fix(ts=0.0, lat=52.0, lon=4.0)
    state.positions.append(far)
    # Alternate between two points ~60 NM apart: every step is a violation.
    for i, ts in enumerate((1.0, 2.0)):
        jump = Fix(ts=ts, lat=53.0 - (i % 2), lon=4.0)
        state.positions.append(jump)
        alerts = rule.observe(_event(ts, fix=jump), state)
    assert len(alerts) == 1
    assert alerts[0].rule == "TELEPORT"
    assert alerts[0].evidence["implied_kt"] > 1000


def test_teleport_negative_slow_and_close() -> None:
    rule = _rule("TELEPORT")
    state = _state()
    state.positions.append(Fix(ts=0.0, lat=52.0, lon=4.0))
    near = Fix(ts=1.0, lat=52.01, lon=4.0)  # ~0.6 NM in 1 s
    state.positions.append(near)
    assert rule.observe(_event(1.0, fix=near), state) == []
    state.positions.append(Fix(ts=2.0, lat=52.02, lon=4.0))
    assert rule.observe(_event(2.0, fix=state.positions[-1]), state) == []


def test_teleport_ignores_tiny_interval() -> None:
    rule = _rule("TELEPORT")
    state = _state()
    state.positions.append(Fix(ts=0.0, lat=52.0, lon=4.0))
    for ts in (0.05, 0.10):
        jump = Fix(ts=ts, lat=60.0, lon=60.0)
        state.positions.append(jump)
        assert rule.observe(_event(ts, fix=jump), state) == []


# ── VELOCITY_MISMATCH ─────────────────────────────────────────


def _velocity_state() -> AircraftState:
    state = _state()
    state.positions.append(Fix(ts=0.0, lat=52.0, lon=4.0))
    state.velocities.append(VelFix(ts=11.5, gs_kt=300.0, track_deg=90.0))
    return state


def test_velocity_mismatch_positive() -> None:
    rule = _rule("VELOCITY_MISMATCH")
    state = _velocity_state()
    # 60 NM in ~12 s implies ~18000 kt vs reported 300 kt -> violated twice.
    for ts in (12.0, 12.7):
        fix = Fix(ts=ts, lat=53.0, lon=4.0)  # ~60 NM north in 12 s
        state.positions.append(fix)
        state.velocities.append(VelFix(ts=ts - 0.2, gs_kt=300.0, track_deg=90.0))
        alerts = rule.observe(_event(ts, fix=fix), state)
    assert len(alerts) == 1
    assert alerts[0].rule == "VELOCITY_MISMATCH"
    assert alerts[0].evidence["speed_delta_kt"] > 150


def test_velocity_mismatch_negative_consistent() -> None:
    rule = _rule("VELOCITY_MISMATCH")
    state = _state()
    # ~10 NM in 10 s ~= 360 kt; reported 350 kt -> within tolerance.
    state.positions.append(Fix(ts=0.0, lat=52.0, lon=4.0))
    state.velocities.append(VelFix(ts=9.5, gs_kt=350.0, track_deg=0.0))
    fix = Fix(ts=10.0, lat=52.15, lon=4.0)
    state.positions.append(fix)
    assert rule.observe(_event(10.0, fix=fix), state) == []


def test_velocity_mismatch_no_reported_velocity() -> None:
    rule = _rule("VELOCITY_MISMATCH")
    state = _state()
    state.positions.append(Fix(ts=0.0, lat=52.0, lon=4.0))
    fix = Fix(ts=12.0, lat=53.0, lon=4.0)
    state.positions.append(fix)
    assert rule.observe(_event(12.0, fix=fix), state) == []


# ── ALTITUDE_JUMP ─────────────────────────────────────────────


def test_altitude_jump_positive_rate() -> None:
    rule = _rule("ALTITUDE_JUMP")
    state = _state()
    state.positions.append(Fix(ts=0.0, lat=52.0, lon=4.0, alt_ft=10000))
    fix = Fix(ts=0.5, lat=52.0, lon=4.0, alt_ft=40000)  # 36000 fpm
    state.positions.append(fix)
    alerts = rule.observe(_event(0.5, fix=fix), state)
    assert len(alerts) == 1
    assert alerts[0].rule == "ALTITUDE_JUMP"
    assert alerts[0].evidence["rate_fpm"] > 10000


def test_altitude_jump_negative_normal_step() -> None:
    rule = _rule("ALTITUDE_JUMP")
    state = _state()
    state.positions.append(Fix(ts=0.0, lat=52.0, lon=4.0, alt_ft=10000))
    fix = Fix(ts=0.5, lat=52.0, lon=4.0, alt_ft=10125)
    state.positions.append(fix)
    assert rule.observe(_event(0.5, fix=fix), state) == []


# ── ICAO_DUPLICATE ────────────────────────────────────────────

_NEAR = (52.0, 4.0)
_FAR = (53.0, 4.0)  # ~60 NM away


def _duplicate_state() -> AircraftState:
    state = _state()
    # Alternating near/far fixes over 5 s; newest fix is near.
    for i, (lat, lon) in enumerate([_NEAR, _FAR, _NEAR, _FAR, _NEAR]):
        state.positions.append(Fix(ts=float(i), lat=lat, lon=lon))
    return state


def test_icao_duplicate_positive() -> None:
    rule = _rule("ICAO_DUPLICATE")
    state = _duplicate_state()
    fix = state.positions[-1]
    alerts = rule.observe(_event(4.0, fix=fix), state)
    assert len(alerts) == 1
    assert alerts[0].rule == "ICAO_DUPLICATE"
    assert alerts[0].evidence["separation_nm"] >= 50


def test_icao_duplicate_negative_single_cluster() -> None:
    rule = _rule("ICAO_DUPLICATE")
    state = _state()
    for i in range(5):
        state.positions.append(Fix(ts=float(i), lat=_NEAR[0], lon=_NEAR[1]))
    fix = state.positions[-1]
    assert rule.observe(_event(4.0, fix=fix), state) == []


def test_icao_duplicate_throttles_checks() -> None:
    rule = _rule("ICAO_DUPLICATE")
    state = _duplicate_state()
    fix = state.positions[-1]
    rule.observe(_event(4.0, fix=fix), state)
    # A second observe 0.3 s later is skipped by the 0.6 s check throttle.
    later = Fix(ts=4.3, lat=_NEAR[0], lon=_NEAR[1])
    state.positions.append(later)
    assert rule.observe(_event(4.3, fix=later), state) == []


# ── OUT_OF_RANGE ──────────────────────────────────────────────


def test_out_of_range_positive() -> None:
    rule = _rule("OUT_OF_RANGE")
    state = _state()
    fix = Fix(ts=0.0, lat=40.0, lon=4.0)  # thousands of NM from FKYS
    state.positions.append(fix)
    alerts = rule.observe(_event(0.0, fix=fix), state)
    assert len(alerts) == 1
    assert alerts[0].rule == "OUT_OF_RANGE"
    assert alerts[0].evidence["dist_nm"] > 300


def test_out_of_range_negative_within_range() -> None:
    rule = _rule("OUT_OF_RANGE")
    state = _state()
    fix = Fix(ts=0.0, lat=3.8, lon=11.6)  # ~9 NM from FKYS
    state.positions.append(fix)
    assert rule.observe(_event(0.0, fix=fix), state) == []


def test_out_of_range_no_receiver_or_fix() -> None:
    rule = _rule("OUT_OF_RANGE", receiver=None)
    state = _state()
    assert rule.observe(_event(0.0), state) == []


# ── GHOST_SPAWN ───────────────────────────────────────────────


def _near_receiver_fix(ts: float = 0.0, alt: int = 30000) -> Fix:
    return Fix(ts=ts, lat=3.75, lon=11.58, alt_ft=alt)  # ~5 NM from FKYS


def test_ghost_spawn_positive_first_fix_close_and_high() -> None:
    rule = _rule("GHOST_SPAWN")
    state = _state("0343FE")
    fix = _near_receiver_fix()
    state.positions.append(fix)
    alerts = rule.observe(_event(0.0, fix=fix), state)
    assert len(alerts) == 1
    assert alerts[0].rule == "GHOST_SPAWN"


def test_ghost_spawn_negative_later_fix() -> None:
    rule = _rule("GHOST_SPAWN")
    state = _state("0343FE")
    first = Fix(ts=0.0, lat=3.75, lon=11.58, alt_ft=30000)
    state.positions.append(first)
    rule.observe(_event(0.0, fix=first), state)
    second = _near_receiver_fix(0.5)
    state.positions.append(second)
    assert rule.observe(_event(0.5, fix=second), state) == []


def test_ghost_spawn_negative_low_altitude() -> None:
    rule = _rule("GHOST_SPAWN")
    state = _state("0343FE")
    fix = _near_receiver_fix(alt=5000)
    state.positions.append(fix)
    assert rule.observe(_event(0.0, fix=fix), state) == []


# ── FLOOD ─────────────────────────────────────────────────────


def test_flood_positive() -> None:
    rule = _rule("FLOOD")
    state = _state()
    # 15 position messages inside the last 1 s -> 15/s > 10/s.
    for i in range(15):
        state.msg_times.append(10.0 + i * 0.05)
    decoded = _decoded(10.8)
    alerts = rule.observe(_event(10.8, decoded=decoded), state)
    assert len(alerts) == 1
    assert alerts[0].rule == "FLOOD"
    assert alerts[0].evidence["msgs_per_s"] > 10


def test_flood_negative_normal_rate() -> None:
    rule = _rule("FLOOD")
    state = _state()
    for i in range(3):
        state.msg_times.append(10.0 + i * 0.5)
    decoded = _decoded(10.8)
    assert rule.observe(_event(10.8, decoded=decoded), state) == []


def test_flood_ignores_non_position() -> None:
    rule = _rule("FLOOD")
    state = _state()
    for i in range(15):
        state.msg_times.append(10.0 + i * 0.05)
    decoded = _decoded(10.8, kind="ident")
    assert rule.observe(_event(10.8, decoded=decoded), state) == []


# ── INVALID_ICAO ──────────────────────────────────────────────


def test_invalid_icao_blocked() -> None:
    rule = _rule("INVALID_ICAO")
    state = _state("000000")
    alerts = rule.observe(_event(0.0, decoded=_decoded(0.0, icao="000000")), state)
    assert len(alerts) == 1
    assert alerts[0].rule == "INVALID_ICAO"
    assert alerts[0].severity == "high"
    assert alerts[0].evidence["reason"] == "blocked"
    # Only one alert per track.
    assert rule.observe(_event(1.0, decoded=_decoded(1.0, icao="000000")), state) == []


def test_invalid_icao_unallocated() -> None:
    rule = _rule("INVALID_ICAO")
    state = _state("200000")  # inside no allocated block
    alerts = rule.observe(_event(0.0, decoded=_decoded(0.0, icao="200000")), state)
    assert len(alerts) == 1
    assert alerts[0].evidence["reason"] == "unallocated"


def test_invalid_icao_allocated_negative() -> None:
    rule = _rule("INVALID_ICAO")
    state = _state("4840D6")  # Netherlands block
    assert rule.observe(_event(0.0, decoded=_decoded(0.0)), state) == []


def test_invalid_icao_no_decoded() -> None:
    rule = _rule("INVALID_ICAO")
    state = _state("000000")
    assert rule.observe(_event(0.0, decoded=None), state) == []


# ── CRC_STORM ─────────────────────────────────────────────────


def _crc_events(rule: Any, state: AircraftState, ok_ratio: float, n: int = 160) -> list:
    alerts: list = []
    for i in range(n):
        crc_ok = (i % 10) < round(ok_ratio * 10)
        alerts.extend(rule.observe(_event(i * 0.25, decoded=None, crc_ok=crc_ok), state))
    return alerts


def test_crc_storm_positive() -> None:
    rule = _rule("CRC_STORM")
    state = _state()
    # 60% failures at 4 Hz over a 10 s window (>20 frames) > 30% threshold.
    alerts = _crc_events(rule, state, ok_ratio=0.4)
    assert alerts
    assert alerts[-1].rule == "CRC_STORM"
    assert alerts[-1].icao == "------"
    assert alerts[-1].evidence["crc_failure_ratio"] > 0.30


def test_crc_storm_negative_clean() -> None:
    rule = _rule("CRC_STORM")
    state = _state()
    assert _crc_events(rule, state, ok_ratio=1.0) == []


def test_crc_storm_needs_min_frames() -> None:
    rule = _rule("CRC_STORM")
    state = _state()
    # All failures but only 10 frames (< min_frames=20).
    alerts: list = []
    for i in range(10):
        alerts.extend(rule.observe(_event(float(i), crc_ok=False), state))
    assert alerts == []


# ── Registry ──────────────────────────────────────────────────


def test_all_nine_rules_built() -> None:
    config = type("C", (), {"rules": {rid: _cfg(rid) for rid in RULE_IDS}})()
    rules = build_rules(config, RECEIVER)  # type: ignore[arg-type]
    assert {r.rule_id for r in rules} == set(RULE_IDS)


def test_disabled_and_synthetic_time_filtering() -> None:
    cfg = _cfg("TELEPORT")
    cfg = RuleConfig(name="TELEPORT", enabled=False, version="1.0", params=cfg.params)
    config = type("C", (), {"rules": {"TELEPORT": cfg}})()
    assert build_rules(config, RECEIVER) == []  # type: ignore[arg-type]
    enabled = _cfg("TELEPORT")
    config2 = type("C", (), {"rules": {"TELEPORT": enabled}})()
    # TELEPORT is time-based: synthetic time disables it.
    assert build_rules(config2, RECEIVER, synthetic_time=True) == []  # type: ignore[arg-type]
    assert len(build_rules(config2, RECEIVER)) == 1  # type: ignore[arg-type]
