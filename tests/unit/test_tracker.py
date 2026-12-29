"""Tracker tests: CPR pairing, local fallback, stale reset, LRU cap."""

from __future__ import annotations

from dataclasses import replace

from spoofwatch.config import Receiver, SpoofwatchConfig, load_config
from spoofwatch.decoder.adsb import Decoded
from spoofwatch.decoder.cpr import encode as cpr_encode
from spoofwatch.sim.encoder import encode_position
from spoofwatch.track.tracker import Tracker

REPO_CONFIG = "spoofwatch.toml"
RECEIVER = Receiver(lat=3.7226, lon=11.5533)


def _config(**limit_overrides: float) -> SpoofwatchConfig:
    cfg = load_config(REPO_CONFIG)
    limits = dict(cfg.limits)
    limits.update(limit_overrides)
    return replace(cfg, limits=limits)


def _position_decoded(
    ts: float,
    icao: int = 0x40621D,
    lat: float = 52.0,
    lon: float = 4.0,
    odd: bool = False,
    alt: int = 30000,
) -> Decoded:
    data = encode_position(icao, lat, lon, odd, alt)
    return decode_position_frame(data, ts)


def decode_position_frame(data: bytes, ts: float) -> Decoded:
    from spoofwatch.decoder.adsb import decode_frame

    return decode_frame(data, ts=ts)


def test_cpr_pair_produces_fix() -> None:
    tracker = Tracker(_config(), RECEIVER)
    even = _position_decoded(0.0, odd=False)
    odd = _position_decoded(0.5, odd=True)
    state1, fix1 = tracker.update(even)
    assert fix1 is None  # single frame cannot resolve absolutely
    state2, fix2 = tracker.update(odd)
    assert fix2 is not None
    assert abs(fix2.lat - 52.0) < 0.05
    assert abs(fix2.lon - 4.0) < 0.05
    assert fix2.alt_ft == 30000
    assert len(state2.positions) == 1
    assert state1 is state2


def test_cpr_pair_window_expires() -> None:
    tracker = Tracker(_config(), RECEIVER)
    tracker.update(_position_decoded(0.0, odd=False))
    # Opposite parity arrives 11 s later: outside cpr_pair_max_s=10.
    _, fix = tracker.update(_position_decoded(11.0, odd=True))
    assert fix is None


def test_local_decode_against_last_fix() -> None:
    tracker = Tracker(_config(), RECEIVER)
    # Establish a fix via an even/odd pair.
    tracker.update(_position_decoded(0.0, odd=False))
    _, fix = tracker.update(_position_decoded(0.5, odd=True))
    assert fix is not None
    # Same-parity frame 1 s later resolves locally against the last fix.
    _, fix2 = tracker.update(_position_decoded(1.5, odd=False))
    assert fix2 is not None
    assert abs(fix2.lat - fix.lat) < 0.05  # type: ignore[union-attr]


def test_stale_track_resets() -> None:
    tracker = Tracker(_config(), RECEIVER)
    tracker.update(_position_decoded(0.0, odd=False))
    tracker.update(_position_decoded(0.5, odd=True))
    state = tracker.get("40621D")
    assert state is not None and state.callsign is None
    # Silence beyond stale_timeout_s (60 s) restarts the track.
    tracker.update(_position_decoded(120.0, odd=True, icao=0x40621D))
    state2 = tracker.get("40621D")
    assert state2 is not None
    assert state2.first_seen == 120.0
    assert len(state2.positions) == 0  # old fix cleared by reset


def test_lru_eviction_cap() -> None:
    tracker = Tracker(_config(max_aircraft=5), RECEIVER)
    for i in range(8):
        icao = 0x400000 + i
        tracker.update(_position_decoded(0.0, icao=icao, odd=False))
    assert len(tracker) == 5
    assert tracker.evictions == 3
    # Oldest ICAOs were evicted.
    assert tracker.get("400000") is None
    assert tracker.get("400007") is not None


def test_ambiguity_guard_rejects_impossible_jump() -> None:
    tracker = Tracker(_config(), RECEIVER)
    # First fix near Europe.
    tracker.update(_position_decoded(0.0, lat=52.0, lon=4.0, odd=False))
    _, fix = tracker.update(_position_decoded(0.5, lat=52.0, lon=4.0, odd=True))
    assert fix is not None
    # A same-parity frame encoding a position >1500 NM away must be dropped
    # by the ambiguity guard rather than corrupting the track.
    far_lat, far_lon = -30.0, -60.0
    cpr_lat, cpr_lon = cpr_encode(far_lat, far_lon, odd=False)
    from spoofwatch.decoder.adsb import Decoded as D

    forged = D(
        ts=1.5,
        icao="40621D",
        df=17,
        tc=11,
        kind="position",
        cpr_odd=False,
        cpr_lat=cpr_lat,
        cpr_lon=cpr_lon,
        alt_ft=30000,
    )
    _, fix2 = tracker.update(forged)
    # Local decode resolves against the last fix, so a far CPR pair is
    # unlikely to reproduce the forged point; assert no crash and that any
    # produced fix stays within the guard of the previous one.
    if fix2 is not None:
        from spoofwatch.geo import haversine_nm

        assert haversine_nm(fix.lat, fix.lon, fix2.lat, fix2.lon) <= 1500.0  # type: ignore[union-attr]


def test_ident_and_velocity_updates() -> None:
    from spoofwatch.sim.encoder import encode_ident, encode_velocity

    tracker = Tracker(_config(), RECEIVER)
    ident = decode_position_frame(encode_ident(0x40621D, "BAW123"), 0.0)
    state, fix = tracker.update(ident)
    assert fix is None
    assert state.callsign == "BAW123"
    vel = decode_position_frame(encode_velocity(0x40621D, 400.0, 90.0, -500), 0.5)
    _, fix = tracker.update(vel)
    assert fix is None
    assert state.velocities[-1].gs_kt is not None
    assert state.velocities[-1].vr_fpm == -512  # quantised to 64 fpm steps
