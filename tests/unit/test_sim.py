"""Simulator tests: encoder edge cases, traffic determinism, attack labels."""

from __future__ import annotations

import random

import pytest

from spoofwatch.config import Receiver
from spoofwatch.decoder.adsb import decode_frame
from spoofwatch.sim.attacks import inject_attacks
from spoofwatch.sim.encoder import (
    encode_altitude,
    encode_ident,
    encode_position,
    encode_velocity,
)
from spoofwatch.sim.traffic import (
    ATTACK_TYPES,
    avr_line,
    avr_text,
    emit_clean_aircraft,
    generate,
    labels_payload,
    make_aircraft,
    parse_attack_types,
)

RECEIVER = Receiver(lat=3.7226, lon=11.5533)


# ── Encoder validation ────────────────────────────────────────


def test_encode_ident_rejects_bad_input() -> None:
    with pytest.raises(ValueError):
        encode_ident(0x1000000, "ABC")  # ICAO > 24 bits
    with pytest.raises(ValueError):
        encode_ident(0x40621D, "ABCDEFGHI")  # > 8 chars
    with pytest.raises(ValueError):
        encode_ident(0x40621D, "AB<CD")  # '<' not in charset


def test_encode_ident_charset_roundtrip() -> None:
    for callsign in ("KLM1023", "AB1 ", "  ZZZ", "12345678"):
        frame = encode_ident(0x40621D, callsign)
        decoded = decode_frame(frame)
        assert decoded.callsign == callsign.strip() or decoded.callsign == callsign


def test_encode_position_roundtrip() -> None:
    frame = encode_position(0x40621D, 52.0, 4.0, False, 30000)
    decoded = decode_frame(frame)
    assert decoded.crc_ok is True
    assert decoded.alt_ft == 30000


def test_encode_altitude_bounds() -> None:
    assert encode_altitude(-1000) >= 0
    with pytest.raises(ValueError):
        encode_altitude(1010)  # not multiple of 25
    with pytest.raises(ValueError):
        encode_altitude(100000)


def test_encode_velocity_subtypes() -> None:
    raw = encode_velocity(0x40621D, 250.0, 180.0, 0, subtype=2)
    decoded = decode_frame(raw)
    assert decoded.velocity is not None and decoded.velocity.subtype == 2
    with pytest.raises(ValueError):
        encode_velocity(0x40621D, 100.0, 0.0, 0, subtype=5)


def test_encoder_frames_have_valid_crc() -> None:
    for frame in (
        encode_ident(0x4840D6, "KLM1023"),
        encode_position(0x40621D, 52.26, 3.93, True, 38000),
        encode_velocity(0x485020, 159.0, 182.9, -832),
    ):
        assert decode_frame(frame).crc_ok is True


# ── Traffic generation ────────────────────────────────────────


def test_generate_is_deterministic() -> None:
    sim1 = generate(seed=7, minutes=0.5, aircraft_count=4, receiver=RECEIVER)
    sim2 = generate(seed=7, minutes=0.5, aircraft_count=4, receiver=RECEIVER)
    assert [f.data for f in sim1.frames] == [f.data for f in sim2.frames]
    assert [f.ts for f in sim1.frames] == [f.ts for f in sim2.frames]
    assert len(sim1.labels) == len(sim2.labels)


def test_generate_different_seed_differs() -> None:
    sim1 = generate(seed=1, minutes=0.5, aircraft_count=4, receiver=RECEIVER)
    sim2 = generate(seed=2, minutes=0.5, aircraft_count=4, receiver=RECEIVER)
    assert avr_text(sim1) != avr_text(sim2)


def test_generate_validates_args() -> None:
    with pytest.raises(ValueError):
        generate(seed=1, minutes=0, aircraft_count=4, receiver=RECEIVER)
    with pytest.raises(ValueError):
        generate(seed=1, minutes=1, aircraft_count=0, receiver=RECEIVER)


def test_make_aircraft_unique_icaO_in_cameroon_block() -> None:
    rng = random.Random(0)
    aircraft = make_aircraft(10, RECEIVER, rng)
    icaos = [a.icao for a in aircraft]
    assert len(set(icaos)) == 10
    for icao in icaos:
        assert 0x034000 <= icao <= 0x0343FF


def test_emit_clean_aircraft_frame_mix() -> None:
    rng = random.Random(0)
    aircraft = make_aircraft(1, RECEIVER, rng)
    frames = emit_clean_aircraft(aircraft[0], 10.0, rng)
    kinds = set()
    for frame in frames:
        decoded = decode_frame(frame.data)
        kinds.add(decoded.kind)
    assert kinds == {"position", "velocity", "ident"}


def test_avr_line_format() -> None:
    sim = generate(seed=3, minutes=0.2, aircraft_count=2, receiver=RECEIVER)
    line = avr_line(sim.frames[0])
    assert line.startswith("@") and line.endswith(";")
    assert len(line) == 1 + 12 + 28 + 1


def test_labels_payload_shape() -> None:
    sim = generate(seed=3, minutes=0.5, aircraft_count=3, receiver=RECEIVER)
    payload = labels_payload(sim)
    assert payload["seed"] == 3
    assert payload["receiver"] == [RECEIVER.lat, RECEIVER.lon]
    for label in payload["attacks"]:  # type: ignore[union-attr]
        assert set(label) == {"type", "icao", "t_start", "t_end"}


def test_parse_attack_types() -> None:
    assert parse_attack_types("all") == ATTACK_TYPES
    assert parse_attack_types("teleport, flood") == ("TELEPORT", "FLOOD")
    with pytest.raises(ValueError):
        parse_attack_types("bogus")
    with pytest.raises(ValueError):
        parse_attack_types("")


def test_inject_attacks_produces_labels_for_each_type() -> None:
    rng = random.Random(11)
    aircraft = make_aircraft(6, RECEIVER, rng)
    frames = []
    for ac in aircraft:
        frames.extend(emit_clean_aircraft(ac, 120.0, rng))
    frames, labels = inject_attacks(
        frames, aircraft, ATTACK_TYPES, rng, 120.0, RECEIVER, seq_start=0
    )
    assert {label.type for label in labels} == set(ATTACK_TYPES)
    # Every label ICAO is a 6-hex-digit string.
    for label in labels:
        assert len(label.icao) == 6
        int(label.icao, 16)
        assert label.t_end > label.t_start
