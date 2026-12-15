from __future__ import annotations

from typing import Any

import pytest

from spoofwatch.decoder.adsb import Decoded, decode_frame, parse_hex
from spoofwatch.decoder.altitude import decode_ac, decode_ac_status, decode_gnss_altitude_metres
from spoofwatch.decoder.crc import CRC24_POLY, crc24, crc_ok
from spoofwatch.decoder.velocity import decode_velocity
from spoofwatch.sim.encoder import (
    encode_altitude,
    encode_ident,
    encode_position,
    encode_velocity,
)


def _dec(hex_frame: str) -> Decoded:
    return decode_frame(parse_hex(hex_frame))


def test_crc_polynomial_constant() -> None:
    assert CRC24_POLY == 0x1FFF409


def test_crc_valid_reference_frame() -> None:
    frame = parse_hex("8D4840D6202CC371C32CE0576098")
    assert len(frame) == 14
    assert crc_ok(frame)
    assert crc24(frame) == 0


def test_crc_detects_corruption() -> None:
    frame = bytearray(parse_hex("8D4840D6202CC371C32CE0576098"))
    frame[5] ^= 0x01
    assert not crc_ok(bytes(frame))


def test_parse_hex_accepts_avr_wrappers() -> None:
    assert parse_hex("*8D4840D6202CC371C32CE0576098;") == parse_hex("8D4840D6202CC371C32CE0576098")
    assert len(parse_hex("8D4840D6202CC371C32CE0576098")) == 14


@pytest.mark.parametrize("text", ["", "8D48", "zz" * 14, "8D4840D6202CC371C32CE05760"])
def test_parse_hex_rejects_garbage(text: str) -> None:
    with pytest.raises(ValueError):
        parse_hex(text)


def test_ident_fields(vectors: dict[str, Any]) -> None:
    ident = vectors["ident"]
    d = _dec(ident["hex"])
    assert d.df == ident["df"]
    assert d.ca == ident["ca"]
    assert d.icao == ident["icao"]
    assert d.tc == ident["tc"]
    assert d.kind == "ident"
    assert d.callsign == ident["callsign"]
    assert d.crc_ok is True


def test_position_fields(vectors: dict[str, Any]) -> None:
    pos = vectors["position"]
    even = _dec(pos["even"])
    odd = _dec(pos["odd"])
    assert even.kind == "position" and odd.kind == "position"
    assert even.icao == pos["icao"] == odd.icao
    assert even.tc == pos["tc"] == odd.tc
    assert even.cpr_odd is False and odd.cpr_odd is True
    assert [even.cpr_lat, even.cpr_lon] == pos["even_cpr"]
    assert [odd.cpr_lat, odd.cpr_lon] == pos["odd_cpr"]
    assert even.alt_ft == pos["altitude_ft"]
    assert odd.alt_ft == pos["altitude_ft"]
    assert even.altitude_status == "decoded"
    assert even.crc_ok and odd.crc_ok


def test_velocity_fields(vectors: dict[str, Any]) -> None:
    vel = vectors["velocity"]
    d = _dec(vel["hex"])
    assert d.kind == "velocity"
    assert d.icao == vel["icao"]
    assert d.tc == vel["tc"]
    assert d.gs_kt == pytest.approx(vel["groundspeed_exact_kt"], abs=1e-6)
    assert round(d.gs_kt) == vel["groundspeed_kt"]
    assert d.track_deg == pytest.approx(vel["track_deg"], abs=1e-6)
    assert d.vr_fpm == vel["vertical_rate_fpm"]
    assert d.velocity is not None
    assert d.velocity.subtype == vel["subtype"]
    assert d.velocity.vr_source == "GNSS"
    assert d.velocity.geo_minus_baro == vel["geo_minus_baro_ft"]


def test_altitude_q_bit_and_unsupported() -> None:
    assert decode_ac(0) is None
    assert decode_ac_status(0) == (None, "none")
    # Q=0 (Gillham) must be reported unsupported, not guessed.
    gillham = 1 << 5  # Q=0, AC non-zero (B1 bit)
    assert decode_ac_status(gillham) == (None, "unsupported")
    assert decode_ac_status(4096) == (None, "unsupported")
    # Q=1: N*25 - 1000
    for alt in (-1000, 0, 1000, 5000, 10000, 38000, 50000):
        ac = encode_altitude(alt)
        assert decode_ac(ac) == alt


def test_altitude_encoder_rejects_bad_values() -> None:
    with pytest.raises(ValueError):
        encode_altitude(1010)
    with pytest.raises(ValueError):
        encode_altitude(100000)
    with pytest.raises(ValueError):
        encode_altitude(60000)


def test_gnss_altitude_conversion() -> None:
    assert decode_gnss_altitude_metres(1000) == int(1000 * 3.28084)


def test_tc20_position_uses_gnss_altitude() -> None:
    frame = encode_position(0x40621D, 3.7, 11.5, False, 10000, tc=20)
    d = decode_frame(frame)
    assert d.kind == "position"
    assert d.alt_ft is not None and d.altitude_status == "decoded"


def test_ident_other_callsign_and_padding() -> None:
    frame = encode_ident(0x4840D6, "AB1 ")
    d = decode_frame(frame)
    assert d.callsign == "AB1"


def test_ident_invalid_charset_becomes_hash() -> None:
    ident = _dec("8D4840D6202CC371C32CE0576098")
    assert ident.callsign == "KLM1023"
    # 6-bit code 0 is not a valid character -> '#' sentinel, kept literally.
    frame = bytearray(encode_ident(0x40621D, "AB"))
    frame[5] &= 0x03  # clear the first callsign character bits -> code 0
    d = decode_frame(bytes(frame))
    assert d.crc_ok is False  # corrupted frame; callsign still decoded safely
    assert d.callsign is not None and d.callsign.startswith("#")


def test_other_df_returns_other_kind() -> None:
    raw = bytes([0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])  # DF=4
    d = decode_frame(raw)
    assert d.kind == "other"
    assert d.df == 4
    assert d.crc_ok is False


def test_decode_frame_never_raises_on_any_14_bytes() -> None:
    for seed in range(256):
        raw = bytes([seed, (seed * 37) % 256] * 7)
        d = decode_frame(raw)
        assert isinstance(d, Decoded)


def test_decode_frame_rejects_wrong_length() -> None:
    with pytest.raises(ValueError):
        decode_frame(b"\x00" * 7)


def test_tc_other_kind() -> None:
    me = 28 << 51  # TC 28: aircraft status
    header = (17 << 107) | (5 << 104) | (0x40621D << 80) | (me << 24)
    body = header.to_bytes(14, "big")[:11]
    frame = body + b"\x00\x00\x00"
    d = decode_frame(frame)
    assert d.kind == "other"
    assert d.tc == 28


def test_velocity_subtype3_airspeed_and_heading() -> None:
    payload = 19 << 51 | 3 << 48 | (1 << 42) | (256 << 32) | (500 << 21)
    v = decode_velocity(payload)
    assert v.subtype == 3
    assert v.heading == pytest.approx(256 * 360.0 / 1024.0)
    assert v.groundspeed is None
    assert v.airspeed == 499.0
    assert v.vertical_rate is None


def test_velocity_zero_components() -> None:
    payload = 19 << 51 | 1 << 48
    v = decode_velocity(payload)
    assert v.groundspeed is None
    assert v.track is None


def test_velocity_encoder_roundtrip() -> None:
    raw = encode_velocity(0x40621D, 320.0, 45.0, -1024)
    d = decode_frame(raw)
    assert d.kind == "velocity"
    assert d.gs_kt == pytest.approx(320.0, abs=1.5)
    assert d.track_deg == pytest.approx(45.0, abs=0.5)
    assert d.vr_fpm == -1024


def test_velocity_encoder_rejects_bad_subtype() -> None:
    with pytest.raises(ValueError):
        encode_velocity(0x40621D, 100.0, 10.0, 0, subtype=3)
