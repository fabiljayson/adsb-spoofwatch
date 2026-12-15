"""Encoder for valid DF17 ADS-B frames (ident, position, velocity).

This is the inverse of :mod:`spoofwatch.decoder`: the simulator uses it
to write synthetic recordings with correct CPR and CRC-24 parity.
Nothing here transmits; it only builds bytes for files.
"""

from __future__ import annotations

import math

from spoofwatch.decoder.cpr import encode as cpr_encode
from spoofwatch.decoder.crc import crc24

__all__ = [
    "encode_altitude",
    "encode_ident",
    "encode_position",
    "encode_velocity",
]

_CHARSET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_CALLSIGN_CODES: dict[str, int] = {ch: i + 1 for i, ch in enumerate(_CHARSET)}
_CALLSIGN_CODES[" "] = 32
for _digit in range(10):
    _CALLSIGN_CODES[str(_digit)] = 48 + _digit


def _finish(icao: int, me: int, ca: int = 5, df: int = 17) -> bytes:
    """Assemble a 112-bit frame and append its CRC-24 parity."""
    if not 0 <= icao <= 0xFFFFFF:
        raise ValueError(f"ICAO address out of range: {icao!r}")
    header = (df << 107) | (ca << 104) | (icao << 80) | (me << 24)
    body = header.to_bytes(14, "big")[:11]
    parity = crc24(body + b"\x00\x00\x00")
    return body + parity.to_bytes(3, "big")


def encode_ident(
    icao: int,
    callsign: str,
    *,
    tc: int = 4,
    category: int = 0,
    ca: int = 5,
    df: int = 17,
) -> bytes:
    """Encode a TC 1-4 aircraft identification message."""
    text = callsign.upper()
    if len(text) > 8:
        raise ValueError(f"callsign longer than 8 characters: {callsign!r}")
    text = text.ljust(8)
    me = (tc & 0x1F) << 51 | (category & 0x7) << 48
    for i, ch in enumerate(text):
        code = _CALLSIGN_CODES.get(ch)
        if code is None:
            raise ValueError(f"callsign character not in ADS-B charset: {ch!r}")
        me |= code << (42 - i * 6)
    return _finish(icao, me, ca=ca, df=df)


def encode_altitude(alt_ft: int) -> int:
    """Encode a barometric altitude (ft) into the 12-bit AC field (Q=1, 25 ft)."""
    if alt_ft % 25 != 0:
        raise ValueError(f"altitude must be a multiple of 25 ft, got {alt_ft}")
    n = alt_ft // 25 + 40  # inverse of N*25 - 1000
    if not 0 <= n <= 0x7FF:
        raise ValueError(f"altitude out of encodable range: {alt_ft} ft")
    code13 = ((n & 0x7E0) << 2) | ((n & 0x10) << 1) | 0x10 | (n & 0xF)
    return ((code13 >> 7) << 6) | (code13 & 0x3F)


def encode_position(
    icao: int,
    lat: float,
    lon: float,
    odd: bool,
    alt_ft: int,
    *,
    tc: int = 11,
    ss: int = 0,
    nicb: int = 0,
    time_flag: int = 0,
    ca: int = 5,
    df: int = 17,
) -> bytes:
    """Encode a TC 9-18 airborne position message with CPR fields."""
    cpr_lat, cpr_lon = cpr_encode(lat, lon, odd)
    ac = encode_altitude(alt_ft)
    me = (
        (tc & 0x1F) << 51
        | (ss & 0x3) << 49
        | (nicb & 0x1) << 48
        | (ac & 0xFFF) << 36
        | (time_flag & 0x1) << 35
        | (1 if odd else 0) << 34
        | (cpr_lat & 0x1FFFF) << 17
        | (cpr_lon & 0x1FFFF)
    )
    return _finish(icao, me, ca=ca, df=df)


def _signed_rate(value: float, scale: float, limit: int) -> tuple[int, int]:
    rate = round(abs(value) / scale) + 1
    rate = max(1, min(limit, rate))
    sign = 1 if value < 0 else 0
    return sign, rate


def encode_velocity(
    icao: int,
    gs_kt: float,
    track_deg: float,
    vr_fpm: int | None,
    *,
    subtype: int = 1,
    vr_source_gnss: bool = True,
    nac_v: int = 0,
    geo_minus_baro_ft: int | None = None,
    ca: int = 5,
    df: int = 17,
) -> bytes:
    """Encode a TC 19 subtype 1/2 airborne velocity message.

    ``gs_kt`` and ``track_deg`` are ground speed and track; the encoder
    quantises them into the 10-bit E-W / N-S components, so the decoded
    value is the nearest representable velocity (within about 1 kt).
    """
    if subtype not in (1, 2):
        raise ValueError("only velocity subtypes 1 and 2 are supported")
    scale = 4.0 if subtype == 2 else 1.0
    limit = 1023
    v_ew = gs_kt * math.sin(math.radians(track_deg))
    v_ns = gs_kt * math.cos(math.radians(track_deg))
    ew_sign, ew_rate = _signed_rate(v_ew, scale, limit)
    ns_sign, ns_rate = _signed_rate(v_ns, scale, limit)

    if vr_fpm is None or vr_fpm == 0:
        vr_sign, vr_rate = 0, 0
    else:
        vr_sign = 1 if vr_fpm < 0 else 0
        vr_rate = min(511, round(abs(vr_fpm) / 64.0) + 1)

    geo_sign, geo_mag = 0, 0
    if geo_minus_baro_ft is not None and geo_minus_baro_ft != 0:
        geo_sign = 1 if geo_minus_baro_ft < 0 else 0
        geo_mag = min(126, abs(round(geo_minus_baro_ft / 25.0)) + 1)

    me = (
        19 << 51
        | (subtype & 0x7) << 48
        | (nac_v & 0x7) << 43
        | ew_sign << 42
        | (ew_rate & 0x3FF) << 32
        | ns_sign << 31
        | (ns_rate & 0x3FF) << 21
        | (0 if vr_source_gnss else 1) << 20
        | vr_sign << 19
        | (vr_rate & 0x1FF) << 10
        | geo_sign << 7
        | (geo_mag & 0x7F)
    )
    return _finish(icao, me, ca=ca, df=df)
