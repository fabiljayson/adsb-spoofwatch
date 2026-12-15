"""Velocity decoding (BDS 0,9) for ADS-B airborne velocity.

Bit positions are 0-based from the MSB of the 56-bit payload, matching
DO-260B: subtype 5-7, NACv 10-12, EW sign 13 / rate 14-23, NS sign 24
/ rate 25-34, vertical-rate source 35, sign 36, magnitude 37-45,
GNSS-minus-baro sign 48 / magnitude 49-55.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

__all__ = ["Velocity", "decode_velocity"]


@dataclass(frozen=True, slots=True)
class Velocity:
    """Decoded airborne velocity; components are None when not reported."""

    subtype: int
    groundspeed: float | None = None
    track: float | None = None
    vertical_rate: float | None = None
    vr_source: str | None = None
    geo_minus_baro: float | None = None
    nac_v: int | None = None
    airspeed: float | None = None
    heading: float | None = None


def decode_velocity(payload: int) -> Velocity:
    """Decode a 56-bit BDS 0,9 payload (integer, MSB-aligned)."""
    subtype = (payload >> 48) & 0x7
    nac_v = (payload >> 43) & 0x7

    vr_rate = (payload >> 10) & 0x1FF
    vertical_rate: float | None = None
    if vr_rate != 0:
        sign = -1.0 if (payload >> 19) & 1 else 1.0
        vertical_rate = sign * float(vr_rate - 1) * 64.0
    vr_source = "BARO" if (payload >> 20) & 1 else "GNSS"

    geo_sign = -1.0 if (payload >> 7) & 1 else 1.0
    geo_mag = payload & 0x7F
    geo_minus_baro: float | None = None
    if geo_mag not in (0, 127):
        geo_minus_baro = geo_sign * float(geo_mag - 1) * 25.0

    if subtype in (1, 2):
        scale = 4.0 if subtype == 2 else 1.0
        ew_rate = (payload >> 32) & 0x3FF
        ns_rate = (payload >> 21) & 0x3FF
        if ew_rate == 0 or ns_rate == 0:
            return Velocity(
                subtype,
                vertical_rate=vertical_rate,
                vr_source=vr_source,
                geo_minus_baro=geo_minus_baro,
                nac_v=nac_v,
            )
        v_we = float(ew_rate - 1) * scale
        if (payload >> 42) & 1:
            v_we = -v_we
        v_sn = float(ns_rate - 1) * scale
        if (payload >> 31) & 1:
            v_sn = -v_sn
        gs = math.hypot(v_we, v_sn)
        track = math.degrees(math.atan2(v_we, v_sn)) % 360.0
        return Velocity(
            subtype,
            groundspeed=gs,
            track=track,
            vertical_rate=vertical_rate,
            vr_source=vr_source,
            geo_minus_baro=geo_minus_baro,
            nac_v=nac_v,
        )

    if subtype in (3, 4):
        scale = 4.0 if subtype == 4 else 1.0
        heading: float | None = None
        if (payload >> 42) & 1:
            heading = ((payload >> 32) & 0x3FF) * 360.0 / 1024.0
        air_rate = (payload >> 21) & 0x3FF
        airspeed: float | None = None
        if air_rate != 0:
            airspeed = float(air_rate - 1) * scale
        return Velocity(
            subtype,
            vertical_rate=vertical_rate,
            vr_source=vr_source,
            geo_minus_baro=geo_minus_baro,
            nac_v=nac_v,
            airspeed=airspeed,
            heading=heading,
        )

    return Velocity(
        subtype,
        vertical_rate=vertical_rate,
        vr_source=vr_source,
        geo_minus_baro=geo_minus_baro,
        nac_v=nac_v,
    )
