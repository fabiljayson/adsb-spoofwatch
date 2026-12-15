"""DF17/DF18 ADS-B message parsing: DF, CA, ICAO and TC dispatch.

Bit numbering is MSB-first over the 112-bit frame: bits 1-5 DF,
6-8 CA/CF, 9-32 ICAO (AA), 33-37 TC, then the ME payload and the
24-bit parity at bits 89-112.  Fields inside the 56-bit ME are
numbered 1-56 relative to ME bit 1 (= frame bit 33).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from spoofwatch.decoder.altitude import decode_ac_status, decode_gnss_altitude_metres
from spoofwatch.decoder.cpr import global_decode, local_decode
from spoofwatch.decoder.crc import crc_ok
from spoofwatch.decoder.velocity import Velocity, decode_velocity

__all__ = ["Decoded", "decode_frame", "global_decode", "local_decode", "parse_hex"]

_KIND = Literal["ident", "position", "velocity", "other"]


# ── Callsign alphabet ──
# ICAO 6-bit codes are a truncation of ASCII: 1..26 -> 'A'..'Z',
# 32 -> ' ', 48..57 -> '0'..'9', everything else -> '#' sentinel.
def _build_callsign_alphabet() -> str:
    table: list[str] = []
    for i in range(64):
        if 1 <= i <= 26:
            table.append(chr(i | 0x40))
        elif i == 32 or 48 <= i <= 57:
            table.append(chr(i))
        else:
            table.append("#")
    return "".join(table)


_CALLSIGN_ALPHABET = _build_callsign_alphabet()


@dataclass(frozen=True, slots=True)
class Decoded:
    """One decoded ADS-B message (Architecture.md data model)."""

    ts: float
    icao: str
    df: int
    tc: int
    kind: _KIND
    callsign: str | None = None
    cpr_odd: bool | None = None
    cpr_lat: int | None = None
    cpr_lon: int | None = None
    alt_ft: int | None = None
    gs_kt: float | None = None
    track_deg: float | None = None
    vr_fpm: int | None = None
    # Extras beyond the documented core, all defaulted:
    ca: int = 0
    crc_ok: bool = True
    altitude_status: str = "none"
    velocity: Velocity | None = None


def parse_hex(hex_str: str) -> bytes:
    """Parse a hex frame string into bytes (accepts ``*``/``;`` wrappers)."""
    text = hex_str.strip().lstrip("*").rstrip(";").strip()
    if not text or len(text) % 2 != 0:
        raise ValueError(f"odd-length or empty hex frame: {hex_str!r}")
    try:
        data = bytes.fromhex(text)
    except ValueError as exc:
        raise ValueError(f"invalid hex frame: {hex_str!r}") from exc
    if len(data) not in (7, 14):
        raise ValueError(f"unsupported frame length {len(data) * 8} bits")
    return data


def _take(value: int, msb: int, width: int, total: int) -> int:
    """Extract ``width`` bits starting at MSB-first position ``msb``."""
    shift = total - msb - width + 1
    return (value >> shift) & ((1 << width) - 1)


def _decode_callsign(me: int) -> str | None:
    chars: list[str] = []
    for i in range(8):
        code = _take(me, 9 + i * 6, 6, 56)
        chars.append(_CALLSIGN_ALPHABET[code])
    name = "".join(chars).strip()
    return name or None


def decode_frame(data: bytes, ts: float = 0.0) -> Decoded:
    """Decode a 14-byte frame into :class:`Decoded`.

    The 24-bit parity is always verified and reported in
    ``Decoded.crc_ok``; the caller decides whether a failed CRC is
    fatal.  DF17/18 frames are parsed fully; other 112-bit downlink
    formats come back with ``kind="other"``.  Raises ``ValueError``
    only for a wrong byte length, so arbitrary 14-byte payloads never
    raise.
    """
    if len(data) != 14:
        raise ValueError(f"DF17/18 frames are 112 bits (14 bytes), got {len(data) * 8} bits")
    value = int.from_bytes(data, "big")
    df = _take(value, 1, 5, 112)
    valid = crc_ok(data)
    if df not in (17, 18):
        return Decoded(
            ts=ts,
            icao=f"{_take(value, 9, 24, 112):06X}",
            df=df,
            tc=0,
            kind="other",
            crc_ok=valid,
        )
    ca = _take(value, 6, 3, 112)
    icao = f"{_take(value, 9, 24, 112):06X}"
    tc = _take(value, 33, 5, 112)

    if tc == 19:
        me = _take(value, 33, 56, 112)
        vel = decode_velocity(me)
        return Decoded(
            ts=ts,
            icao=icao,
            df=df,
            tc=tc,
            kind="velocity",
            gs_kt=vel.groundspeed,
            track_deg=vel.track,
            vr_fpm=int(vel.vertical_rate) if vel.vertical_rate is not None else None,
            ca=ca,
            crc_ok=valid,
            velocity=vel,
        )

    if tc in (1, 2, 3, 4):
        return Decoded(
            ts=ts,
            icao=icao,
            df=df,
            tc=tc,
            kind="ident",
            callsign=_decode_callsign(_take(value, 33, 56, 112)),
            ca=ca,
            crc_ok=valid,
        )

    if 9 <= tc <= 18 or 20 <= tc <= 22:
        cpr_odd = bool(_take(value, 54, 1, 112))
        cpr_lat = _take(value, 55, 17, 112)
        cpr_lon = _take(value, 72, 17, 112)
        ac = _take(value, 41, 12, 112)
        if 9 <= tc <= 18:
            alt, alt_status = decode_ac_status(ac)
            alt_ft: int | None = round(alt) if alt is not None else None
        else:
            # GNSS height in metres, 12 bits starting at ME bit 9.
            alt_ft = decode_gnss_altitude_metres(ac)
            alt_status = "decoded"
        return Decoded(
            ts=ts,
            icao=icao,
            df=df,
            tc=tc,
            kind="position",
            cpr_odd=cpr_odd,
            cpr_lat=cpr_lat,
            cpr_lon=cpr_lon,
            alt_ft=alt_ft,
            ca=ca,
            crc_ok=valid,
            altitude_status=alt_status,
        )

    return Decoded(ts=ts, icao=icao, df=df, tc=tc, kind="other", ca=ca, crc_ok=valid)
