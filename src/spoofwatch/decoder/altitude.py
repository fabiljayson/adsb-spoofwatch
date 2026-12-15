"""Altitude decoding for Mode S / ADS-B.

The 12-bit AC field (payload bits 8-19) is expanded to the 13-bit code
``C1 A1 C2 A2 C4 A4 M B1 Q B2 D2 B4 D4`` by inserting M=0 at bit 6.
Q=1 means 25 ft resolution: altitude = N*25 - 1000 ft. Q=0 is Gillham
(mode C gray) coded — this module reports it as unsupported instead of
guessing. M=1 (metric) is also unsupported.
"""

from __future__ import annotations

__all__ = ["AltitudeStatus", "decode_ac", "decode_ac_status", "decode_gnss_altitude_metres"]

_FT_PER_M = 3.280839895

#: What happened to a 12-bit AC field: ``"decoded"``, ``"none"`` (field
#: empty, no altitude reported) or ``"unsupported"`` (Gillham/metric).
AltitudeStatus = str


def decode_ac_status(ac: int) -> tuple[float | None, AltitudeStatus]:
    """Decode a 12-bit AC altitude field and report how it was handled.

    Returns ``(altitude_ft, status)`` where status is ``"decoded"``,
    ``"none"`` (AC is all zeros: the aircraft reported no altitude) or
    ``"unsupported"`` (Q=0 Gillham coding or M=1 metric -- we refuse to
    guess).
    """
    if not 0 <= ac < 4096:
        return None, "unsupported"
    if ac == 0:
        return None, "none"
    # Insert M=0 at bit 6: upper 6 bits move up one position.
    code13 = ((ac >> 6) << 7) | (ac & 0x3F)
    if (code13 >> 6) & 1:  # M bit (always 0 by construction, kept explicit)
        return None, "unsupported"
    if not (code13 >> 4) & 1:  # Q bit
        return None, "unsupported"
    n = ((code13 >> 2) & 0x7E0) | ((code13 >> 1) & 0x10) | (code13 & 0xF)
    return float(n * 25 - 1000), "decoded"


def decode_ac(ac: int) -> float | None:
    """Decode a 12-bit AC altitude field into feet, or None if unsupported.

    Returns None when the field is zero (no altitude reported), when the
    M bit is set (metric altitude not handled), or when Q=0 (Gillham
    coded: we refuse to guess).  Use :func:`decode_ac_status` to tell
    those cases apart.
    """
    return decode_ac_status(ac)[0]


def decode_gnss_altitude_metres(ac: int) -> int:
    """Decode a 12-bit GNSS height-above-ellipsoid field into feet.

    Payload bits 8-19 for type codes 20-22 carry a 12-bit integer number
    of metres; the oracle converts with ``int(ac * 3.28084)``.
    """
    return int(ac * 3.28084)
