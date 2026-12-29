"""Compact Position Reporting (CPR) per DO-260B / 1090 MHz Riddle.

NZ = 15, dLat_even = 360/60, dLat_odd = 360/59, 17-bit encoded
fields.  ``nl`` uses the closed-form trig expression with the same
edge handling as the reference (|lat| > 87 -> 1, == 87 -> 2).
"""

from __future__ import annotations

import math
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from spoofwatch.decoder.adsb import Decoded

__all__ = ["encode", "global_decode", "local_decode", "nl"]

_CPR_DENOM = 131072.0  # 2**17
_A = 1.0 - math.cos(math.pi / 30.0)  # 1 - cos(pi/(2*nz)), nz = 15


def nl(lat: float) -> int:
    """Return the longitude-zone count NL for ``lat`` (1..59)."""
    abs_lat = abs(lat)
    if abs_lat > 87.0:
        return 1
    if abs_lat == 87.0:
        return 2
    cos_sq = math.cos(math.radians(abs_lat)) ** 2
    arg = 1.0 - _A / cos_sq
    if arg <= -1.0:
        return 1
    if arg >= 1.0:
        return 59
    value = math.floor(2.0 * math.pi / math.acos(arg))
    return max(1, min(59, int(value)))


def local_decode(frame: Decoded, ref_lat: float, ref_lon: float) -> tuple[float, float] | None:
    """Resolve a single CPR position against a reference position."""
    if frame.cpr_lat is None or frame.cpr_lon is None or frame.cpr_odd is None:
        return None
    cpr_lat = frame.cpr_lat / _CPR_DENOM
    cpr_lon = frame.cpr_lon / _CPR_DENOM
    d_lat = 360.0 / 59 if frame.cpr_odd else 360.0 / 60

    j = math.floor(0.5 + ref_lat / d_lat - cpr_lat)
    lat = d_lat * (j + cpr_lat)

    ni = nl(lat) - (1 if frame.cpr_odd else 0)
    d_lon = 360.0 / ni if ni > 0 else 360.0

    m = math.floor(0.5 + ref_lon / d_lon - cpr_lon)
    lon = d_lon * (m + cpr_lon)

    if abs(lat) > 90.0 or abs(lon) > 180.0:
        return None
    return lat, lon


def global_decode(
    even_lat: int,
    even_lon: int,
    odd_lat: int,
    odd_lon: int,
    *,
    even_is_newer: bool,
) -> tuple[float, float] | None:
    """Resolve an even/odd CPR pair into an absolute position.

    Returns None when the pair fails the NL-equality check or produces
    an out-of-range result (bad pair, not an alert).
    """
    lat_e = even_lat / _CPR_DENOM
    lon_e = even_lon / _CPR_DENOM
    lat_o = odd_lat / _CPR_DENOM
    lon_o = odd_lon / _CPR_DENOM

    j = math.floor(59.0 * lat_e - 60.0 * lat_o + 0.5)

    lat_even = 6.0 * (j % 60 + lat_e)
    lat_odd = (360.0 / 59.0) * (j % 59 + lat_o)

    if lat_even >= 270.0:
        lat_even -= 360.0
    if lat_odd >= 270.0:
        lat_odd -= 360.0

    n_even = nl(lat_even)
    n_odd = nl(lat_odd)
    if n_even != n_odd:
        return None

    if even_is_newer:
        lat = lat_even
        nl_lat = n_even
        n_ = max(nl_lat, 1)
        m = math.floor(lon_e * (nl_lat - 1) - lon_o * nl_lat + 0.5)
        lon = (360.0 / n_) * (m % n_ + lon_e)
    else:
        lat = lat_odd
        nl_lat = n_odd
        n_ = max(nl_lat - 1, 1)
        m = math.floor(lon_e * (nl_lat - 1) - lon_o * nl_lat + 0.5)
        lon = (360.0 / n_) * (m % n_ + lon_o)

    if lon > 180.0:
        lon -= 360.0
    if abs(lat) > 90.0 or abs(lon) > 180.0:
        return None
    return lat, lon


def encode(lat: float, lon: float, odd: bool) -> tuple[int, int]:
    """Encode a position into 17-bit (cpr_lat, cpr_lon) fields.

    The exact inverse of local decoding within the correct zone:
    ``local_decode(encode(p), ref=p)`` returns p (property-tested
    within 5 m).
    """
    d_lat = 360.0 / 59 if odd else 360.0 / 60
    yz = math.floor(_CPR_DENOM * (lat % d_lat) / d_lat + 0.5) % 131072

    ni = nl(lat) - (1 if odd else 0)
    d_lon = 360.0 / ni if ni > 0 else 360.0
    xz = math.floor(_CPR_DENOM * (lon % d_lon) / d_lon + 0.5) % 131072

    return int(yz), int(xz)
