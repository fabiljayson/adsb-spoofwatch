"""Great-circle geometry helpers used across SpoofWatch.

All distances are in nautical miles (NM), bearings in degrees clockwise from
true north, coordinates in decimal degrees (WGS84, as reported by ADS-B).
"""

from __future__ import annotations

import math

__all__ = ["EARTH_RADIUS_NM", "bearing_deg", "destination_point", "haversine_nm"]

# IUGG mean Earth radius, 6371.0088 km, expressed in nautical miles.
EARTH_RADIUS_NM = 6371.0088 / 1.852


def haversine_nm(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Return the great-circle distance between two points in nautical miles."""
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    d_phi = math.radians(lat2 - lat1)
    d_lambda = math.radians(lon2 - lon1)
    a = math.sin(d_phi / 2.0) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(d_lambda / 2.0) ** 2
    return 2.0 * EARTH_RADIUS_NM * math.asin(min(1.0, math.sqrt(a)))


def bearing_deg(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Return the initial (forward) bearing from point 1 to point 2, in degrees [0, 360)."""
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    d_lambda = math.radians(lon2 - lon1)
    y = math.sin(d_lambda) * math.cos(phi2)
    x = math.cos(phi1) * math.sin(phi2) - math.sin(phi1) * math.cos(phi2) * math.cos(d_lambda)
    return math.degrees(math.atan2(y, x)) % 360.0


def destination_point(
    lat: float, lon: float, bearing: float, distance_nm: float
) -> tuple[float, float]:
    """Return the point reached by travelling `distance_nm` on a great circle from (lat, lon).

    `bearing` is the initial bearing in degrees clockwise from true north.
    """
    delta = distance_nm / EARTH_RADIUS_NM
    theta = math.radians(bearing)
    phi1 = math.radians(lat)
    lambda1 = math.radians(lon)

    sin_phi2 = math.sin(phi1) * math.cos(delta) + math.cos(phi1) * math.sin(delta) * math.cos(theta)
    # Guard against floating point pushing sin_phi2 outside [-1, 1].
    phi2 = math.asin(max(-1.0, min(1.0, sin_phi2)))
    lambda2 = lambda1 + math.atan2(
        math.sin(theta) * math.sin(delta) * math.cos(phi1),
        math.cos(delta) - math.sin(phi1) * sin_phi2,
    )
    lat2 = math.degrees(phi2)
    lon2 = (math.degrees(lambda2) + 540.0) % 360.0 - 180.0
    return lat2, lon2
