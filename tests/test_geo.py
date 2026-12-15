from __future__ import annotations

import math

from spoofwatch.geo import EARTH_RADIUS_NM, bearing_deg, destination_point, haversine_nm

FKYS = (3.7226, 11.5533)  # Yaoundé-Nsimalen
FKKD = (4.0064, 9.6947)  # Douala


def test_haversine_fkys_to_fkkd_within_2nm() -> None:
    dist = haversine_nm(*FKYS, *FKKD)
    assert abs(dist - 111.0) <= 2.0


def test_haversine_zero_for_identical_points() -> None:
    assert haversine_nm(*FKYS, *FKYS) == 0.0


def test_haversine_symmetric() -> None:
    assert math.isclose(haversine_nm(*FKYS, *FKKD), haversine_nm(*FKKD, *FKYS), rel_tol=1e-12)


def test_haversine_long_anticipodal_pair() -> None:
    # Opposite points on the equator: half the Earth circumference.
    dist = haversine_nm(0.0, 0.0, 0.0, 180.0)
    assert math.isclose(dist, math.pi * EARTH_RADIUS_NM, rel_tol=1e-9)


def test_bearing_due_north() -> None:
    assert math.isclose(bearing_deg(0.0, 0.0, 10.0, 0.0), 0.0, abs_tol=1e-9)


def test_bearing_due_east() -> None:
    assert math.isclose(bearing_deg(0.0, 0.0, 0.0, 10.0), 90.0, abs_tol=1e-9)


def test_bearing_range_is_0_to_360() -> None:
    b = bearing_deg(*FKYS, *FKKD)
    assert 0.0 <= b < 360.0


def test_destination_point_roundtrip() -> None:
    # Travelling 50 NM on bearing 075 then measuring the distance back must
    # return 50 NM (within floating point tolerance).
    lat2, lon2 = destination_point(*FKYS, 75.0, 50.0)
    back = haversine_nm(lat2, lon2, *FKYS)
    assert math.isclose(back, 50.0, abs_tol=1e-6)


def test_destination_point_bearing_matches() -> None:
    lat2, lon2 = destination_point(*FKYS, 210.0, 120.0)
    assert math.isclose(bearing_deg(*FKYS, lat2, lon2), 210.0, abs_tol=1e-6)


def test_destination_point_zero_distance_is_identity() -> None:
    lat2, lon2 = destination_point(*FKYS, 123.0, 0.0)
    assert math.isclose(lat2, FKYS[0], abs_tol=1e-12)
    assert math.isclose(lon2, FKYS[1], abs_tol=1e-12)


def test_destination_point_longitude_wraps() -> None:
    _, lon2 = destination_point(0.0, 179.0, 90.0, 100.0)
    assert -180.0 <= lon2 <= 180.0
