from __future__ import annotations

from typing import Any

import pytest

from spoofwatch.decoder.adsb import Decoded, decode_frame, parse_hex
from spoofwatch.decoder.cpr import encode, global_decode, local_decode, nl


def _pos(frame_hex: str) -> Decoded:
    d = decode_frame(parse_hex(frame_hex))
    assert d.kind == "position"
    return d


def test_nl_transition_latitudes(vectors: dict[str, Any]) -> None:
    for item in vectors["nl"]:
        assert nl(item["lat"]) == item["nl"]


@pytest.mark.parametrize(
    ("lat", "expected"),
    [
        (0.0, 59),
        (-10.47047, 59),
        (-10.4705, 58),
        (86.9999, 2),
        (87.0, 2),
        (87.0001, 1),
        (-87.5, 1),
        (90.0, 1),
        (-90.0, 1),
    ],
)
def test_nl_edges(lat: float, expected: int) -> None:
    assert nl(lat) == expected


def test_global_decode_odd_newest(vectors: dict[str, Any]) -> None:
    pos = vectors["position"]
    even = _pos(pos["even"])
    odd = _pos(pos["odd"])
    assert even.cpr_lat is not None and even.cpr_lon is not None
    assert odd.cpr_lat is not None and odd.cpr_lon is not None
    result = global_decode(
        even.cpr_lat, even.cpr_lon, odd.cpr_lat, odd.cpr_lon, even_is_newer=False
    )
    assert result is not None
    lat, lon = result
    want_lat, want_lon = pos["global_odd_newest"]
    assert lat == pytest.approx(want_lat, abs=1e-4)
    assert lon == pytest.approx(want_lon, abs=1e-4)


def test_global_decode_even_newest(vectors: dict[str, Any]) -> None:
    pos = vectors["position"]
    even = _pos(pos["even"])
    odd = _pos(pos["odd"])
    assert even.cpr_lat is not None and even.cpr_lon is not None
    assert odd.cpr_lat is not None and odd.cpr_lon is not None
    result = global_decode(even.cpr_lat, even.cpr_lon, odd.cpr_lat, odd.cpr_lon, even_is_newer=True)
    assert result is not None
    lat, lon = result
    want_lat, want_lon = pos["global_even_newest"]
    assert lat == pytest.approx(want_lat, abs=1e-4)
    assert lon == pytest.approx(want_lon, abs=1e-4)


def test_local_decode_even_frame(vectors: dict[str, Any]) -> None:
    pos = vectors["position"]
    even = _pos(pos["even"])
    ref = pos["local_even_ref"]["reference"]
    want = pos["local_even_ref"]["position"]
    result = local_decode(even, ref[0], ref[1])
    assert result is not None
    assert result[0] == pytest.approx(want[0], abs=1e-4)
    assert result[1] == pytest.approx(want[1], abs=1e-4)


def test_local_decode_without_cpr_returns_none() -> None:
    ident = decode_frame(parse_hex("8D4840D6202CC371C32CE0576098"))
    assert local_decode(ident, 52.0, 4.0) is None


def test_global_decode_rejects_inconsistent_pair() -> None:
    # Two even/odd values far apart in latitude fail the NL equality check.
    cpr_even = encode(52.2572, 3.9194, False)
    cpr_odd = encode(80.0, 151.0, True)
    result = global_decode(cpr_even[0], cpr_even[1], cpr_odd[0], cpr_odd[1], even_is_newer=True)
    assert result is None


def test_global_decode_wraps_negative_longitude() -> None:
    lat, lon = 40.0, -74.0
    e = encode(lat, lon, False)
    o = encode(lat, lon, True)
    result = global_decode(e[0], e[1], o[0], o[1], even_is_newer=True)
    assert result is not None
    assert result[0] == pytest.approx(lat, abs=1e-4)
    assert result[1] == pytest.approx(lon, abs=1e-4)


def test_global_decode_near_antimeridian() -> None:
    lat, lon = 10.0, 179.9
    e = encode(lat, lon, False)
    o = encode(lat, lon, True)
    result = global_decode(e[0], e[1], o[0], o[1], even_is_newer=True)
    assert result is not None
    assert result[0] == pytest.approx(lat, abs=1e-4)
    assert result[1] == pytest.approx(lon, abs=1e-3)


def test_encode_fields_are_17_bit() -> None:
    e = encode(52.2572, 3.9194, False)
    assert all(0 <= v < 131072 for v in e)
