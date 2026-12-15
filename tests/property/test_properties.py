from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from spoofwatch.decoder.adsb import Decoded, decode_frame
from spoofwatch.decoder.cpr import encode, local_decode
from spoofwatch.decoder.crc import CRC24_POLY, crc_ok
from spoofwatch.geo import haversine_nm


@given(st.binary(min_size=14, max_size=14))
def test_single_bit_flip_is_detected(payload: bytes) -> None:
    value = int.from_bytes(payload, "big")
    for bit in range(112):
        flipped = (value ^ (1 << bit)).to_bytes(14, "big")
        assert not crc_ok(flipped)


@given(st.binary(min_size=14, max_size=14))
def test_crc_remainder_is_24_bit(payload: bytes) -> None:
    from spoofwatch.decoder.crc import crc24

    remainder = crc24(payload)
    assert 0 <= remainder <= 0xFFFFFF


@given(st.binary(min_size=14, max_size=14))
def test_decoder_never_raises_on_random_frames(payload: bytes) -> None:
    decoded = decode_frame(payload)
    assert isinstance(decoded, Decoded)


@given(
    st.floats(min_value=-85.0, max_value=85.0),
    st.floats(min_value=-180.0, max_value=180.0),
    st.booleans(),
)
def test_cpr_encode_local_decode_roundtrip_within_5m(lat: float, lon: float, odd: bool) -> None:
    cpr_lat, cpr_lon = encode(lat, lon, odd)
    frame = Decoded(
        ts=0.0,
        icao="000001",
        df=17,
        tc=11,
        kind="position",
        cpr_odd=odd,
        cpr_lat=cpr_lat,
        cpr_lon=cpr_lon,
        alt_ft=30000,
    )
    result = local_decode(frame, lat, lon)
    assert result is not None
    # Compare in a way that tolerates the antimeridian.
    lat2, lon2 = result
    assert lat2 == lat or abs(lat2 - lat) < 1e-2
    dist_m = haversine_nm(lat, lon, lat2, lon2) * 1852.0
    assert dist_m <= 5.0


def test_polynomial_has_expected_degree() -> None:
    assert CRC24_POLY.bit_length() == 25
