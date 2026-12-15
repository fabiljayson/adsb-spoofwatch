from __future__ import annotations

import random

import pyModeS
import pytest

from spoofwatch.decoder.adsb import decode_frame
from spoofwatch.decoder.cpr import global_decode
from spoofwatch.sim.encoder import encode_ident, encode_position, encode_velocity

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 "


def _random_callsign(rng: random.Random) -> str:
    length = rng.randint(1, 8)
    return "".join(rng.choice(ALPHABET) for _ in range(length)).strip() or "A"


@pytest.mark.differential
def test_ten_thousand_frames_agree_with_pymodes() -> None:
    rng = random.Random(1090)
    checked = 0

    # ── Identification (2,000 frames) ──
    for _ in range(2000):
        icao = rng.randint(0, 0xFFFFFF)
        callsign = _random_callsign(rng)
        raw = encode_ident(icao, callsign)
        ours = decode_frame(raw)
        oracle = pyModeS.decode(raw.hex().upper())
        assert ours.icao == oracle["icao"]
        assert ours.tc == oracle["typecode"]
        assert ours.callsign == oracle["callsign"]
        checked += 1

    # ── Position (5,000 frames = 2,500 even/odd pairs) ──
    for _ in range(2500):
        icao = rng.randint(0, 0xFFFFFF)
        lat = rng.uniform(-85.0, 85.0)
        lon = rng.uniform(-180.0, 180.0)
        alt_ft = rng.randrange(-1000, 50176, 25)
        even_raw = encode_position(icao, lat, lon, False, alt_ft)
        odd_raw = encode_position(icao, lat, lon, True, alt_ft)
        even = decode_frame(even_raw)
        odd = decode_frame(odd_raw)
        even_oracle = pyModeS.decode(even_raw.hex().upper())
        odd_oracle = pyModeS.decode(odd_raw.hex().upper())
        assert even.icao == even_oracle["icao"]
        assert even.cpr_odd == bool(even_oracle["cpr_format"])
        assert even.cpr_lat == even_oracle["cpr_lat"]
        assert even.cpr_lon == even_oracle["cpr_lon"]
        assert even.alt_ft == even_oracle["altitude"]
        assert odd.alt_ft == odd_oracle["altitude"]
        assert even.alt_ft == alt_ft
        checked += 2

        # Global CPR pair, odd newest (t0 < t1).
        pair_oracle = pyModeS.decode(
            [even_raw.hex().upper(), odd_raw.hex().upper()], timestamps=[0.0, 1.0]
        )
        result = global_decode(
            even.cpr_lat or 0,
            even.cpr_lon or 0,
            odd.cpr_lat or 0,
            odd.cpr_lon or 0,
            even_is_newer=False,
        )
        if pair_oracle[0].get("latitude") is None:
            # pyModeS rejected the pair (NL mismatch at a zone boundary).
            if result is not None:
                # If we accept, it must still be close to the truth.
                from spoofwatch.geo import haversine_nm

                assert haversine_nm(result[0], result[1], lat, lon) < 1.0
            continue
        assert result is not None
        assert result[0] == pytest.approx(pair_oracle[0]["latitude"], abs=1e-5)
        assert result[1] == pytest.approx(pair_oracle[0]["longitude"], abs=1e-5)

    # ── Velocity (3,000 frames) ──
    for _ in range(3000):
        icao = rng.randint(0, 0xFFFFFF)
        gs = rng.uniform(0.0, 900.0)
        track = rng.uniform(0.0, 360.0)
        vr = rng.randrange(64, 16385, 64) * rng.choice([-1, 1])
        raw = encode_velocity(icao, gs, track, vr)
        ours = decode_frame(raw)
        oracle = pyModeS.decode(raw.hex().upper())
        assert ours.icao == oracle["icao"]
        assert ours.vr_fpm == oracle["vertical_rate"]
        assert ours.vr_fpm == vr
        if ours.gs_kt is None:
            assert oracle.get("groundspeed") is None
        else:
            assert abs(ours.gs_kt - oracle["groundspeed"]) <= 1.0
            assert ours.track_deg is not None
            diff = abs((ours.track_deg - oracle["track"] + 180.0) % 360.0 - 180.0)
            assert diff <= 0.1
        checked += 1

    assert checked == 10000
