"""Per-ICAO aircraft state and CPR position resolution.

One :class:`AircraftState` exists per ICAO address.  Position messages are
resolved to a fix with CPR global decoding (opposite-parity frame up to 10 s
old) or local decoding (reference = last fix up to 30 s old).  Local decoding
against the receiver is deliberately not used: a single frame carries no
range information, so a target at 250 NM would alias to a plausible-looking
position inside 180 NM and poison the track.  Fixes that jump more than
1,500 NM from the previous fix are rejected as CPR ambiguity, not alerted.

States are kept in an LRU map capped at ``limits.max_aircraft`` entries, and a
track that is silent for longer than ``tracker.stale_timeout_s`` restarts as a
new track when it reappears.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any

from spoofwatch.config import Receiver, SpoofwatchConfig
from spoofwatch.decoder.adsb import Decoded
from spoofwatch.decoder.cpr import global_decode, local_decode
from spoofwatch.geo import haversine_nm

__all__ = ["AircraftState", "Fix", "Tracker", "VelFix"]


@dataclass(frozen=True, slots=True)
class Fix:
    """A resolved position fix."""

    ts: float
    lat: float
    lon: float
    alt_ft: int | None = None


@dataclass(frozen=True, slots=True)
class VelFix:
    """A reported velocity sample."""

    ts: float
    gs_kt: float | None = None
    track_deg: float | None = None
    vr_fpm: int | None = None


@dataclass(slots=True)
class AircraftState:
    """Mutable state of one aircraft (Architecture.md data model)."""

    icao: str
    callsign: str | None = None
    last_even: Decoded | None = None
    last_odd: Decoded | None = None
    positions: deque[Fix] = field(default_factory=lambda: deque(maxlen=120))
    velocities: deque[VelFix] = field(default_factory=lambda: deque(maxlen=60))
    msg_times: deque[float] = field(default_factory=lambda: deque(maxlen=64))
    first_seen: float = 0.0
    last_seen: float = 0.0
    rule_mem: dict[str, dict[str, Any]] = field(default_factory=dict)

    def reset(self, ts: float) -> None:
        """Restart the track (stale timeout) while keeping the object identity."""
        self.callsign = None
        self.last_even = None
        self.last_odd = None
        self.positions.clear()
        self.velocities.clear()
        self.msg_times.clear()
        self.rule_mem.clear()
        self.first_seen = ts
        self.last_seen = ts


class Tracker:
    """Build and update per-ICAO tracks."""

    def __init__(self, config: SpoofwatchConfig, receiver: Receiver | None) -> None:
        self._config = config
        self._receiver = receiver
        limits = config.limits
        tracker = config.tracker
        self._max_aircraft = int(limits.get("max_aircraft", 20_000))
        self._max_positions = int(limits.get("max_positions_per_track", 120))
        self._max_velocities = int(limits.get("max_velocities_per_track", 60))
        self._max_msg_times = int(limits.get("max_msg_times_per_track", 64))
        self._pair_max_s = float(tracker.get("cpr_pair_max_s", 10.0))
        self._ref_max_age_s = float(tracker.get("local_ref_max_age_s", 30.0))
        self._ambiguity_guard_nm = float(tracker.get("ambiguity_guard_nm", 1500.0))
        self._stale_timeout_s = float(tracker.get("stale_timeout_s", 60.0))
        self._states: OrderedDict[str, AircraftState] = OrderedDict()
        self.evictions = 0

    # ── State access ───────────────────────────────────────────

    def __len__(self) -> int:
        return len(self._states)

    def states(self) -> dict[str, AircraftState]:
        return dict(self._states)

    def get(self, icao: str) -> AircraftState | None:
        return self._states.get(icao)

    def _get_state(self, icao: str, ts: float) -> AircraftState:
        state = self._states.get(icao)
        if state is not None:
            self._states.move_to_end(icao)
            if ts - state.last_seen > self._stale_timeout_s:
                state.reset(ts)
            return state
        while len(self._states) >= self._max_aircraft:
            self._states.popitem(last=False)
            self.evictions += 1
        state = AircraftState(
            icao=icao,
            positions=deque(maxlen=self._max_positions),
            velocities=deque(maxlen=self._max_velocities),
            msg_times=deque(maxlen=self._max_msg_times),
            first_seen=ts,
            last_seen=ts,
        )
        self._states[icao] = state
        return state

    # ── Update from one decoded message ────────────────────────

    def update(self, decoded: Decoded) -> tuple[AircraftState, Fix | None]:
        """Update the track with one decoded message and return the new fix."""
        ts = decoded.ts
        state = self._get_state(decoded.icao, ts)
        state.last_seen = max(state.last_seen, ts)

        if decoded.kind == "ident" and decoded.callsign:
            state.callsign = decoded.callsign
        elif decoded.kind == "velocity":
            state.velocities.append(
                VelFix(
                    ts=ts,
                    gs_kt=decoded.gs_kt,
                    track_deg=decoded.track_deg,
                    vr_fpm=decoded.vr_fpm,
                )
            )
        elif decoded.kind == "position":
            state.msg_times.append(ts)
            fix = self._resolve_fix(state, decoded)
            if fix is not None:
                state.positions.append(fix)
            return state, fix
        return state, None

    # ── CPR resolution ─────────────────────────────────────────

    def _resolve_fix(self, state: AircraftState, decoded: Decoded) -> Fix | None:
        if decoded.cpr_lat is None or decoded.cpr_lon is None or decoded.cpr_odd is None:
            return None
        if decoded.cpr_odd:
            state.last_odd = decoded
        else:
            state.last_even = decoded

        prev = state.positions[-1] if state.positions else None
        result = self._global(state, decoded)
        if result is None:
            result = self._local(state, decoded, prev)
        if result is None:
            return None
        lat, lon = result
        if prev is not None:
            # Cheap conservative screen: both coordinate deltas below 1000 NM
            # imply a great-circle distance under 1415 NM, below the guard.
            dlat_nm = abs(lat - prev.lat) * 60.0
            dlon = abs(lon - prev.lon)
            if dlon > 180.0:
                dlon = 360.0 - dlon
            far_box = not (dlat_nm < 1000.0 and dlon * 60.0 < 1000.0)
            if far_box and haversine_nm(prev.lat, prev.lon, lat, lon) > self._ambiguity_guard_nm:
                return None
        return Fix(ts=decoded.ts, lat=lat, lon=lon, alt_ft=decoded.alt_ft)

    def _global(self, state: AircraftState, decoded: Decoded) -> tuple[float, float] | None:
        other = state.last_even if decoded.cpr_odd else state.last_odd
        if other is None or abs(decoded.ts - other.ts) > self._pair_max_s:
            return None
        if other.cpr_lat is None or other.cpr_lon is None or other.cpr_odd is None:
            return None
        if decoded.cpr_odd:
            even, odd = other, decoded
        else:
            even, odd = decoded, other
        assert even.cpr_lat is not None and even.cpr_lon is not None
        assert odd.cpr_lat is not None and odd.cpr_lon is not None
        return global_decode(
            even.cpr_lat,
            even.cpr_lon,
            odd.cpr_lat,
            odd.cpr_lon,
            even_is_newer=not decoded.cpr_odd,
        )

    def _local(
        self, state: AircraftState, decoded: Decoded, prev: Fix | None
    ) -> tuple[float, float] | None:
        del state
        if prev is None or decoded.ts - prev.ts > self._ref_max_age_s:
            return None
        return local_decode(decoded, prev.lat, prev.lon)
