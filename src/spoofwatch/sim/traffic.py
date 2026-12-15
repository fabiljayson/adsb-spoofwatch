"""Synthetic clean traffic around a receiver (docs/Architecture.md flow 3).

Aircraft enter at the 250 NM ring, fly great-circle segments at 250-480 kt,
FL100-FL390, heading within 45 degrees of the receiver so they stay inside
the 300 NM range rule for a 30-minute recording.  Position is emitted at 2 Hz
with alternating parity, velocity at 1 Hz, ident every 5 s; timestamps carry
up to 50 ms of jitter and 1% of frames get a single bit flip (CRC failure).

Output is deterministic for a given seed and is written as MLAT AVR lines
(12 MHz counter) plus a ``<stem>.labels.json`` sidecar.
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass
from pathlib import Path

from spoofwatch.config import Receiver
from spoofwatch.geo import bearing_deg, destination_point
from spoofwatch.sim.encoder import encode_ident, encode_position, encode_velocity

__all__ = [
    "ATTACK_TYPES",
    "Aircraft",
    "AttackLabel",
    "SimFrame",
    "Simulation",
    "avr_line",
    "generate",
    "make_aircraft",
    "write_outputs",
]

ATTACK_TYPES: tuple[str, ...] = (
    "TELEPORT",
    "ICAO_DUPLICATE",
    "GHOST_SPAWN",
    "ALTITUDE_JUMP",
    "FLOOD",
    "INVALID_ICAO",
)

_CALLSIGN_PREFIXES = ("CMR", "KLM", "AFR", "ETH", "KEN", "SWR", "DLA", "SAA", "RAM", "TAP")
_MLAT_RATE = 12_000_000
_BIT_FLIP_PROBABILITY = 0.01
_JITTER_S = 0.05
_CAMEROON_BLOCK_START = 0x034000
_CAMEROON_BLOCK_SIZE = 0x400
_CAMEROON_BLOCK_END = _CAMEROON_BLOCK_START + _CAMEROON_BLOCK_SIZE - 1


@dataclass(frozen=True, slots=True)
class SimFrame:
    """One emitted frame, sorted later by ``(ts, seq)``."""

    ts: float
    icao: int
    data: bytes
    seq: int = 0


@dataclass(frozen=True, slots=True)
class AttackLabel:
    """Ground truth for one injected attack."""

    type: str
    icao: str
    t_start: float
    t_end: float


@dataclass(slots=True)
class Aircraft:
    """A clean trajectory: great-circle from the 250 NM ring toward the receiver."""

    icao: int
    callsign: str
    start_lat: float
    start_lon: float
    bearing: float
    speed_kt: float
    alt_ft: int
    start_ts: float = 0.0

    def position_at(self, t: float) -> tuple[float, float]:
        elapsed = max(0.0, t - self.start_ts)
        distance_nm = self.speed_kt * elapsed / 3600.0
        return destination_point(self.start_lat, self.start_lon, self.bearing, distance_nm)

    def track_at(self, t: float) -> float:
        lat1, lon1 = self.position_at(t)
        lat2, lon2 = self.position_at(t + 1.0)
        if lat1 == lat2 and lon1 == lon2:
            return self.bearing
        return bearing_deg(lat1, lon1, lat2, lon2)


@dataclass(slots=True)
class Simulation:
    """Generated recording and its ground truth."""

    frames: list[SimFrame]
    labels: list[AttackLabel]
    aircraft: list[Aircraft]
    receiver: Receiver
    seed: int
    minutes: float
    aircraft_count: int
    attack_types: tuple[str, ...]

    @property
    def duration_s(self) -> float:
        return self.minutes * 60.0


# ── Building clean traffic ─────────────────────────────────────


def make_aircraft(
    count: int,
    receiver: Receiver,
    rng: random.Random,
    *,
    start_ts: float = 0.0,
) -> list[Aircraft]:
    """Create ``count`` aircraft entering at the 250 NM ring."""
    used: set[int] = set()
    aircraft: list[Aircraft] = []
    for index in range(count):
        icao = _unique_icao(rng, used)
        prefix = _CALLSIGN_PREFIXES[index % len(_CALLSIGN_PREFIXES)]
        callsign = f"{prefix}{rng.randint(100, 999)}"
        ring_bearing = rng.uniform(0.0, 360.0)
        start_lat, start_lon = destination_point(receiver.lat, receiver.lon, ring_bearing, 250.0)
        to_receiver = bearing_deg(start_lat, start_lon, receiver.lat, receiver.lon)
        heading = (to_receiver + rng.uniform(-45.0, 45.0)) % 360.0
        speed_kt = rng.uniform(250.0, 480.0)
        alt_ft = rng.randrange(10000, 39025, 25)
        aircraft.append(
            Aircraft(
                icao=icao,
                callsign=callsign,
                start_lat=start_lat,
                start_lon=start_lon,
                bearing=heading,
                speed_kt=speed_kt,
                alt_ft=alt_ft,
                start_ts=start_ts,
            )
        )
    return aircraft


def _unique_icao(rng: random.Random, used: set[int]) -> int:
    for _ in range(1000):
        icao = _CAMEROON_BLOCK_START + rng.randrange(_CAMEROON_BLOCK_SIZE)
        if icao not in used and icao != _CAMEROON_BLOCK_END:
            used.add(icao)
            return icao
    # Fall back to a deterministic walk over the block.
    for offset in range(_CAMEROON_BLOCK_SIZE):
        icao = _CAMEROON_BLOCK_START + offset
        if icao not in used and icao != _CAMEROON_BLOCK_END:
            used.add(icao)
            return icao
    raise ValueError("no free ICAO addresses left in the simulator block")


def _emit_ident(ac: Aircraft, ts: float, seq: int, callsign: str | None = None) -> SimFrame:
    return SimFrame(
        ts=ts,
        icao=ac.icao,
        data=encode_ident(ac.icao, callsign or ac.callsign),
        seq=seq,
    )


def _emit_position(
    ac: Aircraft,
    ts: float,
    seq: int,
    *,
    lat: float,
    lon: float,
    odd: bool,
    alt_ft: int | None = None,
) -> SimFrame:
    return SimFrame(
        ts=ts,
        icao=ac.icao,
        data=encode_position(
            ac.icao,
            lat,
            lon,
            odd,
            ac.alt_ft if alt_ft is None else alt_ft,
        ),
        seq=seq,
    )


def _emit_velocity(ac: Aircraft, ts: float, seq: int) -> SimFrame:
    return SimFrame(
        ts=ts,
        icao=ac.icao,
        data=encode_velocity(ac.icao, ac.speed_kt, ac.track_at(ts), 0),
        seq=seq,
    )


def emit_clean_aircraft(
    ac: Aircraft,
    duration_s: float,
    rng: random.Random,
    seq_start: int = 0,
) -> list[SimFrame]:
    """Emit clean frames for one aircraft over ``[0, duration_s)``."""
    frames: list[SimFrame] = []
    seq = seq_start

    def jitter(ts: float) -> float:
        return max(0.0, ts + rng.uniform(-_JITTER_S, _JITTER_S))

    # Position: 2 Hz, alternating even/odd, starting even.
    index = 0
    t = 0.0
    while t < duration_s:
        lat, lon = ac.position_at(t)
        frames.append(
            _emit_position(ac, jitter(t), seq, lat=lat, lon=lon, odd=bool(index % 2))
        )
        seq += 1
        index += 1
        t = index * 0.5
    # Velocity: 1 Hz, offset 0.25 s so it interleaves with positions.
    k = 0
    while 0.25 + k < duration_s:
        ts = 0.25 + k
        frames.append(_emit_velocity(ac, jitter(ts), seq))
        seq += 1
        k += 1
    # Identification: every 5 s.
    k = 0
    while 0.1 + 5.0 * k < duration_s:
        frames.append(_emit_ident(ac, jitter(0.1 + 5.0 * k), seq))
        seq += 1
        k += 1
    return frames


# ── Generation ─────────────────────────────────────────────────


def parse_attack_types(text: str) -> tuple[str, ...]:
    """Parse ``all`` or a comma-separated list of attack type names."""
    cleaned = text.strip()
    if cleaned.lower() == "all":
        return ATTACK_TYPES
    names: list[str] = []
    for part in cleaned.split(","):
        name = part.strip().upper()
        if not name:
            continue
        if name not in ATTACK_TYPES:
            allowed = ", ".join(ATTACK_TYPES)
            raise ValueError(f"unknown attack type {name!r}; allowed: {allowed} or 'all'")
        if name not in names:
            names.append(name)
    if not names:
        raise ValueError("no attack types selected; use 'all' or a comma-separated list")
    return tuple(names)


def generate(
    *,
    seed: int = 42,
    minutes: float = 10.0,
    aircraft_count: int = 25,
    attack_types: tuple[str, ...] = ATTACK_TYPES,
    receiver: Receiver,
) -> Simulation:
    """Generate clean traffic and inject the requested attacks."""
    if minutes <= 0:
        raise ValueError("minutes must be positive")
    if aircraft_count < 1:
        raise ValueError("aircraft count must be at least 1")
    from spoofwatch.sim.attacks import inject_attacks

    duration_s = minutes * 60.0
    rng_traffic = random.Random(seed)  # noqa: S311 - deterministic, non-crypto simulation RNG
    aircraft = make_aircraft(aircraft_count, receiver, rng_traffic)

    frames: list[SimFrame] = []
    seq = 0
    for ac in aircraft:
        clean = emit_clean_aircraft(ac, duration_s, rng_traffic, seq_start=seq)
        seq += len(clean)
        frames.extend(clean)

    rng_attacks = random.Random(seed ^ 0x5EED)  # noqa: S311 - deterministic, non-crypto simulation RNG
    frames, labels = inject_attacks(
        frames,
        aircraft,
        attack_types,
        rng_attacks,
        duration_s,
        receiver,
        seq_start=seq,
    )

    # Sort by timestamp, then insertion order, so the output is deterministic.
    frames.sort(key=lambda frame: (frame.ts, frame.seq))

    # 1% single-bit flips (CRC failures) using an independent RNG stream.
    rng_noise = random.Random(seed ^ 0xA5A5A5)  # noqa: S311 - deterministic, non-crypto simulation RNG
    noised: list[SimFrame] = []
    for frame in frames:
        if rng_noise.random() < _BIT_FLIP_PROBABILITY:
            value = int.from_bytes(frame.data, "big") ^ (1 << rng_noise.randrange(112))
            data = value.to_bytes(14, "big")
        else:
            data = frame.data
        noised.append(SimFrame(ts=frame.ts, icao=frame.icao, data=data, seq=frame.seq))
    labels.sort(key=lambda label: (label.t_start, label.type))
    return Simulation(
        frames=noised,
        labels=labels,
        aircraft=aircraft,
        receiver=receiver,
        seed=seed,
        minutes=minutes,
        aircraft_count=aircraft_count,
        attack_types=attack_types,
    )


# ── Serialisation ──────────────────────────────────────────────


def avr_line(frame: SimFrame) -> str:
    """Format one frame as an MLAT AVR line (12 MHz counter)."""
    counter = round(frame.ts * _MLAT_RATE)
    return f"@{counter:012X}{frame.data.hex().upper()};"


def avr_text(sim: Simulation) -> str:
    return "\n".join(avr_line(frame) for frame in sim.frames) + "\n"


def labels_payload(sim: Simulation) -> dict[str, object]:
    return {
        "seed": sim.seed,
        "receiver": [sim.receiver.lat, sim.receiver.lon],
        "minutes": sim.minutes,
        "aircraft": sim.aircraft_count,
        "attacks": [
            {
                "type": label.type,
                "icao": label.icao,
                "t_start": label.t_start,
                "t_end": label.t_end,
            }
            for label in sim.labels
        ],
    }


def write_outputs(sim: Simulation, avr_path: str | Path) -> tuple[Path, Path]:
    """Write the AVR recording and its ``.labels.json`` sidecar."""
    path = Path(avr_path)
    labels_path = path.with_suffix(".labels.json")
    path.write_text(avr_text(sim), encoding="utf-8")
    labels_path.write_text(json.dumps(labels_payload(sim), indent=2) + "\n", encoding="utf-8")
    return path, labels_path


__all__ += ["avr_text", "emit_clean_aircraft", "labels_payload", "parse_attack_types"]
