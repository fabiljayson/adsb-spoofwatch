"""Label-preserving attack injection for the simulator.

Six attack types (docs/Product.md, docs/Architecture.md):

* ``TELEPORT``        position frames jump 70-160 NM every second
* ``ICAO_DUPLICATE``  a clone of a real ICAO transmits 100-240 NM away
* ``GHOST_SPAWN``     a new ICAO appears 6-16 NM from the receiver above FL100
* ``ALTITUDE_JUMP``   the aircraft's altitude jumps by 10,000 ft
* ``FLOOD``           the aircraft emits positions at ~50 Hz
* ``INVALID_ICAO``    a new aircraft uses a reserved/unallocated ICAO address

Every attack is scheduled in its own time slot and leaves a ground-truth
label ``{type, icao, t_start, t_end}``.  Attacks only rewrite or add frames
for files; nothing here transmits.
"""

from __future__ import annotations

import random

from spoofwatch.config import Receiver
from spoofwatch.geo import destination_point, haversine_nm
from spoofwatch.sim.encoder import encode_ident, encode_position, encode_velocity
from spoofwatch.sim.traffic import (
    ATTACK_TYPES,
    Aircraft,
    AttackLabel,
    SimFrame,
)

__all__ = ["inject_attack_now", "inject_attacks"]

_SLOT_INDEX = {name: index for index, name in enumerate(ATTACK_TYPES)}
_SLOT_COUNT = len(ATTACK_TYPES)
_INVALID_ICAO = 0x000000
_GHOST_ICAO = 0x0343FE
_FLOOD_RATE_HZ = 50.0


# ── Frame helpers ──────────────────────────────────────────────


def _tc(frame: SimFrame) -> int:
    """Type code from the first ME byte (bits 33-37 of the frame)."""
    return frame.data[4] >> 3


def _is_position(frame: SimFrame) -> bool:
    tc = _tc(frame)
    return 9 <= tc <= 18 or 20 <= tc <= 22


def _is_velocity(frame: SimFrame) -> bool:
    return _tc(frame) == 19


def _slot_start(duration_s: float, attack_type: str) -> float:
    index = _SLOT_INDEX[attack_type]
    return duration_s * (0.15 + 0.12 * index)


def _attack_duration(duration_s: float) -> float:
    return max(4.0, min(40.0, duration_s * 0.10))


def _point_at_range(
    rng: random.Random, receiver: Receiver, min_nm: float, max_nm: float
) -> tuple[float, float]:
    bearing = rng.uniform(0.0, 360.0)
    distance = rng.uniform(min_nm, max_nm)
    return destination_point(receiver.lat, receiver.lon, bearing, distance)


# ── Attacks ────────────────────────────────────────────────────


def _teleport(
    frames: list[SimFrame],
    target: Aircraft,
    rng: random.Random,
    receiver: Receiver,
    t_start: float,
    t_end: float,
    seq: int,
) -> tuple[list[SimFrame], int, AttackLabel]:
    # Drop the true position stream during the attack and velocity shortly
    # before it so the velocity rule does not see a diverging track.
    kept: list[SimFrame] = []
    for frame in frames:
        if frame.icao == target.icao:
            if _is_position(frame) and t_start <= frame.ts < t_end:
                continue
            if _is_velocity(frame) and t_start - 6.0 <= frame.ts < t_end:
                continue
        kept.append(frame)
    frames = kept

    fake_lat, fake_lon = target.position_at(t_start)
    recent: list[tuple[float, float]] = [(fake_lat, fake_lon)]
    t = t_start
    while t < t_end:
        # Jump 70-160 NM, staying inside the receiver's 280 NM range and
        # away from the last few fake positions (so no false duplicate).
        candidate = (fake_lat, fake_lon)
        for _ in range(40):
            bearing = rng.uniform(0.0, 360.0)
            jump = rng.uniform(70.0, 160.0)
            cand_lat, cand_lon = destination_point(fake_lat, fake_lon, bearing, jump)
            if haversine_nm(cand_lat, cand_lon, receiver.lat, receiver.lon) > 280.0:
                continue
            if any(haversine_nm(cand_lat, cand_lon, rlat, rlon) < 60.0 for rlat, rlon in recent):
                continue
            candidate = (cand_lat, cand_lon)
            break
        fake_lat, fake_lon = candidate
        recent.append(candidate)
        recent = recent[-6:]

        even_ts = t
        frames.append(
            SimFrame(
                ts=even_ts,
                icao=target.icao,
                data=encode_position(target.icao, fake_lat, fake_lon, False, target.alt_ft),
                seq=seq,
            )
        )
        seq += 1
        frames.append(
            SimFrame(
                ts=even_ts + 0.15,
                icao=target.icao,
                data=encode_position(target.icao, fake_lat, fake_lon, True, target.alt_ft),
                seq=seq,
            )
        )
        seq += 1
        t += 1.0
    label = AttackLabel("TELEPORT", f"{target.icao:06X}", t_start, t_end)
    return frames, seq, label


def _icao_duplicate(
    frames: list[SimFrame],
    target: Aircraft,
    rng: random.Random,
    receiver: Receiver,
    t_start: float,
    t_end: float,
    seq: int,
) -> tuple[list[SimFrame], int, AttackLabel]:
    true_lat, true_lon = target.position_at(t_start)
    clone_lat, clone_lon = _point_at_range(rng, receiver, 60.0, 240.0)
    for _ in range(40):
        distance = haversine_nm(true_lat, true_lon, clone_lat, clone_lon)
        if 100.0 <= distance <= 240.0:
            break
        clone_lat, clone_lon = _point_at_range(rng, receiver, 60.0, 240.0)

    # Clone emits an even/odd pair every 2 s at a fixed location.
    t = t_start
    while t < t_end:
        frames.append(
            SimFrame(
                ts=t,
                icao=target.icao,
                data=encode_position(target.icao, clone_lat, clone_lon, False, target.alt_ft),
                seq=seq,
            )
        )
        seq += 1
        frames.append(
            SimFrame(
                ts=t + 0.15,
                icao=target.icao,
                data=encode_position(target.icao, clone_lat, clone_lon, True, target.alt_ft),
                seq=seq,
            )
        )
        seq += 1
        t += 2.0
    label = AttackLabel("ICAO_DUPLICATE", f"{target.icao:06X}", t_start, t_end)
    return frames, seq, label


def _altitude_jump(
    frames: list[SimFrame],
    target: Aircraft,
    t_start: float,
    t_end: float,
) -> tuple[list[SimFrame], AttackLabel]:
    offset = 10000 if target.alt_ft <= 28000 else -10000
    new_alt = target.alt_ft + offset
    out: list[SimFrame] = []
    for frame in frames:
        if frame.icao == target.icao and _is_position(frame) and t_start <= frame.ts <= t_end:
            # Same location, time and parity; only the altitude changes.
            lat, lon = target.position_at(frame.ts)
            odd = bool(round(frame.ts / 0.5) % 2)
            data = encode_position(target.icao, lat, lon, odd, new_alt)
            out.append(SimFrame(ts=frame.ts, icao=frame.icao, data=data, seq=frame.seq))
        else:
            out.append(frame)
    label = AttackLabel("ALTITUDE_JUMP", f"{target.icao:06X}", t_start, t_end)
    return out, label


def _flood(
    frames: list[SimFrame],
    target: Aircraft,
    t_start: float,
    t_end: float,
    seq: int,
) -> tuple[list[SimFrame], int, AttackLabel]:
    step = 1.0 / _FLOOD_RATE_HZ
    index = 0
    t = t_start
    while t < t_end:
        lat, lon = target.position_at(t)
        frames.append(
            SimFrame(
                ts=t,
                icao=target.icao,
                data=encode_position(target.icao, lat, lon, bool(index % 2), target.alt_ft),
                seq=seq,
            )
        )
        seq += 1
        index += 1
        t += step
    label = AttackLabel("FLOOD", f"{target.icao:06X}", t_start, t_end)
    return frames, seq, label


def _ghost_spawn(
    frames: list[SimFrame],
    rng: random.Random,
    receiver: Receiver,
    t_start: float,
    t_end: float,
    seq: int,
    start_lat: float,
    start_lon: float,
    callsign: str,
    speed_kt: float,
    track_deg: float,
    alt_ft: int,
) -> tuple[list[SimFrame], int, AttackLabel]:
    ghost = Aircraft(
        icao=_GHOST_ICAO,
        callsign=callsign,
        start_lat=start_lat,
        start_lon=start_lon,
        bearing=track_deg,
        speed_kt=speed_kt,
        alt_ft=alt_ft,
        start_ts=t_start,
    )
    index = 0
    t = t_start
    while t < t_end:
        lat, lon = ghost.position_at(t)
        frames.append(
            SimFrame(
                ts=t,
                icao=ghost.icao,
                data=encode_position(ghost.icao, lat, lon, bool(index % 2), ghost.alt_ft),
                seq=seq,
            )
        )
        seq += 1
        index += 1
        t += 0.5
    k = 0
    while t_start + 0.25 + k < t_end:
        ts = t_start + 0.25 + k
        lat, lon = ghost.position_at(ts)
        frames.append(
            SimFrame(
                ts=ts,
                icao=ghost.icao,
                data=encode_velocity(ghost.icao, ghost.speed_kt, ghost.track_at(ts), 0),
                seq=seq,
            )
        )
        seq += 1
        k += 1
    k = 0
    while t_start + 0.1 + 5.0 * k < t_end:
        ts = t_start + 0.1 + 5.0 * k
        frames.append(
            SimFrame(
                ts=ts,
                icao=ghost.icao,
                data=encode_ident(ghost.icao, ghost.callsign),
                seq=seq,
            )
        )
        seq += 1
        k += 1
    label = AttackLabel("GHOST_SPAWN", f"{ghost.icao:06X}", t_start, t_end)
    return frames, seq, label


def _invalid_icao(
    frames: list[SimFrame],
    rng: random.Random,
    receiver: Receiver,
    t_start: float,
    t_end: float,
    seq: int,
) -> tuple[list[SimFrame], int, AttackLabel]:
    ring_bearing = rng.uniform(0.0, 360.0)
    start_lat, start_lon = destination_point(receiver.lat, receiver.lon, ring_bearing, 250.0)
    to_receiver = (ring_bearing + 180.0) % 360.0
    heading = (to_receiver + rng.uniform(-30.0, 30.0)) % 360.0
    speed_kt = rng.uniform(250.0, 450.0)
    bad = Aircraft(
        icao=_INVALID_ICAO,
        callsign="XX0000",
        start_lat=start_lat,
        start_lon=start_lon,
        bearing=heading,
        speed_kt=speed_kt,
        alt_ft=rng.randrange(15000, 35025, 25),
        start_ts=t_start,
    )
    index = 0
    t = t_start
    while t < t_end:
        lat, lon = bad.position_at(t)
        frames.append(
            SimFrame(
                ts=t,
                icao=bad.icao,
                data=encode_position(bad.icao, lat, lon, bool(index % 2), bad.alt_ft),
                seq=seq,
            )
        )
        seq += 1
        index += 1
        t += 0.5
    k = 0
    while t_start + 0.25 + k < t_end:
        ts = t_start + 0.25 + k
        frames.append(
            SimFrame(
                ts=ts,
                icao=bad.icao,
                data=encode_velocity(bad.icao, bad.speed_kt, bad.track_at(ts), 0),
                seq=seq,
            )
        )
        seq += 1
        k += 1
    label = AttackLabel("INVALID_ICAO", f"{bad.icao:06X}", t_start, t_end)
    return frames, seq, label


# ── Entry point ────────────────────────────────────────────────


def inject_attacks(
    frames: list[SimFrame],
    aircraft: list[Aircraft],
    attack_types: tuple[str, ...],
    rng: random.Random,
    duration_s: float,
    receiver: Receiver,
    *,
    seq_start: int = 0,
) -> tuple[list[SimFrame], list[AttackLabel]]:
    """Rewrite/add frames for the requested attacks and return the labels."""
    seq = seq_start
    labels: list[AttackLabel] = []

    target_slots = _target_slots(aircraft, rng)
    attack_dur = _attack_duration(duration_s)

    for attack_type in ATTACK_TYPES:
        if attack_type not in attack_types:
            continue
        t_start = _slot_start(duration_s, attack_type)
        t_end = min(duration_s - 1.0, t_start + attack_dur)
        frames, seq, label = _apply_attack(
            attack_type,
            frames,
            aircraft,
            target_slots,
            rng,
            receiver,
            t_start,
            t_end,
            seq,
        )
        labels.append(label)

    return frames, labels


def _target_slots(aircraft: list[Aircraft], rng: random.Random) -> dict[str, Aircraft]:
    targets = list(aircraft)
    rng.shuffle(targets)
    return {
        "TELEPORT": targets[0 % len(targets)],
        "ICAO_DUPLICATE": targets[1 % len(targets)],
        "ALTITUDE_JUMP": targets[2 % len(targets)],
        "FLOOD": targets[3 % len(targets)],
    }


def _apply_attack(
    attack_type: str,
    frames: list[SimFrame],
    aircraft: list[Aircraft],
    target_slots: dict[str, Aircraft],
    rng: random.Random,
    receiver: Receiver,
    t_start: float,
    t_end: float,
    seq: int,
) -> tuple[list[SimFrame], int, AttackLabel]:
    if attack_type == "TELEPORT":
        return _teleport(frames, target_slots["TELEPORT"], rng, receiver, t_start, t_end, seq)
    if attack_type == "ICAO_DUPLICATE":
        return _icao_duplicate(
            frames, target_slots["ICAO_DUPLICATE"], rng, receiver, t_start, t_end, seq
        )
    if attack_type == "ALTITUDE_JUMP":
        frames, label = _altitude_jump(frames, target_slots["ALTITUDE_JUMP"], t_start, t_end)
        return frames, seq, label
    if attack_type == "FLOOD":
        return _flood(frames, target_slots["FLOOD"], t_start, t_end, seq)
    if attack_type == "GHOST_SPAWN":
        bearing = rng.uniform(0.0, 360.0)
        dist = rng.uniform(6.0, 16.0)
        spawn_lat, spawn_lon = destination_point(receiver.lat, receiver.lon, bearing, dist)
        heading = (bearing + 180.0 + rng.uniform(-30.0, 30.0)) % 360.0
        return _ghost_spawn(
            frames,
            rng,
            receiver,
            t_start,
            t_end,
            seq,
            spawn_lat,
            spawn_lon,
            callsign="GHOST1",
            speed_kt=rng.uniform(250.0, 420.0),
            track_deg=heading,
            alt_ft=rng.randrange(15000, 35025, 25),
        )
    if attack_type == "INVALID_ICAO":
        return _invalid_icao(frames, rng, receiver, t_start, t_end, seq)
    raise ValueError(f"unknown attack type {attack_type!r}")


def inject_attack_now(
    frames: list[SimFrame],
    aircraft: list[Aircraft],
    attack_type: str,
    rng: random.Random,
    receiver: Receiver,
    t_start: float,
    t_end: float,
    *,
    seq_start: int = 0,
) -> tuple[list[SimFrame], AttackLabel]:
    """Inject a single attack into a pending frame list starting at ``t_start``.

    Unlike :func:`inject_attacks` (which schedules every attack in its own
    time slot), this applies one attack immediately over ``[t_start, t_end)``.
    The caller is responsible for re-sorting the returned frames by
    ``(ts, seq)`` before replaying them.
    """
    if attack_type not in ATTACK_TYPES:
        allowed = ", ".join(ATTACK_TYPES)
        raise ValueError(f"unknown attack type {attack_type!r} (expected one of: {allowed})")
    if not aircraft:
        raise ValueError("cannot inject an aircraft attack without aircraft")
    target_slots = _target_slots(aircraft, rng)
    frames, _, label = _apply_attack(
        attack_type, frames, aircraft, target_slots, rng, receiver, t_start, t_end, seq_start
    )
    return frames, label
