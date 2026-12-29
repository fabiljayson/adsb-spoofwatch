# Architecture: ADS-B SpoofWatch

## Components

| Component | Module | Responsibility |
|---|---|---|
| Reader | `spoofwatch/io/reader.py` | Streams lines from a file or stdin, parses AVR (`*HEX;`), MLAT AVR (`@TTTTTTTTTTTTHEX;`) and `epoch HEX` formats, enforces limits, yields `RawFrame(ts, bytes)` |
| Live reader | `spoofwatch/io/live.py` | TCP client for dump1090/readsb feeds: Beast binary (30005), SBS-1 (30003), hex lines; auto-detect; timestamps from local monotonic clock |
| CRC | `spoofwatch/decoder/crc.py` | CRC-24 with generator `0x1FFF409`, table-driven; returns remainder (0 = valid for DF17) |
| Decoder | `spoofwatch/decoder/adsb.py` | DF, CA, ICAO, TC dispatch; identification, airborne position (raw CPR + altitude), velocity |
| CPR | `spoofwatch/decoder/cpr.py` | `nl(lat)`, `global_decode(even, odd)`, `local_decode(frame, ref_lat, ref_lon)`, `encode(lat, lon, odd)` |
| Encoder | `spoofwatch/sim/encoder.py` | Builds valid DF17 frames (ident, position, velocity) for the simulator |
| Simulator | `spoofwatch/sim/traffic.py`, `attacks.py` | Clean trajectories + attack injection, writes AVR + `labels.json` |
| Tracker | `spoofwatch/track/tracker.py` | Per-ICAO `AircraftState`, CPR pairing, track history ring buffer |
| Detectors | `spoofwatch/detect/rules/*.py` | One class per rule implementing `Rule.observe(event, state) -> list[Alert]` |
| Scorer | `spoofwatch/detect/score.py` | Aggregates alerts into track risk 0-100 |
| Evaluator | `spoofwatch/eval/harness.py` | Runs simulator × N seeds, matches alerts to labels, computes metrics |
| Reporters | `spoofwatch/report/{table,jsonl,html}.py` | Output adapters |
| CLI | `spoofwatch/cli.py` | `decode`, `simulate`, `analyze`, `evaluate` |

## Data model

```python
@dataclass(frozen=True, slots=True)
class RawFrame:   ts: float; data: bytes            # 14 bytes for DF17

@dataclass(frozen=True, slots=True)
class Decoded:    ts: float; icao: str; df: int; tc: int; kind: Literal["ident","position","velocity","other"]
                  callsign: str | None; cpr_odd: bool | None; cpr_lat: int | None; cpr_lon: int | None
                  alt_ft: int | None; gs_kt: float | None; track_deg: float | None; vr_fpm: int | None

@dataclass(slots=True)
class AircraftState:
    icao: str; callsign: str | None
    last_even: Decoded | None; last_odd: Decoded | None
    positions: deque[Fix]          # (ts, lat, lon, alt_ft), maxlen 120
    velocities: deque[VelFix]      # (ts, gs_kt, track_deg, vr_fpm), maxlen 60
    msg_times: deque[float]        # for FLOOD, maxlen 64
    first_seen: float; last_seen: float

@dataclass(frozen=True, slots=True)
class Alert:      ts: float; icao: str; rule: RuleId; severity: Literal["low","medium","high"]
                  score: int; evidence: dict[str, float | str]     # e.g. {"implied_kt": 4210.5, "dist_nm": 58.4, "dt_s": 50}

# labels.json (simulator ground truth)
{"seed": 42, "receiver": [3.7226, 11.5533],
 "attacks": [{"type": "TELEPORT", "icao": "0340A1", "t_start": 600.0, "t_end": 660.0}, ...]}
```

## Key flows

1. **Analyse a file**: reader yields frames → CRC check (failures counted per 10 s window for `CRC_STORM`) → decoder → tracker updates state; when a new fix is produced, every rule's `observe` runs → alerts collected → scorer → reporters.
2. **CPR fix**: on a position message, if the opposite-parity frame for the same ICAO is ≤ 10 s old and both frames give the same NL for the computed lat, do global decode; otherwise, if the aircraft has a fix < 30 s old (or a receiver is set and the frame is within 180 NM), do local decode. Reject results that move > 1,500 NM (decode ambiguity guard, not an alert).
3. **Simulate**: pick N aircraft entering at the 250 NM ring at random bearings, fly great-circle segments at 250-480 kt, FL100-FL390, emit position at 2 Hz alternating even/odd, velocity at 1 Hz, ident every 5 s, with ±50 ms jitter and 1% bit-flip noise. Then inject attacks on the timeline and write labels.
4. **Evaluate**: an alert counts as a true positive when rule matches label type, ICAO matches and `t_start - 2 s ≤ alert.ts ≤ t_end + 10 s`.

## Diagram

```mermaid
flowchart LR
    subgraph Input
        F[AVR / MLAT file, stdin or --listen feed]
        S[Simulator<br/>traffic + attacks]
    end
    F --> R[Reader<br/>limits + format parse]
    S -->|frames .avr| R
    S -->|labels.json| E[Evaluator]
    R --> C[CRC-24]
    C -->|valid| D[Decoder<br/>DF17 / TC dispatch]
    C -->|invalid count| W[CRC window]
    D --> P[CPR global / local]
    P --> T[Tracker<br/>per-ICAO state]
    D --> T
    T --> X[Detectors x9]
    W --> X
    X --> SC[Scorer 0-100]
    SC --> O1[Rich table]
    SC --> O2[JSONL alerts]
    SC --> O3[report.html]
    SC --> E
    E --> M[Precision / Recall / FPR]
```

## Folder structure

```
adsb-spoofwatch/
├── README.md  LICENSE  pyproject.toml  spoofwatch.toml
├── Design.md  Agents.md            # written by Jayson, never by the agent
├── src/spoofwatch/
│   ├── cli.py  config.py  geo.py   # haversine, bearing, destination point, NM constants
│   ├── io/{reader.py, live.py}
│   ├── decoder/{crc.py, adsb.py, cpr.py, altitude.py, velocity.py, icao_blocks.py}
│   ├── sim/{encoder.py, traffic.py, attacks.py}
│   ├── track/tracker.py
│   ├── detect/{base.py, score.py, rules/{teleport.py, velocity_mismatch.py, altitude_jump.py,
│   │          icao_duplicate.py, out_of_range.py, ghost_spawn.py, flood.py, invalid_icao.py, crc_storm.py}}
│   ├── eval/harness.py
│   └── report/{table.py, jsonl.py, html.py, templates/report.html.j2}
├── tests/{unit/, property/, differential/, eval/, fixtures/riddle_vectors.json}
├── samples/                        # small committed sample (< 1 MB)
├── docs/  (Product, Architecture, Deployment, security, Accessibility, sample/report.html, assets/)
└── .github/workflows/{ci.yml, pages.yml, release.yml}
```

## Tech choices and trade-offs

| Choice | Why | Trade-off |
|---|---|---|
| Python, no runtime pyModeS | Shows protocol understanding; easy to read | Slower than C; fine for files (target > 50k frames/s) |
| pyModeS as test oracle | Independent reference for differential testing | Dev-only dependency |
| Rules, not ML | Explainable alerts with evidence; baseline for thesis | Misses subtle, physically consistent spoofs (documented) |
| Simulator with our own encoder | Labelled data without an SDR or licences; reproducible | Synthetic traffic is cleaner than reality; mitigate with jitter and bit flips |
| Single-file HTML (inline CSS, SVG map) | Works offline, easy to host on Pages, no CDN | No slippy map tiles; SVG equirectangular plot around receiver instead |
| Typer + Rich | Fast, good help text, `NO_COLOR` support | Rich must be configured to avoid colour-only meaning |

## Hard parts and how to solve them

1. **CPR decoding.** Implement exactly per the 1090 MHz Riddle / DO-260B: `NZ = 15`, `dLat_even = 360/60`, `dLat_odd = 360/59`, latitude index `j = floor(59·latE − 60·latO + 0.5)`, check `NL(latE) == NL(latO)` else discard pair, longitude with `ni = max(NL(lat) − odd, 1)`. Implement `NL` with the closed-form formula, and test it at the zone transition latitudes (e.g. 10.47047130°, 59.95459277°, 87.0°). Use the most recent frame's parity for the final position.
2. **Encoder that is the exact inverse.** Encoding CPR: `yz = floor(2^17 · mod(lat, dLat)/dLat + 0.5)`, same for lon with `dLon = 360/max(NL(rlat)−odd,1)`, mask to 17 bits. Property test: `decode(encode(p)) ≈ p` within 5 m for random points in ±85° lat.
3. **Altitude.** Q-bit=1 → `N·25 − 1000` ft from the 11 remaining bits; Q-bit=0 (Gillham) → mark unsupported and skip rather than guess.
4. **Velocity.** Subtype 1/2: signed E-W and N-S components (`v − 1`, ×4 for supersonic subtype 2), `gs = hypot`, `track = atan2(vew, vns) mod 360`, vertical rate `(vr − 1)·64` with sign bit.
5. **False positives from noise.** A single bit flip that passes CRC is rare but a bad CPR pair is common. Mitigations: require two consecutive violations for `TELEPORT` and `VELOCITY_MISMATCH`, use median over a 10 s window, ignore fixes from local decoding with reference older than 30 s.
6. **ICAO_DUPLICATE vs TELEPORT.** A clone produces alternating positions from two places. Detect by clustering the last 10 fixes for an ICAO into two groups > 50 NM apart that both persist; that suppresses the TELEPORT alert in favour of the more specific DUPLICATE.
7. **Timestamps.** AVR files without timestamps: assign synthetic times at the file's nominal rate and disable time-based rules, with a warning. MLAT AVR uses a 12 MHz counter: `ts = counter / 12e6`.

## Testing strategy

- **Unit**: CRC on known good and bad frames; each decoder field on 1090 Riddle vectors (`8D4840D6202CC371C32CE0576098` → `KLM1023`; even `8D40621D58C382D690C8AC2863A7` + odd `8D40621D58C386435CC412692AD6`, 38,000 ft: global decode gives 52.26578°, 3.93891° when the odd frame is newest, and 52.25720°, 3.91937° when the even frame is newest (also the local-decode result with reference 52.0°, 4.0°); `8D485020994409940838175B284F` → 159 kt, 182.88°, −832 ft/min). NL transition check: `NL(10.47047) = 59`, `NL(10.4705) = 58`; at FKYS (3.72°) `NL = 59`.
- **pyModeS version note**: pin `pyModeS>=3.7,<4`. v3 removed the v2 `pyModeS.adsb.*` functions; use `pyModeS.decode(msg)` for fields, `pyModeS.decode([even, odd], timestamps=[t0, t1])` for global CPR, and `pyModeS.decode(msg, reference=(lat, lon))` for local CPR. Keys: `icao`, `typecode`, `callsign`, `altitude`, `cpr_format`, `cpr_lat`, `cpr_lon`, `latitude`, `longitude`, `groundspeed`, `track`, `vertical_rate`, `crc_valid`.
- **Property (Hypothesis)**: encode/decode round trip; reader never raises on arbitrary text; CRC detects every single-bit flip.
- **Differential**: 10,000 simulator frames decoded by SpoofWatch and pyModeS must agree.
- **Rules**: positive and negative case per rule using small hand-built `AircraftState` sequences.
- **Evaluation (`-m eval`)**: 20 seeds, asserts recall and FP targets from Product.md.
- **CLI**: Typer `CliRunner` smoke tests for each command, including `--no-color` and invalid input exit codes.
- **Performance**: a benchmark test asserts ≥ 50k frames/s on CI hardware (marked `slow`, non-blocking).
