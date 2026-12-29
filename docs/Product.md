# Product: ADS-B SpoofWatch

## Problem

ADS-B is the backbone of modern air-traffic surveillance, and in Central Africa (ASECNA airspace) it is increasingly used where radar coverage is thin. The protocol has no authentication: a $30 SDR plus open-source tools can inject ghost aircraft, clone a real aircraft's ICAO address or replay old traffic. Research has shown the attacks for over a decade, but there are few small, readable, open tools that a student, a receiver hobbyist or an airport security analyst can run on a recording to answer: "which of these tracks are physically impossible?"

## Target users

1. **Aviation cybersecurity students and researchers** who want a transparent baseline before trying ML detectors.
2. **ADS-B feeders / hobbyists** (dump1090, FlightAware, ADSBexchange feeders) who want to sanity-check their own data.
3. **SOC / OT security analysts** at airports who need alerts in JSON for a SIEM.
4. **Recruiters and reviewers** looking at the repo: they must understand it in 60 seconds from the README and the sample report.

## User stories

- As a researcher, I can decode any DF17 frame from the command line and see every field so that I can verify my understanding of the protocol.
- As a feeder, I can run `spoofwatch analyze` on a dump1090 recording and get a ranked list of suspicious aircraft with reasons.
- As an analyst, I can export alerts as JSON Lines with ICAO, rule id, timestamp, evidence and score, and ingest them into a SIEM.
- As a student, I can generate a labelled dataset of clean and attacked traffic around a chosen airport, reproducibly from a seed.
- As a maintainer, I can run `spoofwatch evaluate` and see precision/recall per attack type, so I notice when a change makes detection worse.
- As a screen-reader user, I can read the HTML report's findings without needing the map.

## Must-have scope (today)

| Area | Must have |
|---|---|
| Decoder | CRC-24, DF17/18, TC 1-4 identification, TC 9-18 airborne position + altitude, TC 19 velocity (subtypes 1-2) |
| CPR | Global decode (even+odd pair, ≤10 s apart, same zone NL) and local decode (reference within 180 NM) |
| Tracker | Per-ICAO state, track segments, stale timeout 60 s |
| Detectors | All 9 rules listed below, configurable thresholds in `spoofwatch.toml` |
| Simulator | Clean traffic + 6 attack types, writes AVR file + `labels.json` |
| Evaluation | Per-attack precision/recall + clean-traffic FP rate, printed as table |
| Output | Rich table, JSONL, single-file HTML report |
| Quality | ≥ 90% line coverage on `decoder/` and `cpr.py`, differential test vs pyModeS |

Detection rules: `TELEPORT` (implied speed > 1,000 kt), `VELOCITY_MISMATCH` (reported vs position-derived speed differs > 150 kt or track > 45° over ≥ 10 s), `ALTITUDE_JUMP` (> 10,000 ft/min or disagreement with reported vertical rate > 4,000 ft/min), `ICAO_DUPLICATE` (same ICAO, positions > 50 NM apart within 5 s), `OUT_OF_RANGE` (> 300 NM from receiver, radio horizon), `GHOST_SPAWN` (track first seen < 20 NM from receiver above FL100), `FLOOD` (> 10 position msgs/s for one ICAO), `INVALID_ICAO` (000000, FFFFFF or unallocated block), `CRC_STORM` (> 30% CRC failures in a 10 s window).

### Done-by-tonight checklist

- [ ] `spoofwatch decode` prints callsign, position, altitude, velocity for the 1090 Riddle reference frames
- [ ] CPR global + local decoding pass reference vectors and the pyModeS differential test
- [ ] Tracker builds tracks from a 30-minute simulated file in under 5 s
- [ ] All 9 detection rules implemented, each with at least one positive and one negative unit test
- [ ] Simulator generates clean traffic and 6 labelled attacks from a seed (deterministic output)
- [ ] `spoofwatch evaluate` meets targets: recall ≥ 0.90 on TELEPORT, ICAO_DUPLICATE, FLOOD, GHOST_SPAWN; FP rate < 2% on clean traffic
- [ ] JSONL alerts + accessible single-file HTML report generated
- [ ] Input hardening: malformed lines are counted and skipped, never crash; file size and line length limits
- [ ] CLI `--no-color` works and no meaning is carried by colour alone
- [ ] CI green on GitHub Actions (lint, type check, tests, pip-audit)
- [ ] README with demo GIF/screenshot and sample report published path
- [ ] All docs updated to match the code

## Stretch goals

- [x] Live TCP input from dump1090/readsb feeds (Beast 30005, SBS-1 30003, hex lines)
- [x] Beast binary format parser (14-byte Mode-S long frames; RSSI byte consumed, MLAT timestamps ignored in favour of local clock)
- Replay attack detector (same frame sequence re-seen with time offset)
- Leaflet map with track animation in the report
- Docker image published to GHCR

## Out of scope

- Any RF transmission or transmitter code (illegal and unnecessary)
- Demodulating raw IQ samples (we start from hex frames)
- Mode A/C, ACARS, UAT 978 MHz
- Cryptographic authentication schemes for ADS-B
- Production SIEM connectors

## Success criteria

- A reviewer can clone, install and run the 4 README commands in under 5 minutes.
- Decoder agrees with pyModeS on 100% of 10,000 generated valid frames (position to 1e-5°, speed to 1 kt).
- Evaluation targets above are met and enforced in CI by the `eval` marker.
- Sample `report.html` is published via GitHub Pages and linked in the README.

## Hour-by-hour plan (about 7 hours)

| Hour | Work |
|---|---|
| 0:00-1:00 | Scaffold (pyproject, src layout, Typer CLI, Ruff, mypy, pytest). CRC-24 + frame parsing + DF/TC dispatch. Reference vectors as tests. |
| 1:00-2:15 | CPR global and local decoding, NL function, altitude decoding, velocity decoding. Differential test vs pyModeS. `decode` command. |
| 2:15-3:15 | Encoder (inverse of decoder) + simulator: clean great-circle trajectories around FKYS, 2 msgs/s position, 1/s velocity, 0.2/s ident. |
| 3:15-4:30 | Tracker + 9 detection rules + scorer, each rule unit-tested. Attack injection (teleport, clone, ghost, altitude jump, flood, invalid ICAO). |
| 4:30-5:15 | Evaluation harness and threshold tuning to hit targets. `analyze` and `evaluate` commands. |
| 5:15-6:00 | Outputs: JSONL, Rich table, Jinja2 HTML report (accessible table first, SVG map second). |
| 6:00-6:30 | Security hardening (limits, fuzz with Hypothesis), accessibility pass, `--no-color`. |
| 6:30-7:00 | CI workflow, README finish, demo GIF, sample report to `docs/sample/`. |
