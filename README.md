# ADS-B SpoofWatch

> A from-scratch ADS-B (Mode S, 1090 MHz) decoder and spoofing detector. Feed it raw messages from a receiver or a recording, and it rebuilds every aircraft track, then flags physically impossible or forged traffic: teleports, cloned ICAO addresses, ghost aircraft, altitude jumps and message floods.

ADS-B has no authentication and no encryption. Anyone with a cheap software-defined radio can inject fake aircraft onto controllers' and pilots' displays. SpoofWatch shows how far you can get with physics alone: no crypto, no ML, just "could a real aircraft have done this?"

![Demo: CLI run and HTML report](docs/assets/demo.gif)
<!-- TODO: record with `vhs` or asciinema + screenshot of report.html -->

## Features

- **Decoder written from scratch** (no pyModeS in the runtime path): CRC-24 parity check, DF17/DF18 extended squitter, aircraft identification (callsign), airborne position with **CPR global and local decoding**, airborne velocity (ground speed, track, vertical rate), barometric altitude (Q-bit 25 ft encoding).
- **Track builder**: one state machine per ICAO address, pairing even/odd CPR frames within 10 s, with local decoding relative to the last known position or the receiver.
- **9 detection rules** with a per-track risk score (0 to 100): `TELEPORT`, `VELOCITY_MISMATCH`, `ALTITUDE_JUMP`, `ICAO_DUPLICATE`, `OUT_OF_RANGE`, `GHOST_SPAWN`, `FLOOD`, `INVALID_ICAO`, `CRC_STORM`.
- **Attack simulator**: generates clean synthetic traffic around a receiver (default: Yaoundé-Nsimalen, FKYS) and injects labelled attacks, encoding real valid DF17 frames with correct CPR and CRC.
- **Evaluation harness**: precision / recall / false-positive rate per attack type against the simulator's ground truth.
- **Outputs**: readable terminal table, JSON Lines alerts (SIEM-friendly), and a single-file, accessible HTML report with a track map.
- **Differential testing** of the decoder against pyModeS (dev dependency only) on thousands of generated frames.

## Stack

Python 3.12 · Typer (CLI) · Rich (terminal output, honours `--no-color` / `NO_COLOR`) · Jinja2 (HTML report) · pytest + Hypothesis · pyModeS (test oracle only) · Ruff + mypy · GitHub Actions · GitHub Pages (sample report).

## Architecture overview

```
raw hex lines ──> reader ──> decoder (CRC, DF17, CPR) ──> tracker (per-ICAO state)
                                                              │
                                    simulator ──(labels)──┐   ▼
                                                          │  detectors (9 rules) ──> scorer
                                                          ▼                            │
                                                     eval harness            JSONL / table / report.html
```

Full detail in [docs/Architecture.md](docs/Architecture.md).

## Run locally

```bash
git clone https://github.com/fabiljayson/adsb-spoofwatch.git
cd adsb-spoofwatch
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# 1. Decode a single frame
spoofwatch decode 8D4840D6202CC371C32CE0576098

# 2. Generate 30 minutes of traffic around FKYS with attacks injected
spoofwatch simulate --minutes 30 --aircraft 25 --attacks all --seed 42 -o samples/fkys-attack.avr

# 3. Analyse it
spoofwatch analyze samples/fkys-attack.avr --receiver 3.7226,11.5533 --report report.html --jsonl alerts.jsonl

# 4. Score the detector against ground truth
spoofwatch evaluate --seed 42 --runs 20
```

Input format: one frame per line, dump1090 AVR style (`*8D4840D6202CC371C32CE0576098;`) or with a timestamp (`@0000123456AB8D4840D6...;` / `1734250000.125 8D4840D6...`).

## Tests

```bash
pytest -q                   # unit + property + differential tests
pytest -q -m eval           # slower detector evaluation, fails if recall targets regress
ruff check . && mypy src
```

## Roadmap

- [ ] Live input from dump1090 TCP port 30002 (raw) and 30005 (Beast)
- [ ] Multilateration-free range sanity using RSSI from Beast frames
- [ ] Surface position (TC 5 to 8) and operational status (TC 31) decoding
- [ ] ML anomaly layer on top of rules (link to thesis work)
- [ ] OpenSky Network historical replay importer

## What I learned

<!-- Fill in after the build: CPR maths, why ADS-B is unauthenticated, what was hardest to detect, false-positive trade-offs. -->

-
-
-

## Responsible use

SpoofWatch only **reads and analyses** messages and **writes synthetic frames to files**. It never transmits. Transmitting on 1090 MHz is illegal without authorisation in almost every country. See [docs/security.md](docs/security.md).

## License

MIT © Jayson Franck Kenmogne
