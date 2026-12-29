# ADS-B SpoofWatch

> A from-scratch ADS-B (Mode S, 1090 MHz) decoder and spoofing detector. Feed it raw messages from a receiver or a recording, and it rebuilds every aircraft track, then flags physically impossible or forged traffic: teleports, cloned ICAO addresses, ghost aircraft, altitude jumps and message floods.

ADS-B has no authentication and no encryption. Anyone with a cheap software-defined radio can inject fake aircraft onto controllers' and pilots' displays. SpoofWatch shows how far you can get with physics alone: no crypto, no ML, just "could a real aircraft have done this?"

[![CI](https://github.com/fabiljayson/adsb-spoofwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/fabiljayson/adsb-spoofwatch/actions/workflows/ci.yml)

![Demo: decode a frame, simulate 30 minutes of traffic around Yaoundé-Nsimalen with six attacks, analyse it, then score the detector](docs/assets/demo.gif)

A sample HTML report from the demo run is in [`docs/sample/report.html`](docs/sample/report.html) (download it and open it in a browser).

## Results

On the built-in simulator (20 seeds, 5 minutes and 16 aircraft per run around FKYS, six attack types injected per run), `spoofwatch evaluate --seed 42 --runs 20` gives:

| Attack type | Labels | Detected | Recall | Precision |
| --- | ---: | ---: | ---: | ---: |
| TELEPORT | 20 | 20 | 1.000 | 0.983 |
| ICAO_DUPLICATE | 20 | 19 | 0.950 | 0.941 |
| GHOST_SPAWN | 20 | 19 | 0.950 | 1.000 |
| ALTITUDE_JUMP | 20 | 20 | 1.000 | 0.930 |
| FLOOD | 20 | 20 | 1.000 | 1.000 |
| INVALID_ICAO | 20 | 20 | 1.000 | 1.000 |

Overall recall 0.983, precision 0.982, and 0 of 239 clean aircraft flagged. These are synthetic results: the simulator and the detector share assumptions, so real-world performance needs real receiver data (see Roadmap).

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

# 3. Analyse it (add --plain for one line per alert, --fail-on high to exit 1 on findings)
spoofwatch analyze samples/fkys-attack.avr --receiver 3.7226,11.5533 --report report.html --jsonl alerts.jsonl

# 4. Score the detector against ground truth
spoofwatch evaluate --seed 42 --runs 20
```

Commands read `spoofwatch.toml` from the current directory (or `$SPOOFWATCH_CONFIG`, or `--config`). Exit codes: 0 ok, 1 findings at or above `--fail-on` (or an evaluation below target), 2 usage error, 3 input error.

Input format: one frame per line, dump1090 AVR style (`*8D4840D6202CC371C32CE0576098;`) or with a timestamp (`@0000123456AB8D4840D6...;` / `1734250000.125 8D4840D6...`).

### Live receiver feed

`analyze` can also connect straight to a dump1090/readsb output port instead
of a file — auto-detects Beast binary (30005), SBS-1 (30003) or line formats:

```bash
# Beast binary feed (readsb/dump1090-fa --net-bi-port 30005)
spoofwatch analyze --listen 127.0.0.1:30005 --report live.html --jsonl alerts.jsonl

# SBS-1 feed (dump1090 --net-sbs-port 30003)
spoofwatch analyze --listen 127.0.0.1:30003 --input-format sbs --duration 600

# Ctrl-C stops capture and writes the report; --duration N bounds it in seconds.
```

Timestamps are taken from the local clock at receipt time, so time-based rules
see real elapsed time.

### Dashboard

A local web dashboard shows detection happening live on a map. It needs the
optional `ui` extra (FastAPI + uvicorn) and Node.js only if you want to rebuild
the frontend — the built bundle is committed under `src/spoofwatch/ui/static`,
so `pip install -e ".[ui]"` is enough to run it:

```bash
pip install -e ".[ui]"

# synthetic traffic with on-demand attack injection (seed 42)
spoofwatch ui --port 8000 --source sim --seed 42 --speed 8

# replay a recording
spoofwatch ui --source file --file samples/fkys-attack.avr --speed 20

# live dump1090/readsb feed
spoofwatch ui --source live --listen 127.0.0.1:30005
```

Open http://127.0.0.1:8000 — aircraft appear as heading-rotated icons
(slate = clean, amber = suspected, red = confirmed, cyan dashed = ghost),
with trails, a live alert feed, and a bottom bar with message rate and —
for the simulator — live recall/precision labelled *synthetic*. The attack
panel injects each attack type on demand so you can watch the rules fire.
Basemap tiles come from OpenStreetMap; when offline the map falls back to a
dark background and everything else keeps working.

![Dashboard demo: seed 42, TELEPORT and GHOST_SPAWN injected live](docs/assets/dashboard.gif)

The REST/WebSocket API (`/ws/stream`, `/api/rules`, `/api/sim/start`,
`/api/sim/inject`, `/api/metrics`) is documented in `src/spoofwatch/ui/`.

## Tests

```bash
pytest -q                   # unit + property + differential tests
pytest -q -m eval           # slower detector evaluation, fails if recall targets regress
ruff check . && mypy src
```

## Roadmap

- [x] Live input from dump1090/readsb feeds: Beast binary (30005), SBS-1 (30003), hex lines; `--listen`, `--input-format`, `--duration`
- [x] Local web dashboard (`spoofwatch ui`): live map, alert feed, attack injection, sim metrics
- [ ] Multilateration-free range sanity using RSSI from Beast frames (RSSI is parsed but not yet used by rules)
- [ ] Surface position (TC 5 to 8) and operational status (TC 31) decoding
- [ ] ML anomaly layer on top of rules (link to thesis work)
- [ ] OpenSky Network historical replay importer

<!-- What I learned: to fill in (CPR maths, why ADS-B is unauthenticated, what was hardest to detect, false-positive trade-offs). -->

## Responsible use

SpoofWatch only **reads and analyses** messages and **writes synthetic frames to files**. It never transmits. Transmitting on 1090 MHz is illegal without authorisation in almost every country. See [docs/security.md](docs/security.md).

## License

MIT © Jayson Franck Kenmogne
