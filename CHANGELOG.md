# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Live receiver input: `spoofwatch analyze --listen host:port` connects to
  dump1090/readsb feeds — Beast binary (port 30005), SBS-1 (30003) or
  newline-delimited hex, auto-detected; `--input-format` to force one and
  `--duration`/Ctrl-C to bound the capture. Timestamps use the local clock
  at receipt time so time-based rules see real elapsed time.
- Local web dashboard (`spoofwatch ui`): FastAPI + uvicorn backend under the
  optional `ui` extra streaming aircraft state, alerts and stats over
  `/ws/stream`, with REST endpoints for rules, sim control, attack injection
  and live recall/precision metrics. Sources: synthetic sim (seed/aircraft/
  receiver/speed configurable, attacks injected live), file replay, and live
  dump1090/readsb TCP feeds. React + MapLibre GL frontend built into
  `src/spoofwatch/ui/static` — heading-rotated status icons, trails, alert
  feed with aircraft detail, attack panel and bottom metrics bar; OSM tiles
  with a dark offline fallback.

## [0.1.0] - 2025-12-29

### Added

- From-scratch ADS-B Mode S decoder: CRC-24 parity validation, DF17/DF18 extended squitter, aircraft identification (callsign), airborne position with CPR global and local decoding, airborne velocity and barometric altitude.
- Per-ICAO track builder pairing even/odd CPR frames within 10 s.
- Nine spoofing detection rules (`TELEPORT`, `VELOCITY_MISMATCH`, `ALTITUDE_JUMP`, `ICAO_DUPLICATE`, `OUT_OF_RANGE`, `GHOST_SPAWN`, `FLOOD`, `INVALID_ICAO`, `CRC_STORM`) with a 0–100 per-track risk score.
- Attack simulator generating clean synthetic traffic with labelled, CRC-valid DF17 frames (`simulate` command).
- `decode`, `simulate`, `analyze` and `evaluate` CLI commands; text, JSON and JSONL output; Rich table, one-finding-per-line `--plain` mode.
- Accessible single-file HTML report: landmarks, skip link, sortable findings table with `aria-sort`, keyboard-focusable SVG track map with text alternative, WCAG 2.2 AA contrast palette in light and dark schemes.
- Evaluation harness scoring per-attack recall and clean-traffic false-positive rate against simulator ground truth.
- Differential test suite against pyModeS (dev-only oracle) and Hypothesis property tests.
- Security hardening: input fuzzing, size/line limits, output path refusal, XSS-escaped report, documented slow-ghost limitation.

### Known limitations

- A ghost aircraft that appears outside the spawn radius and drifts in on a physically consistent track triggers no rule; documented in `docs/security.md`.
- No live receiver input yet (file/stdin only); see README roadmap.

[0.1.0]: https://github.com/fabiljayson/adsb-spoofwatch/releases/tag/v0.1.0
