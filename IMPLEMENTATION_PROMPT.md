# Implementation prompt: ADS-B SpoofWatch

You are a senior Python engineer with aviation-protocol and security experience. Implement **ADS-B SpoofWatch** (repo `adsb-spoofwatch`, owner GitHub user `fabiljayson`) from an empty repository to a finished, tested, documented and deployable result, in one working session.

## 0. Read first, then plan

1. Read `README.md` and every file in `docs/` before writing any code: `docs/Product.md`, `docs/Architecture.md`, `docs/Deployment.md`, `docs/security.md`, `docs/Accessibility.md`. They are the spec. Where they are specific (thresholds, module names, test vectors, CLI commands), follow them exactly.
2. **Design.md and Agents.md**: the user (Jayson) will add his own `Design.md` (visual/UX design system) and `Agents.md` (agent working rules and conventions) at the repo root. If either file is present, read it before starting and follow it; its rules override your defaults and override this prompt wherever they conflict. Check again at the start of each phase, since he may add them mid-session. **Never create, edit, rename or overwrite `Design.md` or `Agents.md`.** If they are absent, use the defaults here and in `docs/`.
3. Write a short plan (phases below, any open questions) and then proceed. If something in the docs is contradictory or impossible, stop and ask rather than guessing.

## What you are building

A Python 3.12 CLI + library that:
- decodes ADS-B DF17/18 frames **from scratch** (CRC-24, identification, airborne position with CPR global/local decoding, Q-bit altitude, airborne velocity subtypes 1-2); pyModeS is allowed **only** as a dev/test oracle (`pyModeS>=3.7,<4`; v3 API: `pyModeS.decode(msg)`, `pyModeS.decode([even, odd], timestamps=[t0, t1])`, `pyModeS.decode(msg, reference=(lat, lon))`);
- builds per-ICAO tracks and runs 9 spoofing rules: TELEPORT, VELOCITY_MISMATCH, ALTITUDE_JUMP, ICAO_DUPLICATE, OUT_OF_RANGE, GHOST_SPAWN, FLOOD, INVALID_ICAO, CRC_STORM (thresholds in `docs/Product.md`), with a 0-100 risk score per track;
- includes a simulator that encodes valid DF17 frames for clean traffic around a receiver (default Yaoundé-Nsimalen FKYS, 3.7226, 11.5533) and injects labelled attacks;
- evaluates detection against the simulator's labels (precision, recall, FP rate);
- outputs a Rich terminal table, JSONL alerts and an accessible single-file HTML report.
CLI commands: `spoofwatch decode`, `simulate`, `analyze`, `evaluate`. It never transmits RF; do not add any transmit capability.

## Working rules

- Work on a feature branch: `git checkout -b feat/spoofwatch-v0.1`. Never commit to `main` directly.
- Small **Conventional Commits** (`feat(cpr): global decode with NL zone check`, `test(decoder): riddle vectors`, `ci: add pip-audit`). One logical change per commit; commit at least once per sub-step.
- **Tests must pass before a phase ends** (`pytest -q`, `ruff check .`, `mypy src`). Do not move on with red tests. Do not delete or weaken a test to make it pass; fix the code or explain why the test was wrong.
- **No secrets in code**, config, fixtures, logs or commits. The project needs none. Env var names are listed in `docs/Deployment.md`; never add values.
- **Do not push, deploy, publish, create tags on the remote, or open pull requests without Jayson's explicit approval.** Local commits are fine. When ready, stop and ask.
- Keep runtime dependencies to `typer`, `rich`, `jinja2`. Ask before adding any other runtime dependency.
- Type-hint everything; `mypy --strict` on `decoder/` and `detect/`.
- Update docs when the code differs from them; the docs must match the final code.

## Phases and acceptance criteria

### Phase 1: Scaffold
Create `pyproject.toml` (hatchling, src layout, `requires-python >=3.12`, entry point `spoofwatch = "spoofwatch.cli:app"`, extras `dev`), the folder structure from `docs/Architecture.md`, `spoofwatch.toml` with every rule threshold, `LICENSE` (MIT, Jayson Franck Kenmogne), `.gitignore`, `.pre-commit-config.yaml` (ruff, ruff-format, mypy, gitleaks), Typer app with the 4 commands stubbed, `geo.py` (haversine in NM, initial bearing, destination point).
**Accept when**: `pip install -e ".[dev]"` works; `spoofwatch --help` lists 4 commands; `pytest -q` runs (geo tests pass: e.g. FKYS (3.7226, 11.5533) to Douala FKKD (4.0061, 9.7195) ≈ 111 NM within 2 NM); ruff and mypy clean.

### Phase 2: Core hard part (decoder + CPR + encoder)
Implement `crc.py` (generator 0x1FFF409, table-driven), `adsb.py` (DF, CA, ICAO, TC dispatch, callsign charset), `altitude.py` (Q-bit=1; Gillham marked unsupported), `velocity.py`, `cpr.py` (`nl`, `global_decode`, `local_decode`, `encode`), `icao_blocks.py` (ICAO 24-bit country allocation table, used for INVALID_ICAO), `sim/encoder.py` (ident, position, velocity frames with correct CRC). Wire `spoofwatch decode HEX` to print every field (and `--format json`).
Test vectors (store in `tests/fixtures/riddle_vectors.json`): `8D4840D6202CC371C32CE0576098` → ICAO 4840D6, TC 4, callsign `KLM1023`; even `8D40621D58C382D690C8AC2863A7` + odd `8D40621D58C386435CC412692AD6` → 38,000 ft, global decode 52.26578°, 3.93891° when odd is newest and 52.25720°, 3.91937° when even is newest; local decode of the even frame with reference (52.0, 4.0) → 52.25720°, 3.91937°; `8D485020994409940838175B284F` → 159 kt, track 182.88°, −832 ft/min. `NL(10.47047)=59`, `NL(10.4705)=58`.
**Accept when**: all vectors pass; CRC catches every single-bit flip (Hypothesis); `decode(encode(p))` within 5 m for random lat ∈ [−85, 85]; differential test: 10,000 encoder-generated frames agree with pyModeS (position 1e-5°, speed 1 kt, track 0.1°, altitude exact); coverage ≥ 90% on `decoder/`.

### Phase 3: Features (reader, simulator, tracker, rules, evaluation, outputs)
1. `io/reader.py`: AVR, MLAT AVR (12 MHz counter), `epoch HEX`; streaming; limits from `docs/security.md`; counts malformed lines.
2. `sim/traffic.py` + `sim/attacks.py`: clean traffic per `docs/Architecture.md` flow 3 (2 Hz position alternating parity, 1 Hz velocity, ident every 5 s, ±50 ms jitter, 1% bit flips); attacks: TELEPORT, ICAO_DUPLICATE (clone), GHOST_SPAWN, ALTITUDE_JUMP, FLOOD, INVALID_ICAO; deterministic from `--seed`; writes `.avr` + `labels.json`.
3. `track/tracker.py`: CPR pairing (≤ 10 s, same NL), local decode fallback (reference < 30 s old or receiver within 180 NM), 1,500 NM ambiguity guard, 60 s stale timeout, LRU cap 20,000 aircraft.
4. `detect/rules/*`: one class per rule, `observe(event, state) -> list[Alert]`, evidence dict with numbers; two-consecutive-violation debounce for TELEPORT and VELOCITY_MISMATCH; ICAO_DUPLICATE suppresses TELEPORT for the same ICAO/time. `detect/score.py`: weighted 0-100.
5. `eval/harness.py` and `spoofwatch evaluate --seed N --runs K`: matching rule from `docs/Architecture.md` flow 4; metrics table.
6. Outputs: Rich table (severity as word + symbol, not colour only), JSONL (fields: ts, icao, rule, severity, score, evidence, input_sha256, line_no, rule_version, config_sha256), Jinja2 single-file HTML report (`report/templates/report.html.j2`, autoescape, CSP meta, findings table first, SVG map second). Follow `Design.md` for visuals if present.
**Accept when**: `simulate → analyze → evaluate` runs end to end from the README commands; 30-minute file analysed in < 5 s; each rule has ≥ 1 positive and ≥ 1 negative unit test; `evaluate --seed 42 --runs 20` meets recall ≥ 0.90 on TELEPORT, ICAO_DUPLICATE, FLOOD, GHOST_SPAWN and FP rate < 2% on clean traffic.

### Phase 4: Tests
Complete the strategy in `docs/Architecture.md`: unit, property (Hypothesis, `ci` and `dev` profiles), differential, rules, CLI (`CliRunner` for every command incl. exit codes 0/1/2/3), `eval` marker, non-blocking `slow` benchmark (≥ 50k frames/s).
**Accept when**: `pytest -q --cov=spoofwatch --cov-fail-under=85` passes; `pytest -m eval` passes; no flaky tests across 3 consecutive runs.

### Phase 5: Security hardening
Apply every mitigation in `docs/security.md`: input limits, value range checks, callsign charset, Jinja2 autoescape + CSP, output path checks and `--force`, no overwrite by default, report shows basename only, input/config hashes in alerts. Add the security tests listed there (fuzzing, XSS callsign/evidence, 1 MB line, 100k ICAOs memory bound, path refusal, slow-ghost evasion test documenting the gap). Add `pip-audit` and gitleaks.
**Accept when**: all security tests pass; `pip-audit` clean; gitleaks finds nothing; no `eval`/`exec`/`pickle`/`shell=True` in the codebase (`ruff` S rules enabled).

### Phase 6: Accessibility pass
Apply `docs/Accessibility.md`: `--no-color`, `NO_COLOR`, `--plain`, `--format`, non-TTY behaviour, units everywhere, documented exit codes; HTML landmarks, skip link, captioned table with `aria-sort`, SVG text alternative and focusable tracks, dashed flagged tracks, focus ring, contrast, 24×24 targets, reduced motion, 320 px reflow.
**Accept when**: `npx @axe-core/cli docs/sample/report.html --exit` reports no serious/critical issues; `NO_COLOR=1 spoofwatch analyze ... | grep -P '\x1b\['` finds nothing; palette contrast unit test passes; snapshot test for `--plain` output passes.

### Phase 7: Docs and README finish
Generate `docs/sample/report.html` with `--seed 42`; record a demo GIF (`vhs` tape file committed as `docs/assets/demo.tape`) or leave a clear placeholder if recording is not possible; fill README sections (keep "What I learned" as a placeholder for Jayson); add `CHANGELOG.md` (v0.1.0), `CONTRIBUTING.md` (short), `SECURITY.md` pointing to `docs/security.md`; make sure every doc matches the final code (commands, thresholds, module names, metrics actually achieved, with numbers).
**Accept when**: a fresh clone can follow the README in under 5 minutes; all links resolve; real evaluation numbers are in the README.

### Phase 8: CI
Create `.github/workflows/ci.yml`, `pages.yml`, `release.yml` exactly as in `docs/Deployment.md` (3.12/3.13 matrix, ruff, mypy, pytest with coverage, eval marker, pip-audit, axe check on the sample report, artifacts; actions pinned to SHAs; least-privilege `permissions`), plus `.github/dependabot.yml`. Validate workflow syntax locally with `actionlint` if available.
**Accept when**: workflows are syntactically valid; the full CI command sequence passes locally; nothing has been pushed. Then stop and ask Jayson for approval before any push, tag, Pages deploy or PR.

## Final checklist (must match docs/Product.md)

- [ ] `spoofwatch decode` prints callsign, position, altitude, velocity for the 1090 Riddle reference frames
- [ ] CPR global + local decoding pass reference vectors and the pyModeS differential test
- [ ] Tracker builds tracks from a 30-minute simulated file in under 5 s
- [ ] All 9 detection rules implemented, each with at least one positive and one negative unit test
- [ ] Simulator generates clean traffic and 6 labelled attacks from a seed (deterministic output)
- [ ] `spoofwatch evaluate` meets targets: recall ≥ 0.90 on TELEPORT, ICAO_DUPLICATE, FLOOD, GHOST_SPAWN; FP rate < 2% on clean traffic
- [ ] JSONL alerts + accessible single-file HTML report generated
- [ ] Input hardening: malformed lines are counted and skipped, never crash; file size and line length limits
- [ ] CLI `--no-color` works and no meaning is carried by colour alone
- [ ] CI green on GitHub Actions (lint, type check, tests, pip-audit), verified locally until Jayson approves a push
- [ ] README with demo GIF/screenshot and sample report published path
- [ ] All docs updated to match the code
- [ ] `Design.md` and `Agents.md` untouched; their rules followed if present
- [ ] All work committed on `feat/spoofwatch-v0.1` in small conventional commits; nothing pushed, deployed or opened as a PR without approval

When done, report: what was built, the evaluation table with real numbers, test and coverage results, known limitations, and the exact commands Jayson should run to push and publish once he approves.
