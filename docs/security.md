# Security: ADS-B SpoofWatch

SpoofWatch is a security tool, so it must not become the weak point itself. Its main attack surface is **untrusted input**: recordings and live feeds can be crafted by the same attacker who spoofs ADS-B.

## Scope and assets

- **Assets**: integrity of the analysis (an attacker must not be able to hide a spoof or forge alerts), availability of the analyser, the analyst's machine (no code execution through input or reports), accuracy of the published sample report.
- **Trust boundaries**: input file / stdin / (stretch) TCP feed → reader; config TOML → CLI; generated HTML report → analyst's browser.

## Threat model (STRIDE)

| Threat | Example against SpoofWatch | Mitigation |
|---|---|---|
| **Spoofing** | Attacker injects frames that are physically consistent (slow, smooth ghost aircraft) so no rule fires | Documented limitation; `GHOST_SPAWN` + `OUT_OF_RANGE` + `INVALID_ICAO` narrow it; roadmap: RSSI/MLAT cross-checks |
| **Tampering** | Recording edited to remove attack frames, or labels.json edited to inflate metrics | Reports record input SHA-256; evaluation regenerates data from the seed instead of trusting files |
| **Repudiation** | No way to show which input produced an alert | Every JSONL alert includes input hash, line number, rule version and config hash |
| **Information disclosure** | HTML report leaks local file paths or usernames | Report shows file basename only; no environment data embedded |
| **Denial of service** | 5 GB file, 1 MB line, millions of fake ICAOs exhausting memory, CPR pairs crafted to force heavy work | `SPOOFWATCH_MAX_FILE_MB` (default 512), max line length 128 chars, max tracked aircraft 20,000 with LRU eviction, bounded deques per aircraft, streaming reader |
| **Elevation of privilege** | Callsign field containing `<script>` rendered in HTML report; malicious TOML; path traversal in `--report` | Jinja2 autoescape on, strict CSP meta tag (`default-src 'none'; style-src 'unsafe-inline'; img-src data:`), callsign restricted to the ADS-B 6-bit charset, `tomllib` (no code execution), output path resolved and refused if it is a directory or symlink outside CWD unless `--force` |

## Input validation

- Reader accepts only `[0-9A-Fa-f]` hex of length 14 or 28 between `*`/`@` and `;`, or the `epoch HEX` form; everything else is counted as `malformed` and skipped.
- Timestamps must be finite, non-negative, and non-decreasing within 5 s tolerance; out-of-order frames are counted and re-sorted within a 2 s buffer, never trusted blindly.
- Decoded values are range-checked: lat ∈ [−90, 90], lon ∈ [−180, 180], altitude ∈ [−1,000, 60,000] ft, ground speed ≤ 2,000 kt. Out-of-range values become evidence, not crashes.
- Callsign characters map through the 64-entry ADS-B table; `#` (invalid) is kept literally and flagged.
- `--receiver` parsed as two floats with range checks; config validated against a typed schema with clear errors.
- The simulator writes only to an explicit output path, refuses to overwrite without `--force`.

## Authentication and authorisation

None: local CLI, no network service, no user accounts. If the stretch TCP input is built, it connects out to a dump1090 host the user names (default `127.0.0.1`); it never listens on a port.

## Secrets handling

- The project needs no secrets. `gitleaks` runs in pre-commit and CI.
- `.gitignore` excludes `.env`, `*.avr` recordings outside `samples/`, and `report*.html` outside `docs/sample/`.
- Real recordings may contain identifiable aircraft data: do not commit private captures; committed samples are synthetic.

## Dependency scanning

- Minimal runtime deps: `typer`, `rich`, `jinja2`. Everything else is dev-only.
- `pip-audit` in CI, Dependabot weekly, CodeQL default setup, actions pinned to SHAs, lock with `pip-compile --generate-hashes` into `requirements-dev.lock` for CI.

## OWASP items that apply

- **A03 Injection / XSS**: HTML report escaping and CSP (callsigns and evidence are attacker-controlled).
- **A04 Insecure design**: rule thresholds are explicit, versioned and tested; limitations documented instead of silent.
- **A05 Security misconfiguration**: safe defaults (limits on, no overwrite, no network).
- **A06 Vulnerable components**: pip-audit, Dependabot.
- **A08 Software and data integrity**: release checksums and provenance attestation; input hashes in reports.
- **A09 Logging and monitoring failures**: structured JSONL alerts with evidence suitable for a SIEM; counts of malformed/CRC-failed lines always reported.
- **OWASP ASVS V5 (validation)** applied to the reader.

## Security tests

- Hypothesis fuzzing: reader on arbitrary text and bytes never raises; decoder on random 14-byte payloads never raises.
- XSS test: a simulated aircraft with a crafted callsign and an evidence string `"<img src=x onerror=alert(1)>"` must appear escaped in `report.html`.
- DoS tests: 1 MB single line rejected quickly; 100,000 unique ICAOs keeps memory under a fixed bound (LRU cap).
- Path tests: `--report /etc/passwd` without `--force` refused; existing file not overwritten.
- Evasion tests: a "slow ghost" attack in the simulator is expected to be caught only by `GHOST_SPAWN`; test documents the gap.

## Legal and responsible use

SpoofWatch never transmits RF. The simulator writes frames to files only. Do not add transmit functionality. Transmitting on 1090 MHz without authorisation is illegal (spectrum is regulated nationally, e.g. by the telecom regulator in Cameroon, the FCC in the US or Ofcom in the UK, and interfering with air-traffic surveillance is a serious offence everywhere).

## Responsible disclosure

Found a vulnerability in SpoofWatch? Please open a GitHub private security advisory on `fabiljayson/adsb-spoofwatch` (Security → Report a vulnerability) rather than a public issue. Expect an acknowledgement within 7 days. If your finding concerns real aviation systems rather than this tool, report it to the vendor or the relevant authority (e.g. ASECNA, the national civil aviation authority, or a CERT), not here.
