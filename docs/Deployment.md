# Deployment: ADS-B SpoofWatch

SpoofWatch is a Python CLI and library, not a server. "Deployment" here means: installable package, a published sample report on GitHub Pages, CI on every push, and tagged releases with built artifacts.

## Environment variables (names only)

| Name | Used by | Purpose |
|---|---|---|
| `SPOOFWATCH_CONFIG` | CLI | Path to a TOML config overriding `spoofwatch.toml` |
| `SPOOFWATCH_RECEIVER` | `analyze`, `simulate` | Receiver position `lat,lon` when `--receiver` is not passed |
| `SPOOFWATCH_LOG_LEVEL` | all | `DEBUG`, `INFO`, `WARNING`, `ERROR` |
| `SPOOFWATCH_MAX_FILE_MB` | reader | Upper bound on input file size |
| `NO_COLOR` | CLI | Standard: disables colour when set to any value |
| `HYPOTHESIS_PROFILE` | tests | `ci` (more examples) or `dev` |

No secrets are needed by the project. If a stretch goal adds an OpenSky importer, its credentials go in `OPENSKY_USERNAME` / `OPENSKY_PASSWORD` environment variables or GitHub Actions secrets, never in files.

## Local setup

```bash
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"          # dev extra: pytest, hypothesis, pyModeS>=3.7,<4, ruff, mypy, pip-audit
pre-commit install               # ruff, ruff-format, mypy, end-of-file, gitleaks
pytest -q
spoofwatch simulate --minutes 10 --attacks all --seed 1 -o /tmp/s.avr
spoofwatch analyze /tmp/s.avr --receiver 3.7226,11.5533 --report /tmp/report.html
```

`pyproject.toml` uses `hatchling`, src layout, entry point `spoofwatch = "spoofwatch.cli:app"`, `requires-python = ">=3.12"`.

## Hosting target (free tier)

- **GitHub Pages**: `docs/sample/report.html` generated from a fixed seed (`--seed 42`) is published by `pages.yml`. Link it from the README as the live demo.
- **GitHub Releases**: wheel + sdist attached to each tag.
- **GHCR (stretch)**: `ghcr.io/fabiljayson/adsb-spoofwatch:<tag>` from a slim `python:3.12-slim` Dockerfile, non-root user, `ENTRYPOINT ["spoofwatch"]`.
- **PyPI**: not today. If published later, use Trusted Publishing (OIDC), no API token.

## CI with GitHub Actions

`.github/workflows/ci.yml` (on push and pull_request):

1. `actions/checkout` + `actions/setup-python` (3.12 and 3.13 matrix), pip cache
2. `pip install -e ".[dev]"`
3. `ruff check .` and `ruff format --check .`
4. `mypy src` (strict on `decoder/` and `detect/`)
5. `pytest -q --cov=spoofwatch --cov-fail-under=85`
6. `pytest -q -m eval` (enforces detection targets)
7. `pip-audit` (fails on known vulnerabilities)
8. Upload `coverage.xml` and a generated sample report as artifacts

Also enable: Dependabot (`pip` and `github-actions`, weekly), CodeQL default setup, secret scanning. Pin third-party actions to a commit SHA. Set `permissions: contents: read` at workflow level.

`.github/workflows/pages.yml` (on push to `main` touching `src/` or `docs/`): build the sample report with `--seed 42`, upload with `actions/upload-pages-artifact`, deploy with `actions/deploy-pages` (`permissions: pages: write, id-token: write`).

`.github/workflows/release.yml` (on tag `v*`): run tests, `python -m build`, create GitHub Release with wheel, sdist and `SHA256SUMS`, plus build provenance attestation (`actions/attest-build-provenance`).

## Release / tag steps

1. Update `CHANGELOG.md` (Keep a Changelog) and `version` in `pyproject.toml` (SemVer; first release `v0.1.0`).
2. `git commit -m "chore(release): v0.1.0"` on the feature branch, merged to `main` after review.
3. `git tag -a v0.1.0 -m "v0.1.0"` then `git push origin v0.1.0` (only with Jayson's explicit approval).
4. Check the Release page has wheel, sdist, checksums and attestation; check Pages shows the new sample report.
5. Add repo topics: `ads-b`, `aviation-security`, `cybersecurity`, `mode-s`, `spoofing-detection`, `python`, `sdr`.
