# Contributing

Thanks for your interest in SpoofWatch.

## Setup

```bash
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pre-commit install
```

## Before you push

```bash
pytest -q                  # unit + property + differential tests
pytest -q -m eval          # detector targets (slower)
ruff check . && ruff format --check .
mypy src                   # strict on decoder/ and detect/
pip-audit
```

`pre-commit` runs ruff, ruff-format, mypy and gitleaks on every commit.

## Conventions

- Conventional Commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`).
- Decoder and detection code must stay strict-mypy clean; the runtime has no
  dependencies beyond `typer`, `rich` and `jinja2` (pyModeS is a test oracle only).
- New detection rules: implement `Rule.observe`, add positive and negative unit
  tests in `tests/unit/test_rules.py`, and update `docs/Architecture.md` if the
  rule semantics change.
- Decoder changes must keep the pyModeS differential tests green
  (`tests/differential/`) and the Hypothesis properties passing.
- Report template changes must keep `tests/unit/test_a11y.py` green and the
  generated `docs/sample/report.html` free of serious axe-core violations.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Please do not open public issues for
vulnerabilities.
