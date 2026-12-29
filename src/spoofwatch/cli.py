"""Command line interface for ADS-B SpoofWatch.

Exit codes (documented in docs/Accessibility.md):
0 ok, 1 findings above --fail-on, 2 usage error, 3 input error.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from rich.console import Console

from spoofwatch.config import (
    ConfigError,
    Receiver,
    SpoofwatchConfig,
    load_config,
    parse_receiver,
    with_receiver,
)
from spoofwatch.decoder.adsb import decode_frame, parse_hex
from spoofwatch.detect.pipeline import analyze_frames, severity_at_least
from spoofwatch.eval.harness import evaluate as run_evaluation
from spoofwatch.io.reader import FrameReader, InputError, open_input
from spoofwatch.report.html import render_html
from spoofwatch.report.jsonl import to_jsonl
from spoofwatch.report.table import alerts_table, eval_table, print_plain
from spoofwatch.sim.traffic import avr_text, generate, parse_attack_types, write_outputs

__all__ = ["app"]

app = typer.Typer(
    name="spoofwatch",
    help=(
        "ADS-B SpoofWatch: decode Mode S DF17/18 frames, build tracks and flag "
        "physically impossible or forged traffic. Reads and analyses only; never transmits."
    ),
    add_completion=False,
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    if value:
        from spoofwatch import __version__

        typer.echo(f"spoofwatch {__version__}")
        raise typer.Exit(0)


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
) -> None:
    """ADS-B SpoofWatch — Mode S 1090 MHz decoder and spoofing detector."""


# ── Shared helpers ─────────────────────────────────────────────

_VALID_FAIL_ON = ("none", "low", "medium", "high")


def _console(no_color: bool) -> Console:
    return Console(no_color=no_color or bool(os.environ.get("NO_COLOR")), highlight=False)


def _fail(message: str, code: int) -> NoReturn:
    typer.echo(f"error: {message}", err=True)
    raise typer.Exit(code)


def _load(config_path: Path | None) -> SpoofwatchConfig:
    try:
        return load_config(config_path)
    except ConfigError as exc:
        _fail(str(exc), 2)


def _receiver(text: str | None) -> Receiver | None:
    if text is None:
        return None
    try:
        return parse_receiver(text)
    except (ConfigError, ValueError) as exc:
        _fail(str(exc), 2)


ConfigOpt = Annotated[
    Path | None,
    typer.Option(
        "--config",
        help="Path to spoofwatch.toml (default: $SPOOFWATCH_CONFIG or ./spoofwatch.toml).",
    ),
]
NoColorOpt = Annotated[
    bool, typer.Option("--no-color", help="Disable colour (also honours NO_COLOR).")
]


@app.command()
def decode(
    hex_frame: Annotated[
        str,
        typer.Argument(help="One DF17/DF18 frame as hex, e.g. 8D4840D6202CC371C32CE0576098."),
    ],
    format: Annotated[str, typer.Option("--format", help="Output format: text or json.")] = "text",
) -> None:
    """Decode a single hex frame and print every field."""
    if format not in ("text", "json"):
        _fail("--format must be 'text' or 'json'", 2)
    try:
        data = parse_hex(hex_frame)
        decoded = decode_frame(data)
    except ValueError as exc:
        _fail(f"cannot decode frame: {exc}", 3)
    fields = {
        k: v for k, v in asdict(decoded).items() if v is not None and k not in ("velocity", "ts")
    }
    if format == "json":
        typer.echo(json.dumps(fields, default=str))
        return
    width = max(len(k) for k in fields)
    for key, value in fields.items():
        typer.echo(f"{key.ljust(width)}  {value}")


@app.command()
def simulate(
    minutes: Annotated[
        float, typer.Option("--minutes", help="Duration of synthetic traffic in minutes.")
    ] = 10.0,
    aircraft: Annotated[int, typer.Option("--aircraft", help="Number of aircraft.")] = 25,
    attacks: Annotated[
        str, typer.Option("--attacks", help="Comma-separated attack types, or 'all'.")
    ] = "all",
    seed: Annotated[int, typer.Option("--seed", help="Random seed for deterministic output.")] = 42,
    output: Annotated[
        Path, typer.Option("-o", "--output", help="Output .avr path (use '-' for stdout).")
    ] = Path("-"),
    force: Annotated[bool, typer.Option("--force", help="Overwrite an existing file.")] = False,
    receiver: Annotated[
        str | None, typer.Option("--receiver", help="Receiver position as lat,lon.")
    ] = None,
    config: ConfigOpt = None,
) -> None:
    """Generate clean synthetic traffic with labelled attacks (writes files only)."""
    cfg = _load(config)
    rec = _receiver(receiver) or cfg.receiver
    try:
        attack_types = parse_attack_types(attacks)
        sim = generate(
            seed=seed,
            minutes=minutes,
            aircraft_count=aircraft,
            attack_types=attack_types,
            receiver=rec,
        )
    except ValueError as exc:
        _fail(str(exc), 2)
    if str(output) == "-":
        sys.stdout.write(avr_text(sim))
        return
    if output.exists() and not force:
        _fail(f"{output} already exists (use --force to overwrite)", 2)
    output.parent.mkdir(parents=True, exist_ok=True)
    avr_path, labels_path = write_outputs(sim, output)
    typer.echo(
        f"wrote {len(sim.frames)} frames from {aircraft} aircraft and {len(sim.labels)} "
        f"labelled attacks to {avr_path} (labels: {labels_path})",
        err=True,
    )


@app.command()
def analyze(
    input_file: Annotated[
        str,
        typer.Argument(help="AVR / MLAT AVR / 'epoch HEX' recording, or '-' for stdin."),
    ],
    receiver: Annotated[
        str | None, typer.Option("--receiver", help="Receiver position as lat,lon.")
    ] = None,
    report: Annotated[
        Path | None, typer.Option("--report", help="Write the HTML report to this path.")
    ] = None,
    jsonl: Annotated[
        Path | None, typer.Option("--jsonl", help="Write alerts as JSON Lines to this path.")
    ] = None,
    fail_on: Annotated[
        str,
        typer.Option("--fail-on", help="Exit 1 when a severity at or above this level is found."),
    ] = "none",
    plain: Annotated[
        bool, typer.Option("--plain", help="One plain line per alert instead of a table.")
    ] = False,
    config: ConfigOpt = None,
    no_color: NoColorOpt = False,
) -> None:
    """Analyse a recording: build tracks, run the 9 rules, report findings."""
    if fail_on not in _VALID_FAIL_ON:
        _fail(f"--fail-on must be one of {', '.join(_VALID_FAIL_ON)}", 2)
    cfg = _load(config)
    rec = _receiver(receiver) or cfg.receiver
    cfg = with_receiver(cfg, rec)
    limits = cfg.limits
    max_mb = float(os.environ.get("SPOOFWATCH_MAX_FILE_MB", limits.get("max_file_mb", 512.0)))
    try:
        stream = open_input(input_file, max_file_mb=max_mb)
        reader = FrameReader(
            stream,
            max_file_mb=max_mb,
            max_line_chars=int(limits.get("max_line_chars", 128)),
            reorder_buffer_s=float(limits.get("reorder_buffer_s", 2.0)),
            timestamp_tolerance_s=float(limits.get("timestamp_tolerance_s", 5.0)),
            close_stream=input_file != "-",
        )
        result = analyze_frames(reader, cfg, rec, input_name=input_file)
    except InputError as exc:
        _fail(str(exc), 3)

    console = _console(no_color)
    stats = result.stats
    console.print(
        f"{stats['frames']} frames, {stats['aircraft']} aircraft, "
        f"{stats['crc_failures']} CRC failures, {len(result.alerts)} alerts",
        markup=False,
    )
    if result.alerts:
        if plain:
            print_plain(console, result.alerts)
        else:
            console.print(alerts_table(result.alerts))
    else:
        console.print("No findings.", markup=False)

    if jsonl is not None:
        jsonl.write_text(
            to_jsonl(
                result.alerts, input_sha256=result.input_sha256, config_sha256=result.config_sha256
            ),
            encoding="utf-8",
        )
        console.print(f"alerts written to {jsonl}", markup=False)
    if report is not None:
        report.write_text(render_html(result), encoding="utf-8")
        console.print(f"report written to {report}", markup=False)

    if any(severity_at_least(a.severity, fail_on) for a in result.alerts):
        raise typer.Exit(1)


@app.command()
def evaluate(
    seed: Annotated[int, typer.Option("--seed", help="Base random seed.")] = 42,
    runs: Annotated[int, typer.Option("--runs", help="Number of seeds to evaluate.")] = 20,
    minutes: Annotated[float, typer.Option("--minutes", help="Minutes of traffic per run.")] = 5.0,
    aircraft: Annotated[int, typer.Option("--aircraft", help="Aircraft per run.")] = 16,
    format: Annotated[str, typer.Option("--format", help="Output format: text or json.")] = "text",
    config: ConfigOpt = None,
    no_color: NoColorOpt = False,
) -> None:
    """Score detection quality against the simulator's ground-truth labels."""
    if format not in ("text", "json"):
        _fail("--format must be 'text' or 'json'", 2)
    cfg = _load(config)
    try:
        result = run_evaluation(
            seed=seed, runs=runs, minutes=minutes, aircraft_count=aircraft, config=cfg
        )
    except ValueError as exc:
        _fail(str(exc), 2)
    if format == "json":
        payload = {
            "seeds": result.seeds,
            "recall": round(result.recall, 4),
            "precision": round(result.precision, 4),
            "fp_rate": round(result.fp_rate, 4),
            "passed": result.passed,
            "failures": result.failures,
            "per_type": {
                name: {
                    "labels": m.labels,
                    "detected": m.detected,
                    "recall": round(m.recall, 4),
                    "precision": round(m.precision, 4),
                }
                for name, m in result.per_type.items()
            },
        }
        typer.echo(json.dumps(payload))
    else:
        console = _console(no_color)
        console.print(eval_table(result))
        console.print(
            f"overall recall {result.recall:.3f}, precision {result.precision:.3f}, "
            f"clean FP rate {result.fp_rate:.3f} over {len(result.seeds)} runs "
            f"in {result.elapsed_s:.1f}s",
            markup=False,
        )
    if not result.passed:
        raise typer.Exit(1)
