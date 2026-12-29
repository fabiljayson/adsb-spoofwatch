"""Command line interface for ADS-B SpoofWatch.

Exit codes (documented in docs/Accessibility.md):
0 ok, 1 findings above --fail-on (or evaluation FAIL), 2 usage error, 3 input error.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console

from spoofwatch import __version__
from spoofwatch.config import (
    ConfigError,
    Receiver,
    SpoofwatchConfig,
    load_config,
    parse_receiver,
    with_receiver,
)
from spoofwatch.decoder.adsb import Decoded, decode_frame, parse_hex
from spoofwatch.detect.pipeline import AnalysisResult, analyze_frames, severity_at_least
from spoofwatch.eval.harness import EvalResult
from spoofwatch.eval.harness import evaluate as run_evaluation
from spoofwatch.io.live import LiveReader, connect_feed
from spoofwatch.io.reader import FrameReader, InputError, open_input
from spoofwatch.report.html import render_html
from spoofwatch.report.jsonl import alert_record, to_jsonl
from spoofwatch.report.table import (
    alerts_table,
    eval_table,
    print_plain,
)
from spoofwatch.sim.traffic import (
    avr_text,
    generate,
    labels_payload,
    parse_attack_types,
    write_outputs,
)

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

_FAIL_ON = ("none", "low", "medium", "high")
_FORMATS = ("text", "json", "jsonl")


# ── Shared helpers ─────────────────────────────────────────────


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"spoofwatch {__version__}")
        raise typer.Exit(0)


def _fail(message: str, code: int) -> None:
    typer.echo(f"error: {message}", err=True)
    raise typer.Exit(code)


def _no_color_requested(flag: bool) -> bool:
    if flag or os.environ.get("NO_COLOR"):
        return True
    return not sys.stdout.isatty()


def _console(no_color: bool) -> Console:
    return Console(no_color=no_color, highlight=False, emoji=False, soft_wrap=False)


def _resolve_config(config_path: Path | None, command_config: Path | None) -> SpoofwatchConfig:
    chosen = command_config or config_path
    try:
        return load_config(chosen)
    except ConfigError as exc:
        _fail(str(exc), 3)
        raise AssertionError("unreachable") from exc


def _resolve_receiver(config: SpoofwatchConfig, text: str | None) -> SpoofwatchConfig:
    if text is None:
        return config
    try:
        receiver: Receiver = parse_receiver(text)
    except ConfigError as exc:
        _fail(str(exc), 2)
        raise AssertionError("unreachable") from exc
    return with_receiver(config, receiver)


def _max_file_mb(config: SpoofwatchConfig) -> float:
    env_value = os.environ.get("SPOOFWATCH_MAX_FILE_MB")
    if env_value:
        try:
            value = float(env_value)
        except ValueError:
            _fail(f"SPOOFWATCH_MAX_FILE_MB must be a number, got {env_value!r}", 2)
            raise AssertionError("unreachable") from None
        if value <= 0:
            _fail("SPOOFWATCH_MAX_FILE_MB must be positive", 2)
            raise AssertionError("unreachable") from None
        return value
    return float(config.limits.get("max_file_mb", 512.0))


def _check_output_path(path: Path, *, force: bool, what: str) -> Path:
    """Refuse directories, existing files (without ``--force``) and symlinks
    that resolve outside the current working directory (without ``--force``)."""
    if path.exists() and path.is_dir():
        _fail(f"{what} path is a directory: {path}", 3)
    if not force and path.is_symlink():
        target = path.resolve()
        cwd = Path.cwd().resolve()
        if not target.is_relative_to(cwd):
            _fail(
                f"refusing to write {what} through symlink {path} outside the working "
                "directory (use --force to allow it)",
                3,
            )
    if path.exists() and not force:
        _fail(f"{what} file already exists: {path} (use --force to overwrite)", 3)
    return path


def _install_sigint_handler(reader: LiveReader) -> None:
    """Close the feed on Ctrl-C so analysis finalizes instead of aborting."""
    import signal

    def _handler(signum: int, frame: object) -> None:
        del signum, frame
        reader.close()

    signal.signal(signal.SIGINT, _handler)


def _write_text(path: Path, text: str) -> None:
    try:
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        _fail(f"cannot write {path}: {exc}", 3)


# ── App ────────────────────────────────────────────────────────


@app.callback()
def main(
    ctx: typer.Context,
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Path to spoofwatch.toml (default: $SPOOFWATCH_CONFIG)."),
    ] = None,
    no_color: Annotated[
        bool, typer.Option("--no-color", help="Disable ANSI colour (also honours NO_COLOR).")
    ] = False,
) -> None:
    """ADS-B SpoofWatch — Mode S 1090 MHz decoder and spoofing detector."""
    ctx.obj = {"config": config, "no_color": no_color}


# ── decode ─────────────────────────────────────────────────────


def _decoded_payload(decoded: Decoded) -> dict[str, Any]:
    payload = asdict(decoded)
    payload.pop("velocity", None)
    return payload


@app.command()
def decode(
    ctx: typer.Context,
    hex_frame: Annotated[
        str,
        typer.Argument(help="One DF17/DF18 frame as hex, e.g. 8D4840D6202CC371C32CE0576098."),
    ],
    format: Annotated[str, typer.Option("--format", help="Output format: text or json.")] = "text",
    no_color: Annotated[bool, typer.Option("--no-color", help="Disable ANSI colour.")] = False,
) -> None:
    """Decode a single hex frame and print every field."""
    if format not in ("text", "json"):
        _fail(f"invalid --format {format!r}; choose text or json", 2)
    try:
        data = parse_hex(hex_frame)
    except ValueError as exc:
        _fail(str(exc), 2)
        raise AssertionError("unreachable") from exc
    if len(data) != 14:
        _fail("only 112-bit (14-byte, 28 hex digit) frames can be decoded", 2)
    decoded = decode_frame(data, ts=0.0)
    payload = _decoded_payload(decoded)
    if format == "json":
        typer.echo(json.dumps(payload, indent=2))
        return
    color = _no_color_requested(no_color or bool((ctx.obj or {}).get("no_color")))
    console = _console(color)
    for key, value in payload.items():
        if value is None:
            continue
        console.print(f"{key}: {value}", markup=False, highlight=False)


# ── simulate ───────────────────────────────────────────────────


@app.command()
def simulate(
    ctx: typer.Context,
    minutes: Annotated[
        float, typer.Option("--minutes", help="Duration of synthetic traffic in minutes.")
    ] = 10.0,
    aircraft: Annotated[int, typer.Option("--aircraft", help="Number of aircraft.")] = 25,
    attacks: Annotated[
        str, typer.Option("--attacks", help="Comma-separated attack types, or 'all'.")
    ] = "all",
    seed: Annotated[int, typer.Option("--seed", help="Random seed for deterministic output.")] = 42,
    output: Annotated[
        str, typer.Option("-o", "--output", help="Output .avr path (use '-' for stdout).")
    ] = "-",
    labels: Annotated[
        Path | None,
        typer.Option("--labels", help="Labels sidecar path (default: <stem>.labels.json)."),
    ] = None,
    receiver: Annotated[
        str | None, typer.Option("--receiver", help="Receiver position as lat,lon.")
    ] = None,
    config: Annotated[
        Path | None, typer.Option("--config", help="Path to spoofwatch.toml.")
    ] = None,
    force: Annotated[bool, typer.Option("--force", help="Overwrite existing files.")] = False,
    no_color: Annotated[bool, typer.Option("--no-color", help="Disable ANSI colour.")] = False,
) -> None:
    """Generate clean synthetic traffic with labelled attacks (writes files only)."""
    del no_color
    obj = ctx.obj or {}
    cfg = _resolve_receiver(_resolve_config(obj.get("config"), config), receiver)
    if minutes <= 0:
        _fail("--minutes must be positive", 2)
    if aircraft < 1:
        _fail("--aircraft must be at least 1", 2)
    try:
        attack_types = parse_attack_types(attacks)
    except ValueError as exc:
        _fail(str(exc), 2)
        raise AssertionError("unreachable") from exc

    sim = generate(
        seed=seed,
        minutes=minutes,
        aircraft_count=aircraft,
        attack_types=attack_types,
        receiver=cfg.receiver,
    )
    if output == "-":
        sys.stdout.write(avr_text(sim))
        if labels is not None:
            _write_text(labels, json.dumps(labels_payload(sim), indent=2) + "\n")
        return
    out_path = _check_output_path(Path(output), force=force, what="output")
    labels_path = labels if labels is not None else out_path.with_suffix(".labels.json")
    labels_path = _check_output_path(labels_path, force=force, what="labels")
    if labels_path == out_path:
        _fail("--labels must differ from --output", 2)
    written_out, written_labels = write_outputs(sim, out_path)
    if labels_path != written_labels:
        written_labels.unlink(missing_ok=True)
        _write_text(labels_path, json.dumps(labels_payload(sim), indent=2) + "\n")
        written_labels = labels_path
    typer.echo(
        f"wrote {written_out} ({len(sim.frames)} frames) and {written_labels} "
        f"({len(sim.labels)} labels)"
    )


# ── analyze ────────────────────────────────────────────────────


def _analysis_payload(result: AnalysisResult) -> dict[str, Any]:
    alerts = [
        alert_record(
            alert,
            input_sha256=result.input_sha256,
            config_sha256=result.config_sha256,
        )
        for alert in result.alerts
    ]
    return {
        "input": Path(result.input_name).name or result.input_name,
        "input_sha256": result.input_sha256,
        "config_sha256": result.config_sha256,
        "receiver": (
            {"lat": result.receiver.lat, "lon": result.receiver.lon}
            if result.receiver is not None
            else None
        ),
        "duration_s": round(result.duration_s, 3),
        "stats": result.stats,
        "aircraft": len(result.aircraft),
        "alerts": alerts,
    }


@app.command()
def analyze(
    ctx: typer.Context,
    input_file: Annotated[
        str | None,
        typer.Argument(help="AVR / MLAT AVR / 'epoch HEX' recording, or '-' for stdin."),
    ] = None,
    listen: Annotated[
        str | None,
        typer.Option(
            "--listen",
            help="Connect to a live feed at host:port instead of a file "
            "(e.g. a dump1090/readsb Beast port 30005 or SBS port 30003).",
        ),
    ] = None,
    input_format: Annotated[
        str,
        typer.Option(
            "--input-format",
            help="Live feed format: auto, beast, sbs or lines.",
        ),
    ] = "auto",
    duration: Annotated[
        float,
        typer.Option(
            "--duration",
            help="Seconds to capture from --listen (0 = until Ctrl-C).",
        ),
    ] = 0.0,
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
    format: Annotated[
        str, typer.Option("--format", help="Stdout format: text, json or jsonl.")
    ] = "text",
    plain: Annotated[
        bool,
        typer.Option("--plain", help="One finding per line, no tables or box drawing."),
    ] = False,
    config: Annotated[
        Path | None, typer.Option("--config", help="Path to spoofwatch.toml.")
    ] = None,
    force: Annotated[
        bool, typer.Option("--force", help="Overwrite existing output files.")
    ] = False,
    no_color: Annotated[bool, typer.Option("--no-color", help="Disable ANSI colour.")] = False,
) -> None:
    """Analyse a recording or live feed: build tracks, run the 9 rules, report."""
    obj = ctx.obj or {}
    if fail_on not in _FAIL_ON:
        _fail(f"invalid --fail-on {fail_on!r}; choose {', '.join(_FAIL_ON)}", 2)
    if format not in _FORMATS:
        _fail(f"invalid --format {format!r}; choose {', '.join(_FORMATS)}", 2)
    if input_format not in ("auto", "beast", "sbs", "lines"):
        _fail(
            f"invalid --input-format {input_format!r}; choose auto, beast, sbs or lines",
            2,
        )
    if duration < 0:
        _fail("--duration must be >= 0", 2)
    if listen is not None and input_file is not None:
        _fail("give either an input file or --listen, not both", 2)
    if listen is None and input_file is None:
        input_file = "-"
    cfg = _resolve_receiver(_resolve_config(obj.get("config"), config), receiver)
    if report is not None:
        _check_output_path(report, force=force, what="report")
    if jsonl is not None:
        _check_output_path(jsonl, force=force, what="jsonl")

    live_reader: LiveReader | None = None
    reader: FrameReader | LiveReader
    try:
        if listen is not None:
            stream = connect_feed(listen)
            live_reader = LiveReader(stream, input_format, duration_s=duration)
            name = f"live:{listen}"
            reader = live_reader
        else:
            name = input_file or "-"
            stream = open_input(name, max_file_mb=_max_file_mb(cfg))
            reader = FrameReader(
                stream,
                max_file_mb=_max_file_mb(cfg),
                max_line_chars=int(cfg.limits.get("max_line_chars", 128)),
                reorder_buffer_s=float(cfg.limits.get("reorder_buffer_s", 2.0)),
                timestamp_tolerance_s=float(cfg.limits.get("timestamp_tolerance_s", 5.0)),
            )
        if live_reader is not None:
            _install_sigint_handler(live_reader)
        result = analyze_frames(reader, cfg, cfg.receiver, input_name=name)
    except InputError as exc:
        _fail(str(exc), 3)
    except OSError as exc:
        _fail(f"cannot connect to {listen}: {exc}", 3)

    if report is not None:
        _write_text(report, render_html(result))
    if jsonl is not None:
        _write_text(
            jsonl,
            to_jsonl(
                result.alerts,
                input_sha256=result.input_sha256,
                config_sha256=result.config_sha256,
            ),
        )

    color = _no_color_requested(no_color or bool(obj.get("no_color")))
    console = _console(color)
    if format == "json":
        typer.echo(json.dumps(_analysis_payload(result), indent=2))
    elif format == "jsonl":
        sys.stdout.write(
            to_jsonl(
                result.alerts,
                input_sha256=result.input_sha256,
                config_sha256=result.config_sha256,
            )
        )
    elif plain:
        print_plain(console, result.alerts)
    else:
        console.print(
            f"Frames: {result.stats.get('frames', 0)}  "
            f"Aircraft: {len(result.aircraft)}  "
            f"Alerts: {len(result.alerts)}  "
            f"CRC failures: {result.stats.get('crc_failures', 0)}  "
            f"Duration: {result.duration_s:.1f} s",
            markup=False,
            highlight=False,
        )
        if result.stats.get("synthetic_time"):
            console.print(
                "Note: input has no timestamps; a synthetic 20 Hz clock was used and "
                "time-based rules were disabled.",
                markup=False,
                highlight=False,
            )
        if result.alerts:
            console.print(alerts_table(result.alerts))
        else:
            console.print("No findings.", markup=False, highlight=False)

    flagged = any(severity_at_least(alert.severity, fail_on) for alert in result.alerts)
    if flagged:
        raise typer.Exit(1)


# ── evaluate ───────────────────────────────────────────────────


def _eval_payload(result: EvalResult) -> dict[str, Any]:
    return {
        "seed": result.seeds[0] if result.seeds else None,
        "runs": len(result.runs),
        "seeds": result.seeds,
        "minutes": result.minutes,
        "aircraft": result.aircraft_count,
        "attack_types": list(result.attack_types),
        "total_labels": result.total_labels,
        "total_detected": result.total_detected,
        "total_alerts": result.total_alerts,
        "matched_alerts": result.matched_alerts,
        "false_alerts": result.false_alerts,
        "recall": round(result.recall, 4),
        "precision": round(result.precision, 4),
        "clean_aircraft": result.clean_aircraft,
        "clean_aircraft_flagged": result.clean_aircraft_flagged,
        "fp_rate": round(result.fp_rate, 4),
        "per_type": {
            attack_type: {
                "labels": metrics.labels,
                "detected": metrics.detected,
                "recall": round(metrics.recall, 4),
                "precision": round(metrics.precision, 4),
                "alerts": metrics.alerts,
                "matched_alerts": metrics.matched_alerts,
                "target": metrics.target,
            }
            for attack_type, metrics in result.per_type.items()
        },
        "elapsed_s": round(result.elapsed_s, 2),
        "passed": result.passed,
        "failures": list(result.failures),
    }


@app.command()
def evaluate(
    ctx: typer.Context,
    seed: Annotated[int, typer.Option("--seed", help="Base random seed.")] = 42,
    runs: Annotated[int, typer.Option("--runs", help="Number of seeds to evaluate.")] = 20,
    minutes: Annotated[
        float, typer.Option("--minutes", help="Recording length per run in minutes.")
    ] = 5.0,
    aircraft: Annotated[int, typer.Option("--aircraft", help="Aircraft per run.")] = 16,
    attacks: Annotated[
        str, typer.Option("--attacks", help="Comma-separated attack types, or 'all'.")
    ] = "all",
    format: Annotated[str, typer.Option("--format", help="Output format: text or json.")] = "text",
    plain: Annotated[bool, typer.Option("--plain", help="Plain text rows, no table.")] = False,
    receiver: Annotated[
        str | None, typer.Option("--receiver", help="Receiver position as lat,lon.")
    ] = None,
    config: Annotated[
        Path | None, typer.Option("--config", help="Path to spoofwatch.toml.")
    ] = None,
    no_color: Annotated[bool, typer.Option("--no-color", help="Disable ANSI colour.")] = False,
) -> None:
    """Score detection quality against the simulator's ground-truth labels."""
    if format not in ("text", "json"):
        _fail(f"invalid --format {format!r}; choose text or json", 2)
    if runs < 1:
        _fail("--runs must be at least 1", 2)
    try:
        attack_types = parse_attack_types(attacks)
    except ValueError as exc:
        _fail(str(exc), 2)
        raise AssertionError("unreachable") from exc
    obj = ctx.obj or {}
    cfg = _resolve_receiver(_resolve_config(obj.get("config"), config), receiver)
    result = run_evaluation(
        seed=seed,
        runs=runs,
        minutes=minutes,
        aircraft_count=aircraft,
        attack_types=attack_types,
        config=cfg,
        receiver=cfg.receiver,
    )
    if format == "json":
        typer.echo(json.dumps(_eval_payload(result), indent=2))
    else:
        console = _console(_no_color_requested(no_color or bool(obj.get("no_color"))))
        if plain:
            for attack_type, metrics in result.per_type.items():
                target = f" target>={metrics.target:.2f}" if metrics.target is not None else ""
                console.print(
                    f"{attack_type} labels={metrics.labels} detected={metrics.detected} "
                    f"recall={metrics.recall:.3f} precision={metrics.precision:.3f}{target}",
                    markup=False,
                    highlight=False,
                )
            console.print(
                f"CLEAN aircraft={result.clean_aircraft} "
                f"flagged={result.clean_aircraft_flagged} fp_rate={result.fp_rate:.3f}",
                markup=False,
                highlight=False,
            )
        else:
            console.print(eval_table(result))
        console.print(
            f"Seeds {result.seeds[0]}–{result.seeds[-1]} ({len(result.runs)} runs, "
            f"{result.minutes:g} min each): recall={result.recall:.3f} "
            f"precision={result.precision:.3f} FP rate={result.fp_rate:.3f} "
            f"[{'PASS' if result.passed else 'FAIL'}] in {result.elapsed_s:.1f} s",
            markup=False,
            highlight=False,
        )
        for failure in result.failures:
            console.print(f"FAIL: {failure}", markup=False, highlight=False)
    if not result.passed:
        raise typer.Exit(1)


# ── ui ─────────────────────────────────────────────────────────


@app.command()
def ui(
    ctx: typer.Context,
    port: Annotated[int, typer.Option("--port", help="Port to listen on.")] = 8000,
    source: Annotated[
        str, typer.Option("--source", help="Data source: sim, file or live.")
    ] = "sim",
    file: Annotated[
        Path | None, typer.Option("--file", help="Recording to replay (source=file).")
    ] = None,
    listen: Annotated[
        str | None,
        typer.Option(
            "--listen", help="dump1090/readsb TCP feed, e.g. 127.0.0.1:30005 (source=live)."
        ),
    ] = None,
    input_format: Annotated[
        str, typer.Option("--input-format", help="Feed format: auto, beast, sbs or lines.")
    ] = "auto",
    seed: Annotated[int, typer.Option("--seed", help="Simulator seed.")] = 42,
    aircraft: Annotated[int, typer.Option("--aircraft", help="Simulated aircraft count.")] = 16,
    minutes: Annotated[
        float, typer.Option("--minutes", help="Simulated recording length in minutes.")
    ] = 10.0,
    speed: Annotated[
        float, typer.Option("--speed", help="Playback speed multiplier for sim/file sources.")
    ] = 4.0,
    receiver: Annotated[
        str | None, typer.Option("--receiver", help="Receiver position as lat,lon.")
    ] = None,
    host: Annotated[str, typer.Option("--host", help="Bind address.")] = "127.0.0.1",
    config: Annotated[
        Path | None, typer.Option("--config", help="Path to spoofwatch.toml.")
    ] = None,
    no_color: Annotated[bool, typer.Option("--no-color", help="Disable ANSI colour.")] = False,
) -> None:
    """Serve the live detection dashboard in a browser."""
    del no_color  # the dashboard is a web UI; colour flags do not apply
    if source not in ("sim", "file", "live"):
        _fail(f"invalid --source {source!r}; choose sim, file or live", 2)
    obj = ctx.obj or {}
    cfg = _resolve_receiver(_resolve_config(obj.get("config"), config), receiver)
    try:
        import uvicorn

        from spoofwatch.ui.app import create_app
    except ImportError:
        _fail(
            "the dashboard requires the 'ui' extra: pip install 'spoofwatch[ui]'",
            3,
        )
        raise AssertionError("unreachable") from None
    try:
        app = create_app(
            cfg,
            source=source,
            file=str(file) if file else None,
            listen=listen,
            input_format=input_format,
            seed=seed,
            aircraft=aircraft,
            minutes=minutes,
            speed=speed,
            receiver=receiver,
        )
    except ValueError as exc:
        _fail(str(exc), 2)
        raise AssertionError("unreachable") from exc
    console = _console(_no_color_requested(False))
    console.print(
        f"SpoofWatch dashboard: http://{host}:{port}/  (source={source})",
        markup=False,
        highlight=False,
    )
    uvicorn.run(app, host=host, port=port, log_level="warning")
