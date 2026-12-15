"""Command line interface for ADS-B SpoofWatch.

Exit codes (documented in docs/Accessibility.md):
0 ok, 1 findings above --fail-on, 2 usage error, 3 input error.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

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


@app.command()
def decode(
    hex_frame: Annotated[
        str,
        typer.Argument(help="One DF17/DF18 frame as hex, e.g. 8D4840D6202CC371C32CE0576098."),
    ],
    format: Annotated[str, typer.Option("--format", help="Output format: text or json.")] = "text",
) -> None:
    """Decode a single hex frame and print every field."""
    typer.echo(f"decode: not implemented yet (frame={hex_frame}, format={format})")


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
) -> None:
    """Generate clean synthetic traffic with labelled attacks (writes files only)."""
    typer.echo(
        f"simulate: not implemented yet (minutes={minutes}, aircraft={aircraft}, "
        f"attacks={attacks}, seed={seed}, output={output}, force={force})"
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
) -> None:
    """Analyse a recording: build tracks, run the 9 rules, report findings."""
    typer.echo(
        f"analyze: not implemented yet (input={input_file}, receiver={receiver}, "
        f"report={report}, jsonl={jsonl}, fail_on={fail_on})"
    )


@app.command()
def evaluate(
    seed: Annotated[int, typer.Option("--seed", help="Base random seed.")] = 42,
    runs: Annotated[int, typer.Option("--runs", help="Number of seeds to evaluate.")] = 20,
    format: Annotated[str, typer.Option("--format", help="Output format: text or json.")] = "text",
) -> None:
    """Score detection quality against the simulator's ground-truth labels."""
    typer.echo(f"evaluate: not implemented yet (seed={seed}, runs={runs}, format={format})")
