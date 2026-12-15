"""Single-file HTML report (Jinja2, autoescaped, CSP with script hash)."""

from __future__ import annotations

import base64
import hashlib
import math
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from spoofwatch import __version__
from spoofwatch.detect.base import SEVERITY_ORDER
from spoofwatch.detect.pipeline import AircraftSummary, AnalysisResult
from spoofwatch.report.table import evidence_text, format_time, severity_label

__all__ = ["render_html", "template_environment"]

_TEMPLATE_DIR = Path(__file__).with_name("templates")

#: Inline sort script.  Its SHA-256 is the only script allowed by the CSP.
_SCRIPT = """(function () {
  var table = document.getElementById("findings-table");
  if (!table || !table.tBodies.length) { return; }
  var buttons = Array.prototype.slice.call(table.querySelectorAll("th button"));
  buttons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var col = parseInt(btn.getAttribute("data-col"), 10);
      var ascending = btn.getAttribute("data-dir") !== "ascending";
      var tbody = table.tBodies[0];
      var rows = Array.prototype.slice.call(tbody.rows);
      rows.sort(function (a, b) {
        var av = a.cells[col].getAttribute("data-value") || a.cells[col].textContent;
        var bv = b.cells[col].getAttribute("data-value") || b.cells[col].textContent;
        var an = parseFloat(av);
        var bn = parseFloat(bv);
        if (!isNaN(an) && !isNaN(bn)) { return ascending ? an - bn : bn - an; }
        return ascending ? av.localeCompare(bv) : bv.localeCompare(av);
      });
      rows.forEach(function (row) { tbody.appendChild(row); });
      buttons.forEach(function (other) {
        other.removeAttribute("data-dir");
        other.parentNode.setAttribute("aria-sort", "none");
      });
      btn.setAttribute("data-dir", ascending ? "ascending" : "descending");
      btn.parentNode.setAttribute("aria-sort", ascending ? "ascending" : "descending");
    });
  });
})();"""

_SCRIPT_HASH = base64.b64encode(hashlib.sha256(_SCRIPT.encode("utf-8")).digest()).decode("ascii")
_CSP = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "img-src data:; "
    f"script-src 'sha256-{_SCRIPT_HASH}'"
)

_MAP_WIDTH = 800.0
_MAP_HEIGHT = 520.0
_MAP_PAD = 28.0


def template_environment() -> Environment:
    """Jinja2 environment with autoescape on and strict undefined."""
    return Environment(
        loader=FileSystemLoader(str(_TEMPLATE_DIR)),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )


# ── Map geometry ───────────────────────────────────────────────


def _project_tracks(
    aircraft: list[AircraftSummary],
    receiver: tuple[float, float] | None,
) -> dict[str, Any]:
    points: list[tuple[float, float]] = []
    for item in aircraft:
        points.extend(item.track)
    if receiver is not None:
        points.append(receiver)
    if not points:
        return {
            "width": int(_MAP_WIDTH),
            "height": int(_MAP_HEIGHT),
            "receiver": None,
            "tracks": [],
        }
    mean_lat = sum(lat for lat, _ in points) / len(points)
    cos_lat = max(0.1, math.cos(math.radians(mean_lat)))

    def to_xy(lat: float, lon: float) -> tuple[float, float]:
        return lon * cos_lat, -lat

    projected = [to_xy(lat, lon) for lat, lon in points]
    xs = [p[0] for p in projected]
    ys = [p[1] for p in projected]
    min_x, max_x = min(xs), max(xs)
    min_y, max_y = min(ys), max(ys)
    span_x = max(max_x - min_x, 0.05)
    span_y = max(max_y - min_y, 0.05)
    avail_x = _MAP_WIDTH - 2 * _MAP_PAD
    avail_y = _MAP_HEIGHT - 2 * _MAP_PAD
    scale = min(avail_x / span_x, avail_y / span_y)
    offset_x = _MAP_PAD + (avail_x - span_x * scale) / 2.0
    offset_y = _MAP_PAD + (avail_y - span_y * scale) / 2.0

    def to_px(lat: float, lon: float) -> tuple[float, float]:
        x, y = to_xy(lat, lon)
        return (
            offset_x + (x - min_x) * scale,
            offset_y + (y - min_y) * scale,
        )

    tracks: list[dict[str, Any]] = []
    for item in aircraft:
        flagged = item.score > 0 or bool(item.rules)
        px_points = [to_px(lat, lon) for lat, lon in item.track]
        last = px_points[-1] if px_points else None
        tracks.append(
            {
                "icao": item.icao,
                "flagged": flagged,
                "points": " ".join(f"{x:.1f},{y:.1f}" for x, y in px_points),
                "marker": {"x": f"{last[0]:.1f}", "y": f"{last[1]:.1f}"} if last else None,
                "label": item.icao,
                "score": item.score,
            }
        )
    receiver_px = None
    if receiver is not None:
        rx, ry = to_px(receiver[0], receiver[1])
        receiver_px = {"x": f"{rx:.1f}", "y": f"{ry:.1f}"}
    return {
        "width": int(_MAP_WIDTH),
        "height": int(_MAP_HEIGHT),
        "receiver": receiver_px,
        "tracks": tracks,
    }


# ── Rendering ──────────────────────────────────────────────────


def _alert_rows(result: AnalysisResult) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for alert in result.alerts:
        rows.append(
            {
                "time": format_time(alert.ts),
                "ts": f"{alert.ts:.3f}",
                "icao": alert.icao,
                "rule": alert.rule,
                "severity": alert.severity,
                "severity_label": severity_label(alert.severity),
                "score": alert.score,
                "evidence": evidence_text(alert),
                "line_no": alert.line_no,
                "rule_version": alert.rule_version,
            }
        )
    return rows


def _aircraft_rows(result: AnalysisResult) -> list[dict[str, Any]]:
    rows = []
    for item in result.aircraft:
        rows.append(
            {
                "icao": item.icao,
                "callsign": item.callsign or "—",
                "fixes": item.fixes,
                "score": item.score,
                "rules": ", ".join(item.rules) if item.rules else "—",
                "first_seen": format_time(item.first_seen),
                "last_seen": format_time(item.last_seen),
                "max_alt_ft": item.max_alt_ft,
                "flagged": item.score > 0 or bool(item.rules),
            }
        )
    return rows


def _severity_for(result: AnalysisResult, icao: str) -> str:
    severities = [
        alert.severity
        for alert in result.alerts
        if alert.icao == icao
    ]
    if not severities:
        return ""
    return max(severities, key=lambda s: SEVERITY_ORDER.get(s, 0))


def render_html(result: AnalysisResult) -> str:
    """Render the complete single-file HTML report for ``result``."""
    flagged_aircraft = [a for a in result.aircraft if a.score > 0 or a.rules]
    receiver_name = "not set"
    receiver_coords: tuple[float, float] | None = None
    if result.receiver is not None:
        receiver_coords = (result.receiver.lat, result.receiver.lon)
        receiver_name = f"{result.receiver.lat:.4f}, {result.receiver.lon:.4f}"

    # Build map tracks with first rule and highest severity for accessible names.
    rules_by_icao = {item.icao: item.rules for item in result.aircraft}
    map_data = _project_tracks(result.aircraft, receiver_coords)
    for track in map_data["tracks"]:
        parts = [track["icao"]]
        rules = rules_by_icao.get(track["icao"], ())
        if rules:
            parts.append(rules[0])
        severity = _severity_for(result, track["icao"])
        if severity:
            parts.append(severity)
        track["label"] = ", ".join(parts)
    context = {
        "input_name": Path(result.input_name).name or "input",
        "summary": {
            "frames": result.stats.get("frames", 0),
            "aircraft": len(result.aircraft),
            "flagged_aircraft": len(flagged_aircraft),
            "alerts": len(result.alerts),
            "duration": format_time(result.duration_s),
            "crc_failures": result.stats.get("crc_failures", 0),
            "malformed": result.stats.get("malformed", 0),
            "out_of_order": result.stats.get("out_of_order", 0),
            "synthetic_time": bool(result.stats.get("synthetic_time", False)),
            "receiver": receiver_name,
            "input_sha256": result.input_sha256,
            "config_sha256": result.config_sha256,
            "rules": len(result.rule_versions),
        },
        "alerts": _alert_rows(result),
        "aircraft": _aircraft_rows(result),
        "map": map_data,
        "csp": _CSP,
        "script": _SCRIPT,
        "version": __version__,
    }
    template = template_environment().get_template("report.html.j2")
    return template.render(**context)
