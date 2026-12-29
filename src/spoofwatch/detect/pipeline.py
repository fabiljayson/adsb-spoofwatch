"""Analysis pipeline: frames -> CRC -> decode -> tracks -> rules -> scored alerts."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass, field, replace

from spoofwatch.config import Receiver, SpoofwatchConfig
from spoofwatch.decoder.adsb import Decoded, decode_frame
from spoofwatch.detect.base import SEVERITY_ORDER, Alert, Event, Rule
from spoofwatch.detect.rules import build_rules
from spoofwatch.detect.score import Scorer
from spoofwatch.io.live import LiveReader
from spoofwatch.io.reader import FrameReader, RawFrame
from spoofwatch.track.tracker import AircraftState, Tracker

__all__ = [
    "AircraftSummary",
    "AnalysisResult",
    "Detector",
    "analyze_frames",
    "detect_frames",
]

_GLOBAL_ICAO = "------"
#: When ICAO_DUPLICATE or TELEPORT is active for an ICAO, these rules are
#: expected to fire too (a clone alternates positions and speeds; returning
#: from a teleport looks like a velocity mismatch).  The more specific finding
#: wins: an alert is suppressed when the suppressor fired for the same ICAO
#: within +-window_s of the suppressor's first/last alert
#: (docs/Architecture.md hard part 6).
_SUPPRESSORS: dict[str, tuple[tuple[str, float], ...]] = {
    "TELEPORT": (("ICAO_DUPLICATE", 15.0),),
    "VELOCITY_MISMATCH": (("ICAO_DUPLICATE", 15.0), ("TELEPORT", 15.0)),
    "OUT_OF_RANGE": (("ICAO_DUPLICATE", 5.0), ("TELEPORT", 15.0)),
}


@dataclass(frozen=True, slots=True)
class AircraftSummary:
    """Per-aircraft facts for reports."""

    icao: str
    callsign: str | None
    fixes: int
    first_seen: float
    last_seen: float
    max_alt_ft: int | None
    score: int
    rules: tuple[str, ...]
    track: tuple[tuple[float, float], ...]


@dataclass(slots=True)
class AnalysisResult:
    """Everything the reporters need after analysing one input."""

    alerts: list[Alert]
    aircraft: list[AircraftSummary]
    stats: dict[str, float | int | bool | str]
    input_name: str
    input_sha256: str
    config_sha256: str
    receiver: Receiver | None
    duration_s: float
    rule_versions: dict[str, str] = field(default_factory=dict)


def _is_crc_relevant(df: int) -> bool:
    return df in (17, 18)


#: Rules that need a resolved fix; rules that need any decoded frame;
#: rules that see every frame (CRC failures included).
_FIX_RULES = frozenset(
    {
        "TELEPORT",
        "VELOCITY_MISMATCH",
        "ALTITUDE_JUMP",
        "ICAO_DUPLICATE",
        "OUT_OF_RANGE",
        "GHOST_SPAWN",
    }
)


_POSITION_RULES = frozenset({"FLOOD"})
_TRACK_RULES = frozenset({"INVALID_ICAO"})


def _split_rules(
    rules: list[Rule],
) -> tuple[list[Rule], list[Rule], list[Rule], list[Rule]]:
    crc_rules: list[Rule] = []
    fix_rules: list[Rule] = []
    position_rules: list[Rule] = []
    track_rules: list[Rule] = []
    for rule in rules:
        if rule.rule_id == "CRC_STORM":
            crc_rules.append(rule)
        elif rule.rule_id in _FIX_RULES:
            fix_rules.append(rule)
        elif rule.rule_id in _POSITION_RULES:
            position_rules.append(rule)
        elif rule.rule_id in _TRACK_RULES:
            track_rules.append(rule)
        else:
            position_rules.append(rule)
    return crc_rules, fix_rules, position_rules, track_rules


class Detector:
    """Stateful detector fed frame by frame."""

    _CACHE_LIMIT = 65536

    def __init__(
        self,
        config: SpoofwatchConfig,
        receiver: Receiver | None,
        *,
        synthetic_time: bool = False,
    ) -> None:
        self.config = config
        self.receiver = receiver
        self.tracker = Tracker(config, receiver)
        self.rules: list[Rule] = build_rules(config, receiver, synthetic_time=synthetic_time)
        (
            self._crc_rules,
            self._fix_rules,
            self._position_rules,
            self._track_rules,
        ) = _split_rules(self.rules)
        self._global_state = AircraftState(icao=_GLOBAL_ICAO)
        self.scorer = Scorer()
        self.alerts: list[Alert] = []
        self.frames_seen = 0
        self.crc_failures = 0
        self.ignored = 0
        self.synthetic_time = synthetic_time
        self.first_ts: float | None = None
        self.last_ts: float | None = None
        self._decode_cache: dict[bytes, Decoded] = {}

    # ── Helpers ────────────────────────────────────────────────

    def set_synthetic_time(self) -> None:
        """Disable time-based rules because the input has no timestamps."""
        if self.synthetic_time:
            return
        self.synthetic_time = True
        self.rules = build_rules(self.config, self.receiver, synthetic_time=True)
        (
            self._crc_rules,
            self._fix_rules,
            self._position_rules,
            self._track_rules,
        ) = _split_rules(self.rules)
        for state in self.tracker.states().values():
            state.rule_mem.clear()
        self._global_state.rule_mem.clear()

    def _record(self, alert: Alert) -> None:
        cfg = self.config.rules.get(alert.rule)
        version = cfg.version if cfg is not None else "1.0"
        self.alerts.append(replace(alert, rule_version=version))

    def _observe(self, event: Event, state: AircraftState) -> None:
        for rule in self._crc_rules:
            for alert in rule.observe(event, self._global_state):
                self._record(alert)
        if not event.crc_ok:
            return
        decoded = event.decoded
        if decoded is not None:
            if not state.rule_mem.get("_track_checked"):
                state.rule_mem["_track_checked"] = {"done": True}
                for rule in self._track_rules:
                    for alert in rule.observe(event, state):
                        self._record(alert)
            if decoded.kind == "position":
                for rule in self._position_rules:
                    for alert in rule.observe(event, state):
                        self._record(alert)
        if event.fix is not None:
            for rule in self._fix_rules:
                for alert in rule.observe(event, state):
                    self._record(alert)

    def process(self, raw: RawFrame) -> None:
        """Process one raw frame."""
        self.frames_seen += 1
        ts = raw.ts
        if self.first_ts is None:
            self.first_ts = ts
        self.last_ts = ts if self.last_ts is None else max(self.last_ts, ts)

        data = raw.data
        if len(data) != 14:
            self.ignored += 1
            return
        df = data[0] >> 3
        if not _is_crc_relevant(df):
            self.ignored += 1
            return
        template = self._decode_cache.get(data)
        if template is None:
            fresh = decode_frame(data, ts=ts)
            if len(self._decode_cache) >= self._CACHE_LIMIT:
                self._decode_cache.clear()
            self._decode_cache[data] = fresh
            decoded = fresh
        else:
            decoded = replace(template, ts=ts)
        if not decoded.crc_ok:
            self.crc_failures += 1
            event = Event(ts=ts, decoded=None, crc_ok=False, line_no=raw.line_no)
            self._observe(event, self._global_state)
            return
        state, fix = self.tracker.update(decoded)
        event = Event(ts=ts, decoded=decoded, fix=fix, crc_ok=True, line_no=raw.line_no)
        self._observe(event, state)

    # ── Finalisation ───────────────────────────────────────────

    def finalize(self) -> list[Alert]:
        """Apply duplicate suppression, score the alerts and sort them."""
        window_s = 5.0
        if "ICAO_DUPLICATE" in self.config.rules:
            window_s = self.config.rules["ICAO_DUPLICATE"].float_param("window_s")
        windows: dict[tuple[str, str], tuple[float, float]] = {}
        for alert in self.alerts:
            key = (alert.icao, alert.rule)
            first, last = windows.get(key, (alert.ts, alert.ts))
            windows[key] = (min(first, alert.ts), max(last, alert.ts))

        kept: list[Alert] = []
        for alert in self.alerts:
            suppressed = False
            for suppressor, margin in _SUPPRESSORS.get(alert.rule, ()):
                if suppressor == "ICAO_DUPLICATE":
                    margin = max(margin, window_s)
                span = windows.get((alert.icao, suppressor))
                if span is not None and span[0] - margin <= alert.ts <= span[1] + margin:
                    suppressed = True
                    break
            if not suppressed:
                kept.append(alert)

        kept.sort(key=lambda a: (a.ts, a.icao, a.rule))
        scored: list[Alert] = []
        for alert in kept:
            score = self.scorer.add(alert)
            scored.append(replace(alert, score=score))
        return scored


def detect_frames(
    frames: Iterable[RawFrame],
    config: SpoofwatchConfig,
    receiver: Receiver | None,
    *,
    synthetic_time: bool = False,
) -> tuple[list[Alert], Detector]:
    """Run the detector over an iterable of frames."""
    detector = Detector(config, receiver, synthetic_time=synthetic_time)
    for raw in frames:
        detector.process(raw)
    return detector.finalize(), detector


def _summarize_aircraft(detector: Detector, alerts: list[Alert]) -> list[AircraftSummary]:
    rules_by_icao: dict[str, set[str]] = {}
    for alert in alerts:
        rules_by_icao.setdefault(alert.icao, set()).add(alert.rule)
    summaries: list[AircraftSummary] = []
    for icao, state in detector.tracker.states().items():
        positions = state.positions
        track = tuple((p.lat, p.lon) for p in positions)
        if len(track) > 60:
            step = len(track) / 60.0
            track = tuple(track[int(i * step)] for i in range(60))
        alts = [p.alt_ft for p in positions if p.alt_ft is not None]
        summaries.append(
            AircraftSummary(
                icao=icao,
                callsign=state.callsign,
                fixes=len(positions),
                first_seen=state.first_seen,
                last_seen=state.last_seen,
                max_alt_ft=max(alts) if alts else None,
                score=detector.scorer.score_for(icao),
                rules=tuple(sorted(rules_by_icao.get(icao, set()))),
                track=track,
            )
        )
    summaries.sort(key=lambda a: (-a.score, a.icao))
    return summaries


def analyze_frames(
    reader: FrameReader | LiveReader,
    config: SpoofwatchConfig,
    receiver: Receiver | None,
    *,
    input_name: str,
) -> AnalysisResult:
    """Analyse every frame from ``reader`` and build the report result."""
    detector = Detector(config, receiver, synthetic_time=False)
    for raw in reader:
        if reader.stats.synthetic_time and not detector.synthetic_time:
            detector.set_synthetic_time()
        detector.process(raw)
    alerts = detector.finalize()
    stats = reader.stats
    aircraft = _summarize_aircraft(detector, alerts)
    duration_s = 0.0
    if detector.first_ts is not None and detector.last_ts is not None:
        duration_s = max(0.0, detector.last_ts - detector.first_ts)
    rule_versions = {name: cfg.version for name, cfg in config.rules.items()}
    return AnalysisResult(
        alerts=alerts,
        aircraft=aircraft,
        stats={
            "lines": stats.lines,
            "frames": stats.frames,
            "malformed": stats.malformed,
            "crc_failures": detector.crc_failures,
            "out_of_order": stats.out_of_order,
            "ignored": detector.ignored,
            "aircraft": len(aircraft),
            "synthetic_time": stats.synthetic_time,
        },
        input_name=input_name,
        input_sha256=stats.input_sha256,
        config_sha256=config.sha256,
        receiver=receiver,
        duration_s=duration_s,
        rule_versions=rule_versions,
    )


def severity_at_least(severity: str, threshold: str) -> bool:
    """True when ``severity`` is at or above ``threshold`` (``none`` matches nothing)."""
    if threshold == "none":
        return False
    return SEVERITY_ORDER.get(severity, 0) >= SEVERITY_ORDER.get(threshold, 99)


def input_sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
