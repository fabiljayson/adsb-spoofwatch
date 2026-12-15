"""Evaluation harness: simulator x seeds, alerts matched against labels.

Matching rule (docs/Architecture.md flow 4): an alert is a true positive for
a label when the rule id equals the label attack type, the ICAO equals the
label ICAO, and ``t_start - 2 s <= alert.ts <= t_end + 10 s``.

Reported metrics per attack type: labels, detected labels (recall), alerts of
that rule (precision = matched alerts / alerts).  Clean-traffic FP rate is
the fraction of clean aircraft (tracked ICAOs that are not an attack label)
that triggered any alert at all.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from spoofwatch.config import Receiver, SpoofwatchConfig, load_config
from spoofwatch.detect.base import Alert
from spoofwatch.detect.pipeline import detect_frames
from spoofwatch.io.reader import RawFrame
from spoofwatch.sim.traffic import ATTACK_TYPES, AttackLabel, generate

__all__ = [
    "FP_RATE_TARGET",
    "MATCH_AFTER_S",
    "MATCH_BEFORE_S",
    "RECALL_TARGETS",
    "EvalResult",
    "RunResult",
    "TypeMetrics",
    "alert_matches",
    "evaluate",
    "run_once",
]

MATCH_BEFORE_S = 2.0
MATCH_AFTER_S = 10.0
FP_RATE_TARGET = 0.02
RECALL_TARGETS: dict[str, float] = {
    "TELEPORT": 0.90,
    "ICAO_DUPLICATE": 0.90,
    "FLOOD": 0.90,
    "GHOST_SPAWN": 0.90,
}


@dataclass(frozen=True, slots=True)
class TypeMetrics:
    attack_type: str
    labels: int
    detected: int
    alerts: int
    matched_alerts: int

    @property
    def recall(self) -> float:
        return self.detected / self.labels if self.labels else 0.0

    @property
    def precision(self) -> float:
        if self.alerts == 0:
            return 1.0 if self.labels == 0 else 0.0
        return self.matched_alerts / self.alerts

    @property
    def target(self) -> float | None:
        return RECALL_TARGETS.get(self.attack_type)


@dataclass(frozen=True, slots=True)
class RunResult:
    seed: int
    frames: int
    alerts: tuple[Alert, ...]
    labels: tuple[AttackLabel, ...]
    clean_aircraft: int
    clean_aircraft_flagged: int
    labels_detected: int
    matched_alerts: int
    false_alerts: int


@dataclass(slots=True)
class EvalResult:
    seeds: list[int]
    runs: list[RunResult] = field(default_factory=list)
    per_type: dict[str, TypeMetrics] = field(default_factory=dict)
    clean_aircraft: int = 0
    clean_aircraft_flagged: int = 0
    total_labels: int = 0
    total_detected: int = 0
    total_alerts: int = 0
    matched_alerts: int = 0
    false_alerts: int = 0
    minutes: float = 5.0
    aircraft_count: int = 16
    attack_types: tuple[str, ...] = ATTACK_TYPES
    elapsed_s: float = 0.0
    failures: list[str] = field(default_factory=list)

    @property
    def fp_rate(self) -> float:
        return self.clean_aircraft_flagged / self.clean_aircraft if self.clean_aircraft else 0.0

    @property
    def recall(self) -> float:
        return self.total_detected / self.total_labels if self.total_labels else 0.0

    @property
    def precision(self) -> float:
        return self.matched_alerts / self.total_alerts if self.total_alerts else 1.0

    @property
    def passed(self) -> bool:
        return not self.failures


def alert_matches(alert: Alert, label: AttackLabel) -> bool:
    """True when ``alert`` is the expected detection for ``label``."""
    if alert.rule != label.type or alert.icao != label.icao:
        return False
    return label.t_start - MATCH_BEFORE_S <= alert.ts <= label.t_end + MATCH_AFTER_S


def run_once(
    seed: int,
    config: SpoofwatchConfig,
    receiver: Receiver | None,
    *,
    minutes: float = 5.0,
    aircraft_count: int = 16,
    attack_types: tuple[str, ...] = ATTACK_TYPES,
) -> RunResult:
    """Generate one recording from ``seed`` and analyse it in memory."""
    rec = receiver or config.receiver
    if rec is None:
        raise ValueError("evaluation needs a receiver position")
    sim = generate(
        seed=seed,
        minutes=minutes,
        aircraft_count=aircraft_count,
        attack_types=attack_types,
        receiver=rec,
    )
    frames = (RawFrame(ts=f.ts, data=f.data, line_no=i + 1) for i, f in enumerate(sim.frames))
    alerts, detector = detect_frames(frames, config, rec)

    labels = list(sim.labels)
    matched_alert_indexes: set[int] = set()
    detected_labels: set[int] = set()
    for ai, alert in enumerate(alerts):
        for li, label in enumerate(labels):
            if alert_matches(alert, label):
                matched_alert_indexes.add(ai)
                detected_labels.add(li)

    attack_icaos = {label.icao for label in labels}
    clean_icaos = [icao for icao in detector.tracker.states() if icao not in attack_icaos]
    alerted_icaos = {alert.icao for alert in alerts}
    clean_flagged = sum(1 for icao in clean_icaos if icao in alerted_icaos)

    return RunResult(
        seed=seed,
        frames=len(sim.frames),
        alerts=tuple(alerts),
        labels=tuple(labels),
        clean_aircraft=len(clean_icaos),
        clean_aircraft_flagged=clean_flagged,
        labels_detected=len(detected_labels),
        matched_alerts=len(matched_alert_indexes),
        false_alerts=len(alerts) - len(matched_alert_indexes),
    )


def evaluate(
    *,
    seed: int = 42,
    runs: int = 1,
    minutes: float = 5.0,
    aircraft_count: int = 16,
    attack_types: tuple[str, ...] = ATTACK_TYPES,
    config: SpoofwatchConfig | None = None,
    receiver: Receiver | None = None,
) -> EvalResult:
    """Run the detector on ``runs`` seeds starting at ``seed``."""
    if runs < 1:
        raise ValueError("runs must be at least 1")
    cfg = config or load_config()
    result = EvalResult(
        seeds=[seed + i for i in range(runs)],
        minutes=minutes,
        aircraft_count=aircraft_count,
        attack_types=attack_types,
    )

    started = time.perf_counter()
    type_labels: dict[str, int] = {t: 0 for t in attack_types}
    type_detected: dict[str, int] = {t: 0 for t in attack_types}
    type_alerts: dict[str, int] = {t: 0 for t in attack_types}
    type_matched: dict[str, int] = {t: 0 for t in attack_types}

    for run_seed in result.seeds:
        run = run_once(
            run_seed,
            cfg,
            receiver,
            minutes=minutes,
            aircraft_count=aircraft_count,
            attack_types=attack_types,
        )
        result.runs.append(run)
        result.total_labels += len(run.labels)
        result.total_detected += run.labels_detected
        result.total_alerts += len(run.alerts)
        result.matched_alerts += run.matched_alerts
        result.false_alerts += run.false_alerts
        result.clean_aircraft += run.clean_aircraft
        result.clean_aircraft_flagged += run.clean_aircraft_flagged

        # Per-type counts for this run.
        run_detected: set[int] = set()
        run_alert_matches = 0
        for label in run.labels:
            type_labels[label.type] = type_labels.get(label.type, 0) + 1
        for alert in run.alerts:
            if alert.rule in type_alerts:
                type_alerts[alert.rule] += 1
            for li, label in enumerate(run.labels):
                if alert_matches(alert, label):
                    type_matched[label.type] = type_matched.get(label.type, 0) + 1
                    run_detected.add(li)
                    run_alert_matches += 1
        assert run_alert_matches == run.matched_alerts
        for li in run_detected:
            type_detected[run.labels[li].type] = type_detected.get(run.labels[li].type, 0) + 1

    result.elapsed_s = time.perf_counter() - started
    for attack_type in attack_types:
        result.per_type[attack_type] = TypeMetrics(
            attack_type=attack_type,
            labels=type_labels.get(attack_type, 0),
            detected=type_detected.get(attack_type, 0),
            alerts=type_alerts.get(attack_type, 0),
            matched_alerts=type_matched.get(attack_type, 0),
        )

    for attack_type, target in RECALL_TARGETS.items():
        metrics = result.per_type.get(attack_type)
        if metrics is not None and metrics.labels > 0 and metrics.recall < target:
            result.failures.append(
                f"recall {attack_type} {metrics.recall:.2f} < target {target:.2f}"
            )
    if result.clean_aircraft > 0 and result.fp_rate >= FP_RATE_TARGET:
        result.failures.append(
            f"clean-traffic FP rate {result.fp_rate:.3f} >= target {FP_RATE_TARGET:.2f}"
        )
    return result
