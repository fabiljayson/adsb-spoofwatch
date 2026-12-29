"""Evaluation harness unit tests (fast paths; targets live in tests/eval)."""

from __future__ import annotations

import pytest

from spoofwatch.config import Receiver, load_config
from spoofwatch.detect.base import Alert
from spoofwatch.eval.harness import (
    FP_RATE_TARGET,
    MATCH_AFTER_S,
    MATCH_BEFORE_S,
    RECALL_TARGETS,
    TypeMetrics,
    alert_matches,
    evaluate,
    run_once,
)
from spoofwatch.sim.traffic import ATTACK_TYPES, AttackLabel

RECEIVER = Receiver(lat=3.7226, lon=11.5533)
CONFIG = load_config("spoofwatch.toml")


def _alert(ts: float, rule: str = "TELEPORT", icao: str = "4840D6") -> Alert:
    return Alert(
        ts=ts,
        icao=icao,
        rule=rule,
        severity="high",
        score=50,
        evidence={},
    )


def _label(
    attack_type: str = "TELEPORT",
    icao: str = "4840D6",
    t_start: float = 10.0,
    t_end: float = 20.0,
) -> AttackLabel:
    return AttackLabel(type=attack_type, icao=icao, t_start=t_start, t_end=t_end)


def test_alert_matches_window() -> None:
    label = _label()
    assert alert_matches(_alert(10.0), label)
    assert alert_matches(_alert(20.0 + MATCH_AFTER_S), label)
    assert alert_matches(_alert(10.0 - MATCH_BEFORE_S), label)
    assert not alert_matches(_alert(20.0 + MATCH_AFTER_S + 0.1), label)
    assert not alert_matches(_alert(10.0 - MATCH_BEFORE_S - 0.1), label)


def test_alert_matches_requires_rule_and_icao() -> None:
    label = _label()
    assert not alert_matches(_alert(15.0, rule="FLOOD"), label)
    assert not alert_matches(_alert(15.0, icao="40621D"), label)


def test_type_metrics_properties() -> None:
    m = TypeMetrics(attack_type="TELEPORT", labels=10, detected=9, alerts=12, matched_alerts=10)
    assert m.recall == pytest.approx(0.9)
    assert m.precision == pytest.approx(10 / 12)
    assert m.target == RECALL_TARGETS["TELEPORT"]
    empty = TypeMetrics(attack_type="X", labels=0, detected=0, alerts=0, matched_alerts=0)
    assert empty.recall == 0.0
    assert empty.precision == 1.0
    assert empty.target is None


def test_evaluate_validates_runs() -> None:
    with pytest.raises(ValueError):
        evaluate(runs=0)


def test_run_once_small() -> None:
    result = run_once(
        42,
        CONFIG,
        RECEIVER,
        minutes=0.5,
        aircraft_count=3,
        attack_types=("FLOOD", "INVALID_ICAO"),
    )
    assert result.frames > 0
    assert {label.type for label in result.labels} == {"FLOOD", "INVALID_ICAO"}
    # At least the deterministic INVALID_ICAO and FLOOD attacks are caught.
    assert result.labels_detected >= 1
    assert result.clean_aircraft >= 0


def test_evaluate_small_passes() -> None:
    result = evaluate(
        seed=42,
        runs=1,
        minutes=0.5,
        aircraft_count=3,
        attack_types=("INVALID_ICAO",),
        config=CONFIG,
        receiver=RECEIVER,
    )
    assert result.passed, result.failures
    assert result.per_type["INVALID_ICAO"].labels >= 1
    assert pytest.approx(0.02) == FP_RATE_TARGET
    assert set(result.attack_types) <= set(ATTACK_TYPES)
