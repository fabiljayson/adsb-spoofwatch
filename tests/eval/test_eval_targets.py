"""Marked evaluation tests: detector must meet recall/FP targets."""

from __future__ import annotations

import pytest

from spoofwatch.config import Receiver, load_config
from spoofwatch.eval.harness import evaluate

pytestmark = pytest.mark.eval

RECEIVER = Receiver(lat=3.7226, lon=11.5533)


def test_eval_targets_seed42() -> None:
    """3 runs x 2 min x 12 aircraft: all recall targets and FP rate."""
    result = evaluate(
        seed=42,
        runs=3,
        minutes=2.0,
        aircraft_count=12,
        config=load_config("spoofwatch.toml"),
        receiver=RECEIVER,
    )
    assert result.passed, result.failures
    for attack_type in ("TELEPORT", "ICAO_DUPLICATE", "FLOOD", "GHOST_SPAWN"):
        metrics = result.per_type[attack_type]
        assert metrics.labels > 0
        assert metrics.recall >= 0.90, (attack_type, metrics)
    assert result.fp_rate < 0.02
