"""Evaluation harness (simulator x seeds, alert/label matching, metrics)."""

from spoofwatch.eval.harness import (
    FP_RATE_TARGET,
    RECALL_TARGETS,
    EvalResult,
    RunResult,
    TypeMetrics,
    alert_matches,
    evaluate,
    run_once,
)

__all__ = [
    "FP_RATE_TARGET",
    "RECALL_TARGETS",
    "EvalResult",
    "RunResult",
    "TypeMetrics",
    "alert_matches",
    "evaluate",
    "run_once",
]
