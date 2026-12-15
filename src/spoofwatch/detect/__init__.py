"""Detection: rule base types, 9 rules, scorer, and the analysis pipeline."""

from spoofwatch.detect.base import SEVERITY_ORDER, Alert, Event, Rule, Severity
from spoofwatch.detect.pipeline import AnalysisResult, Detector, analyze_frames, detect_frames

__all__ = [
    "SEVERITY_ORDER",
    "Alert",
    "AnalysisResult",
    "Detector",
    "Event",
    "Rule",
    "Severity",
    "analyze_frames",
    "detect_frames",
]
