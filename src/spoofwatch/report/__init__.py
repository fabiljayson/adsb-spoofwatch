"""Output adapters: Rich table, JSON Lines and the single-file HTML report."""

from spoofwatch.report.jsonl import alert_record, to_jsonl
from spoofwatch.report.table import alerts_table, eval_table, plain_line

__all__ = [
    "alert_record",
    "alerts_table",
    "eval_table",
    "plain_line",
    "to_jsonl",
]
