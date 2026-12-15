"""
Saving results to disk as JSON or CSV, so a run can be kept, diffed later, or
attached to a report. Same shape as the terminal output, nothing new computed
here. Every value is already redacted by the time a Finding reaches this file,
so the exports are safe to keep and share.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

from .finding import Finding


def _rows(findings: list[Finding]) -> list[dict]:
    return [
        {
            "check": f.check,
            "severity": f.severity,
            "title": f.title,
            "url": f.url,
            "evidence": f.evidence,
            "advice": f.advice,
        }
        for f in findings
    ]


def export_json(findings: list[Finding], path: str) -> None:
    data = {
        "tool": "vibecheck",
        "findings": _rows(findings),
        "count": len(findings),
    }
    Path(path).write_text(json.dumps(data, indent=2))


def export_csv(findings: list[Finding], path: str) -> None:
    fieldnames = ["check", "severity", "title", "url", "evidence", "advice"]
    with open(path, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in _rows(findings):
            writer.writerow(row)
