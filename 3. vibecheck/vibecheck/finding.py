"""
The one shape every check produces: a Finding.

Keeping this in its own small file means the scanner, the reporter and the
exporter all agree on exactly what a result looks like, and nobody has to
import the big checks file just to describe a result.
"""

from __future__ import annotations

from dataclasses import dataclass

# Severity is a plain string on purpose, so the JSON and CSV exports read
# naturally without any lookup table. These are the only values a check
# should ever use.
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


@dataclass
class Finding:
    """
    One thing worth telling the user about.

    check       which check produced this, e.g. "exposed-git"
    severity    one of high, medium, low, info
    title       a short human headline
    url         the exact URL or host the finding is about
    evidence    the proof, already redacted where it was sensitive
    advice      plain-language "here is how you'd fix it"
    """
    check: str
    severity: str
    title: str
    url: str
    evidence: str
    advice: str


def sort_key(f: Finding) -> int:
    """Used to print the scariest findings first."""
    return SEVERITY_ORDER.get(f.severity, 99)
