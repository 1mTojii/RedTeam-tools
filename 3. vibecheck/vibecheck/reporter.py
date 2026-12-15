"""
All of the terminal printing lives here. No scanning logic, just colours and
layout. Same idea as lfihunter: the \033[...m sequences are ANSI colour codes
the terminal understands, and RESET turns the colour back off so it doesn't
bleed into later lines.
"""

from __future__ import annotations

from .finding import Finding, sort_key

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
PINK = "\033[38;5;198m"
CYAN = "\033[38;5;51m"
RED = "\033[31m"
YELLOW = "\033[33m"
GREY = "\033[90m"

BANNER = r"""
       _ _               _               _
__   _(_) |__   ___  ___| |__   ___  ___| | __
\ \ / / | '_ \ / _ \/ __| '_ \ / _ \/ __| |/ /
 \ V /| | |_) |  __/ (__| | | |  __/ (__|   <
  \_/ |_|_.__/ \___|\___|_| |_|\___|\___|_|\_\
      safe, read-only vibecoded-app checks
"""

# Colour per severity, so the eye finds the serious ones first.
_SEV_COLOR = {
    "high": RED,
    "medium": YELLOW,
    "low": CYAN,
    "info": GREY,
}


def print_banner() -> None:
    print(f"{BOLD}{PINK}{BANNER}{RESET}")


def print_finding(f: Finding) -> None:
    color = _SEV_COLOR.get(f.severity, RESET)
    tag = f.severity.upper()
    print(f"{color}{BOLD}[{tag}]{RESET} {f.title}  {DIM}({f.check}){RESET}")
    print(f"      {DIM}url      : {f.url}{RESET}")
    print(f"      {DIM}evidence : {f.evidence}{RESET}")
    print(f"      {DIM}fix      : {f.advice}{RESET}\n")


def print_report(findings: list[Finding]) -> None:
    """Print every finding, worst first, then a short tally."""
    if findings:
        for f in sorted(findings, key=sort_key):
            print_finding(f)

    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    print(f"{DIM}{'-' * 60}{RESET}")
    print(f"{BOLD}Summary{RESET}")
    print(f"  {RED}high{RESET}   : {counts['high']}")
    print(f"  {YELLOW}medium{RESET} : {counts['medium']}")
    print(f"  {CYAN}low{RESET}    : {counts['low']}")
    print(f"  {GREY}info{RESET}   : {counts['info']}")
    print(f"{DIM}{'-' * 60}{RESET}")

    if not findings:
        print(f"{DIM}Nothing flagged. That does not prove the site is safe,{RESET}")
        print(f"{DIM}only that these specific checks found nothing this run.{RESET}")
