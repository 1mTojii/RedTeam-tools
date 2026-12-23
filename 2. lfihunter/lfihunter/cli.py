"""
This is the entry point of lfihunter, the file that actually runs when
you type "python -m lfihunter.cli ...". Its job is simple: read the
command-line flags the user typed, then call the real logic that lives
in scanner.py, reporter.py, and exporter.py.

Think of this file as the conductor. It doesn't do any scanning or
printing itself, it just reads what the user asked for and hands the
work off to the right place.

Usage:
    python -m lfihunter.cli --url "http://target/index.php?page=FUZZ"
    python -m lfihunter.cli --url "http://target/index.php?page=FUZZ" --category wrapper
    python -m lfihunter.cli --url "http://target/index.php?page=FUZZ" --json out.json --csv out.csv
"""

from __future__ import annotations

import argparse
import sys

from .exporter import export_csv, export_json
from .payloads import PAYLOADS
from .reporter import print_banner, print_finding, print_summary
from .scanner import FUZZ_MARKER, scan


def build_arg_parser() -> argparse.ArgumentParser:
    """Defines every command-line flag lfihunter understands."""
    p = argparse.ArgumentParser(
        prog="lfihunter",
        description=f"LFI and path traversal fuzzer. The URL must contain the literal marker {FUZZ_MARKER}.",
    )

    p.add_argument("--url", required=True, help=f"Target URL containing the literal marker {FUZZ_MARKER}")
    p.add_argument("--timeout", type=float, default=5.0, help="Per-request timeout in seconds (default: 5.0)")
    p.add_argument("--category", choices=["traversal", "bypass", "wrapper"], help="Only send payloads from this category")
    p.add_argument("--json", metavar="PATH", help="Export findings to a JSON file")
    p.add_argument("--csv", metavar="PATH", help="Export findings to a CSV file")
    p.add_argument("--quiet", action="store_true", help="Suppress the banner")

    return p


def run(argv: list[str] | None = None) -> int:
    """
    The actual entry point. Returns an integer exit code: 0 means
    success, 1 means something went wrong. This matters if lfihunter is
    ever called from a script that checks whether it succeeded or not.
    """
    args = build_arg_parser().parse_args(argv)

    # scan() also checks this, but checking here gives a friendlier error
    # with an example.
    if FUZZ_MARKER not in args.url:
        print(f"Error: URL must contain the literal marker '{FUZZ_MARKER}' where the payload should go.", file=sys.stderr)
        print(f'Example: --url "http://target/index.php?page={FUZZ_MARKER}"', file=sys.stderr)
        return 1

    payload_list = PAYLOADS
    if args.category:
        payload_list = [p for p in PAYLOADS if p.category == args.category]

    if not args.quiet:
        print_banner()
        print(f"target={args.url}  payloads={len(payload_list)}\n")

    summary = scan(args.url, timeout=args.timeout, payloads=payload_list)

    for finding in summary.findings:
        print_finding(finding)

    print_summary(summary)

    if args.json:
        export_json(summary, args.json)
        print(f"Wrote JSON export -> {args.json}")
    if args.csv:
        export_csv(summary, args.csv)
        print(f"Wrote CSV export -> {args.csv}")

    return 0


if __name__ == "__main__":
    sys.exit(run())
