"""
The entry point. Run with:

    python -m vibecheck.cli --url https://yoursite.example --i-own-this

Like lfihunter's CLI, this file is the conductor. It reads the flags, makes you
confirm you are allowed to test the target, runs the checks, and hands the
results to the reporter and exporter. The real work is in checks.py.

The authorization gate is not decoration. vibecheck reads real files and
headers off a live site, so it refuses to run until you have both passed
--i-own-this and typed the target's own hostname back. That makes "I ran it on
the wrong site by accident" much harder to do.
"""

from __future__ import annotations

import argparse
import sys
import urllib.parse

from . import checks
from .exporter import export_csv, export_json
from .reporter import print_banner, print_report


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="vibecheck",
        description="Safe, read-only checks for common vibecoded web app "
                    "mistakes. Only run it on a site you own or are allowed "
                    "to test.",
    )
    p.add_argument("--url", required=True,
                   help="Base URL of the site to check, e.g. https://site.example")
    p.add_argument("--i-own-this", action="store_true",
                   help="Confirm you own or have written permission to test "
                        "this target. Required.")
    p.add_argument("--yes", action="store_true",
                   help="Skip the typed-hostname confirmation prompt (for "
                        "scripts and CI). Still requires --i-own-this.")
    p.add_argument("--subdomains", metavar="PATH",
                   help="Optional file with one subdomain per line, checked "
                        "for takeover. vibecheck never guesses subdomains on "
                        "its own.")
    p.add_argument("--only", metavar="CHECK",
                   help="Run a single check by name: "
                        + ", ".join(name for name, _ in checks.SITE_CHECKS))
    p.add_argument("--timeout", type=float, default=8.0,
                   help="Per-request timeout in seconds (default: 8.0)")
    p.add_argument("--json", metavar="PATH", help="Write findings to a JSON file")
    p.add_argument("--csv", metavar="PATH", help="Write findings to a CSV file")
    p.add_argument("--quiet", action="store_true", help="Suppress the banner")
    return p


def _confirm_authorization(url: str, assume_yes: bool) -> bool:
    """
    Make the user prove, twice, that they mean to scan this target.

    First they must have passed --i-own-this. Then, unless --yes was given for
    unattended runs, they have to type the target's hostname back. Getting the
    hostname wrong, or leaving it blank, stops the run.
    """
    host = urllib.parse.urlsplit(url).hostname or ""

    if assume_yes:
        return True

    print("vibecheck reads real files and headers from a live site.")
    print("Only continue if you own this target or have written permission "
          "to test it.")
    try:
        typed = input(f"Type the target hostname to confirm [{host}]: ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\nNo confirmation given. Stopping.")
        return False

    if typed != host:
        print(f"That did not match '{host}'. Stopping, nothing was scanned.")
        return False
    return True


def _load_subdomains(path: str) -> list[str]:
    try:
        with open(path) as fh:
            return [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    except OSError as e:
        print(f"Could not read subdomains file: {e}", file=sys.stderr)
        return []


def run(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    if not args.url.startswith(("http://", "https://")):
        print("Error: --url must start with http:// or https://", file=sys.stderr)
        return 1

    # Gate one: the explicit flag.
    if not args.i_own_this:
        print("Refusing to run without --i-own-this.", file=sys.stderr)
        print("Only scan sites you own or have written permission to test.",
              file=sys.stderr)
        return 1

    # Gate two: type the hostname back (unless --yes for CI).
    if not _confirm_authorization(args.url, args.yes):
        return 1

    if not args.quiet:
        print_banner()
        print(f"target = {args.url}\n")

    findings = []

    # Pick which site checks to run.
    to_run = checks.SITE_CHECKS
    if args.only:
        to_run = [(n, fn) for n, fn in checks.SITE_CHECKS if n == args.only]
        if not to_run:
            print(f"Unknown check '{args.only}'. Options: "
                  + ", ".join(n for n, _ in checks.SITE_CHECKS), file=sys.stderr)
            return 1

    for name, fn in to_run:
        try:
            findings.extend(fn(args.url, args.timeout))
        except Exception as e:
            # One broken check must never sink the whole run.
            print(f"(check '{name}' errored and was skipped: {e})",
                  file=sys.stderr)

    # Subdomain takeover only runs when you hand it a list.
    if args.subdomains and (not args.only or args.only == "takeover"):
        subs = _load_subdomains(args.subdomains)
        if subs:
            try:
                findings.extend(checks.check_subdomain_takeover(subs, args.timeout))
            except Exception as e:
                print(f"(subdomain check errored: {e})", file=sys.stderr)

    print_report(findings)

    if args.json:
        export_json(findings, args.json)
        print(f"Wrote JSON -> {args.json}")
    if args.csv:
        export_csv(findings, args.csv)
        print(f"Wrote CSV -> {args.csv}")

    return 0


if __name__ == "__main__":
    sys.exit(run())
