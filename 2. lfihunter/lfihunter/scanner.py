"""
This is the core of lfihunter. Everything else (the CLI, the reporter,
the exporter) is just wrapping around what happens in this file.

The basic idea, in plain English:
    1. Take a URL that has the word FUZZ somewhere in it.
    2. For every payload in our list, swap FUZZ for that payload's value
       and send the request.
    3. Look at what comes back. If it contains the signature we expect
       for that payload, record it as a hit.
    4. Move on to the next payload.

That's really it. There's no cleverness beyond "try things, check the
response." The only slightly fiddly part is handling the base64 wrapper
payloads differently, since their output doesn't have one fixed string
we can search for.
"""

from __future__ import annotations

import base64
import http.client
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from .payloads import PAYLOADS, Payload

# The spot in the user's URL where each payload gets substituted.
FUZZ_MARKER = "FUZZ"

# Matches only if the ENTIRE string is base64 characters. Whitespace is
# allowed because some servers wrap long base64 output across lines.
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/=\s]+$")


@dataclass
class Finding:
    """
    One confirmed hit. We keep the whole payload object (not just its
    name) so the reporter/exporter can show details like which category
    it belonged to.
    """
    payload: Payload
    url_used: str
    status_code: int
    response_snippet: str


@dataclass
class ScanSummary:
    """
    The overall result of a full scan run. total_sent counts every
    payload we tried, findings is the list of confirmed hits, and errors
    counts requests that failed for network reasons (timeout, connection
    refused, and so on) rather than failing to match a signature.
    """
    total_sent: int = 0
    findings: list[Finding] = field(default_factory=list)
    errors: int = 0


def _looks_like_base64_blob(text: str, min_len: int = 40) -> bool:
    """
    A rough guess at "does this response look like raw base64 output".

    We use this specifically for the php://filter payloads, since their
    output changes every time (it depends on the actual source code of
    the file being read) so there's no single fixed string we can search
    for like we do with /etc/passwd's "root:".

    Two checks happen here:
      1. Is the string at least min_len characters long? A tiny string
         is probably just a short error message, not real base64 output.
      2. Does the string contain "<" or ">"? If so, it's probably still
         an HTML error page, not raw base64 text, so we reject it.
    """
    stripped = text.strip()

    if len(stripped) < min_len:
        return False

    if "<" in stripped or ">" in stripped:
        return False

    return bool(_BASE64_RE.match(stripped))


def scan(url_template: str, timeout: float = 5.0, payloads: list[Payload] | None = None) -> ScanSummary:
    """
    Runs every payload against url_template and returns a ScanSummary.

    url_template must contain the literal text FUZZ somewhere in it,
    e.g. "http://target/index.php?page=FUZZ". We check for that up front
    and raise an error immediately if it's missing, rather than silently
    sending the same unmodified URL over and over.
    """
    if FUZZ_MARKER not in url_template:
        raise ValueError(f"URL template must contain the literal marker '{FUZZ_MARKER}'")

    payload_list = payloads if payloads is not None else PAYLOADS

    summary = ScanSummary()

    # Requests go out one at a time. Slower than threading, but simple to
    # follow and gentle on the target.
    for payload in payload_list:
        target_url = url_template.replace(FUZZ_MARKER, payload.value)

        summary.total_sent += 1

        # A failed request says nothing about whether the payload works,
        # so one failure must not stop the whole scan.
        try:
            # An honest User-Agent, so this traffic is easy to spot in the
            # target's logs instead of posing as a browser.
            req = urllib.request.Request(target_url, headers={"User-Agent": "lfihunter/1.0"})

            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = resp.status
                # 8 KB is enough to find a signature, and the cap protects
                # the scan from a target that returns a huge response.
                body = resp.read(8192).decode(errors="replace")

        except urllib.error.HTTPError as e:
            # Still check the body on 4xx/5xx: some frameworks return an
            # error status for odd input and leak the file anyway.
            status = e.code
            try:
                body = e.read(8192).decode(errors="replace")
            except Exception:
                body = ""

        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException):
            # Real network failures, including URLs that became malformed
            # after substitution (some encoding-bypass payloads do this).
            summary.errors += 1
            continue

        hit = False

        if payload.signature == "__BASE64_LIKELY__":
            # php://filter output has no fixed string to search for (see
            # payloads.py), so check whether the response looks like base64.
            if _looks_like_base64_blob(body):
                hit = True
        elif payload.signature.lower() in body.lower():
            # Case-insensitive, so "ROOT:" vs "root:" doesn't hide a hit.
            hit = True

        if hit:
            # A short one-line snippet is enough evidence for the report.
            snippet = body[:200].replace("\n", " ").replace("\r", "")
            summary.findings.append(Finding(
                payload=payload,
                url_used=target_url,
                status_code=status,
                response_snippet=snippet,
            ))

    return summary
