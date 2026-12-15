"""
Helpers for never printing a real secret back out.

If vibecheck finds a live API key or a password in a config file, the whole
point is to tell you it is exposed, not to splash the actual value across your
terminal, your JSON report, or your screen share. So anything sensitive goes
through here first and comes out with the middle masked, keeping just enough
on each end that you can recognise which key it is.
"""

from __future__ import annotations


def mask(secret: str, keep: int = 4) -> str:
    """
    Turn a secret into something safe to show.

    "sk_live_51HxQabcdef1234567890" -> "sk_l...7890  (28 chars)"

    We keep a few characters at the front (usually a recognisable prefix like
    sk_live or AKIA) and a few at the end, and replace the middle with dots.
    The length is shown so you still have a sense of what it was.
    """
    secret = secret.strip()
    n = len(secret)

    if n == 0:
        return "(empty)"

    # Too short to safely show any of it, so show none.
    if n <= keep * 2:
        return f"{'*' * n}  ({n} chars)"

    head = secret[:keep]
    tail = secret[-keep:]
    return f"{head}...{tail}  ({n} chars)"


def mask_env_line(line: str) -> str:
    """
    Redact the value half of a KEY=VALUE line from a config/env file, so we
    can show that a variable exists and leaks without showing its contents.

    "STRIPE_SECRET_KEY=sk_live_abc123" -> "STRIPE_SECRET_KEY=sk_l...c123  (12 chars)"
    """
    if "=" not in line:
        return line.strip()

    key, _, value = line.partition("=")
    value = value.strip().strip('"').strip("'")
    if not value:
        return f"{key.strip()}=(empty)"
    return f"{key.strip()}={mask(value)}"
