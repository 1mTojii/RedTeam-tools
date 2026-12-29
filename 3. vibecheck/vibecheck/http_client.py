"""
One tiny place for talking to the network, so every other file in vibecheck
asks for a page the exact same way.

There is nothing clever here. It is a wrapper around urllib that does a plain
GET, reads a capped amount of the body so a huge response can't eat all our
memory, and always hands back the same simple shape no matter what happened.
Because every check in this tool only ever reads, this is the only door to the
outside world the whole program has.
"""

from __future__ import annotations

import http.client
import urllib.error
import urllib.request
from dataclasses import dataclass, field

# A polite, honest User-Agent. We want this traffic to be easy to spot in the
# target's own logs, not disguised as a normal browser. If someone sees this
# in their access log, the name tells them exactly what it was.
USER_AGENT = "vibecheck/0.1 (safe non-destructive scanner)"

# The most we will ever read from a single response. A source map or a JS
# bundle can be large, so this is roomy, but it still protects us from a
# server that would stream forever.
MAX_BODY_BYTES = 2_000_000


@dataclass
class Response:
    """
    The result of one GET. We flatten everything into this so the checks
    never have to care about urllib's many exception types.

    ok is False when the request failed for a network reason (timeout,
    connection refused, DNS, and so on). When ok is False the status is 0
    and the body is empty, and error holds a short reason.

    cookies holds every Set-Cookie header on its own. A site sends one header
    per cookie, and the headers dict can only keep the last of them.
    """
    ok: bool
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[str] = field(default_factory=list)
    body: str = ""
    final_url: str = ""
    error: str = ""


def get(url: str, timeout: float = 8.0, allow_redirects: bool = True,
        extra_headers: dict[str, str] | None = None) -> Response:
    """
    Fetch a URL with a plain GET and return a Response.

    allow_redirects follows 3xx hops when True. A couple of checks want to see
    the raw redirect instead of following it (the open-redirect smell test),
    so they pass False and read the Location header themselves.
    """
    headers = {"User-Agent": USER_AGENT}
    if extra_headers:
        headers.update(extra_headers)

    # When we don't want redirects followed, we hand urllib a custom opener
    # whose redirect handler simply raises, so we can read the 3xx ourselves.
    if allow_redirects:
        opener = urllib.request.build_opener()
    else:
        opener = urllib.request.build_opener(_NoRedirect())

    req = urllib.request.Request(url, headers=headers, method="GET")

    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_BODY_BYTES)
            return Response(
                ok=True,
                status=getattr(resp, "status", 200),
                headers={k.lower(): v for k, v in resp.headers.items()},
                cookies=resp.headers.get_all("Set-Cookie") or [],
                body=raw.decode(errors="replace"),
                final_url=resp.geturl(),
            )

    except urllib.error.HTTPError as e:
        # A 4xx/5xx is still a real answer from the server, and several checks
        # care about it (a 403 on /.git/config still proves the folder is
        # there), so we return it as a normal Response rather than an error.
        try:
            raw = e.read(MAX_BODY_BYTES)
            body = raw.decode(errors="replace")
        except Exception:
            body = ""
        return Response(
            ok=True,
            status=e.code,
            headers={k.lower(): v for k, v in (e.headers or {}).items()},
            cookies=(e.headers.get_all("Set-Cookie") or []) if e.headers else [],
            body=body,
            final_url=url,
        )

    except (urllib.error.URLError, TimeoutError, OSError,
            http.client.HTTPException) as e:
        return Response(ok=False, error=str(e), final_url=url)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """
    A redirect handler that refuses to follow. We use it when a check needs to
    see the 3xx and its Location header directly instead of being bounced to
    the destination automatically.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
