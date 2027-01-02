"""
All of vibecheck's actual checks live here, one function each.

Every single one only reads. It asks the server for something a normal
visitor could also ask for, looks at the answer, and decides whether it points
to a mistake. None of them send an attack string, try to write anything, or
poke at anything destructive. The two that could look aggressive if done wrong
(SSRF and open redirect) deliberately do not fire payloads at all. They just
point at the suspicious spot and tell you to check it by hand.

Each check returns a list of Finding objects. An empty list means the check
ran and found nothing worth flagging.

The checks that look for secrets always run their evidence through redact.py
first, so a real key is never printed, exported or shown in full.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import urllib.parse

from . import http_client
from .finding import Finding
from .redact import mask, mask_env_line


# ---------------------------------------------------------------------------
# small shared helpers
# ---------------------------------------------------------------------------

def origin(url: str) -> str:
    """Return just scheme://host[:port] for a URL, dropping any path."""
    p = urllib.parse.urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


def join(base: str, path: str) -> str:
    """Stick a path onto the site's origin, e.g. origin + '/.git/HEAD'."""
    return origin(base).rstrip("/") + "/" + path.lstrip("/")


# ---------------------------------------------------------------------------
# 1. exposed .git folder
# ---------------------------------------------------------------------------

def check_exposed_git(base_url: str, timeout: float) -> list[Finding]:
    """
    Deploying with the whole .git folder still in the web root is one of the
    most common vibecoded mistakes. If it is there, anyone can download the
    full history and often find secrets that were committed and "removed"
    later.

    We only read two tiny files that prove the folder is reachable. We never
    reconstruct or download the repository, even though a real attacker would.
    """
    findings: list[Finding] = []

    head = http_client.get(join(base_url, "/.git/HEAD"), timeout=timeout)
    # A real .git/HEAD is a one-liner like "ref: refs/heads/main". Many apps
    # answer 200 with an HTML page for anything, so we confirm on content, not
    # just the status code.
    if head.ok and head.status == 200 and head.body.strip().startswith("ref:"):
        findings.append(Finding(
            check="exposed-git",
            severity="high",
            title="Public .git folder",
            url=join(base_url, "/.git/HEAD"),
            evidence=f"/.git/HEAD returned: {head.body.strip()[:60]}",
            advice="Delete the .git folder from the deployed site, or block "
                   "/.git in your web server. Rotate any secret that was ever "
                   "committed, since the full history may be downloadable.",
        ))

    return findings


# ---------------------------------------------------------------------------
# 2. exposed env / config files
# ---------------------------------------------------------------------------

# Paths people forget to keep out of the web root. These are all files that
# should never be publicly readable.
_DOTFILE_PATHS = [
    "/.env",
    "/.env.local",
    "/.env.production",
    "/.env.development",
    "/config.json",
    "/appsettings.json",
    "/.npmrc",
    "/docker-compose.yml",
]

# A line looks like a leaked secret if the key name hints at one.
_SECRET_KEY_HINT = re.compile(
    r"(KEY|SECRET|TOKEN|PASS|PWD|DSN|PRIVATE|CREDENTIAL|API)", re.IGNORECASE)

# JSON files write "name": "value" instead of NAME=value. "api" alone is not a
# hint here, because nearly every config.json has a harmless apiUrl in it.
_JSON_PAIR = re.compile(r'"([^"\n]+)"\s*:\s*"((?:[^"\\\n]|\\.)+)"')
_JSON_KEY_HINT = re.compile(
    r"(KEY|SECRET|TOKEN|PASS|PWD|DSN|PRIVATE|CREDENTIAL)", re.IGNORECASE)
_JSON_PUBLIC_KEY = re.compile(r"(PUBLIC|PUBLISHABLE|ANON)", re.IGNORECASE)
# The password part of a connection string, like Server=db;Password=...;
_CONNECTION_PASSWORD = re.compile(
    r"(?:password|pwd|accountkey)\s*=\s*([^;]+)", re.IGNORECASE)


def _json_secrets(body: str) -> list[str]:
    """
    Pull the secret-looking pairs out of a JSON config, values already masked.
    This is a regex and not json.loads, because appsettings.json often has
    comments in it and then it won't parse.
    """
    out = []
    for key, value in _JSON_PAIR.findall(body):
        password = _CONNECTION_PASSWORD.search(value)
        if password:
            out.append(f"{key}={mask(password.group(1))}")
        elif (_JSON_KEY_HINT.search(key) and not _JSON_PUBLIC_KEY.search(key)
                and not value.startswith(("http://", "https://"))):
            out.append(f"{key}={mask(value)}")
    return out


def check_exposed_dotfiles(base_url: str, timeout: float) -> list[Finding]:
    """
    Look for environment and config files served straight out of the web root.
    When one is found, we show which secret-looking variables it contains but
    always with the values masked.
    """
    findings: list[Finding] = []

    for path in _DOTFILE_PATHS:
        resp = http_client.get(join(base_url, path), timeout=timeout)
        if not (resp.ok and resp.status == 200 and resp.body.strip()):
            continue

        body = resp.body
        # Guard against an SPA that returns its index.html for every path.
        # A real env/config file is not an HTML document.
        if "<html" in body[:500].lower() or "<!doctype" in body[:500].lower():
            continue

        if path.endswith(".json"):
            leaked = _json_secrets(body)
        else:
            leaked = [
                mask_env_line(ln) for ln in body.splitlines()
                if "=" in ln and _SECRET_KEY_HINT.search(ln)
            ]

        if leaked:
            masked = "; ".join(leaked[:5])
            findings.append(Finding(
                check="exposed-config",
                severity="high",
                title=f"Readable config file {path}",
                url=join(base_url, path),
                evidence=f"contains secret-looking keys: {masked}",
                advice="Stop serving this file publicly and rotate every "
                       "credential in it, because it has to be treated as "
                       "already leaked.",
            ))
        else:
            findings.append(Finding(
                check="exposed-config",
                severity="medium",
                title=f"Readable config file {path}",
                url=join(base_url, path),
                evidence=f"{path} is publicly readable ({len(body)} bytes)",
                advice="Config files should not be reachable from the web. "
                       "Move it out of the served directory or block the path.",
            ))

    return findings


# ---------------------------------------------------------------------------
# 3. public source maps
# ---------------------------------------------------------------------------

# Finds <script src="..."> and bare .js URLs in an HTML page.
_SCRIPT_SRC = re.compile(r"""<script[^>]+src=["']([^"']+\.js[^"']*)["']""",
                         re.IGNORECASE)
# Finds a "//# sourceMappingURL=app.js.map" trailer inside a JS bundle.
_SOURCEMAP_COMMENT = re.compile(r"sourceMappingURL=([^\s'\"]+)")


def _absolute(base_url: str, ref: str) -> str:
    """
    Turn a possibly relative URL into an absolute one, the way a browser does:
    main.js on a page at /app/ is /app/main.js.
    """
    return urllib.parse.urljoin(base_url, ref)


def _find_js_urls(base_url: str, timeout: float) -> list[str]:
    """Grab the homepage and pull out the JS bundle URLs it loads."""
    home = http_client.get(base_url, timeout=timeout)
    if not home.ok:
        return []
    urls = []
    for ref in _SCRIPT_SRC.findall(home.body):
        absu = _absolute(base_url, ref)
        # Only look at scripts served from the same site.
        if origin(absu) == origin(base_url):
            urls.append(absu)
    # De-duplicate while keeping order, and cap how many we fetch.
    seen, out = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out[:10]


def check_source_maps(base_url: str, timeout: float) -> list[Finding]:
    """
    Source maps (.js.map) are build artifacts that rebuild your original,
    un-minified source, including comments and sometimes commented-out
    secrets. They are useful in development and almost never meant to ship.
    We detect them two ways: a sourceMappingURL trailer in a bundle, and a
    bundle URL with .map appended that actually exists.
    """
    findings: list[Finding] = []

    for js_url in _find_js_urls(base_url, timeout):
        bundle = http_client.get(js_url, timeout=timeout)
        if not bundle.ok or bundle.status != 200:
            continue

        # Look at the tail, where the sourceMappingURL trailer lives.
        tail = bundle.body[-400:]
        m = _SOURCEMAP_COMMENT.search(tail)
        candidate = None
        if m:
            candidate = urllib.parse.urljoin(js_url, m.group(1))
        else:
            candidate = js_url + ".map"

        if candidate.startswith("data:"):
            # An inline map embedded in the bundle still leaks source.
            findings.append(Finding(
                check="source-map",
                severity="low",
                title="Inline source map in JS bundle",
                url=js_url,
                evidence="bundle ends with an inline data: source map",
                advice="Turn off source map generation for production builds.",
            ))
            continue

        mapresp = http_client.get(candidate, timeout=timeout)
        if mapresp.ok and mapresp.status == 200 and '"version"' in mapresp.body[:200]:
            findings.append(Finding(
                check="source-map",
                severity="low",
                title="Public source map",
                url=candidate,
                evidence="a valid .js.map reveals your original source",
                advice="Don't deploy .map files. Disable production source "
                       "maps, or keep them private for error reporting only.",
            ))

    return findings


# ---------------------------------------------------------------------------
# 4. secrets baked into JS bundles
# ---------------------------------------------------------------------------

# Patterns for keys that must never reach the browser. Each entry is a name
# and the regex that spots it. These are front-end-reachable keys, which is
# exactly the vibecoded mistake: a secret key pasted where only a public key
# belonged.
_SECRET_PATTERNS = [
    ("Stripe live secret key", re.compile(r"sk_live_[0-9a-zA-Z]{16,}")),
    ("Stripe live restricted key", re.compile(r"rk_live_[0-9a-zA-Z]{16,}")),
    # Newer OpenAI keys look like sk-proj-... and have dashes and underscores.
    ("OpenAI key", re.compile(
        r"sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}|[A-Za-z0-9]{20,})")),
    ("AWS access key id", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("Slack token", re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}")),
    ("GitHub token", re.compile(
        r"gh[pousr]_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{30,}")),
    ("Private key block", re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
]

# A Supabase/JWT service_role key is a JWT whose payload says role=service_role.
_JWT = re.compile(r"eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+")


def _b64url_decode(part: str) -> bytes:
    """Decode one base64url segment of a JWT, fixing the padding."""
    pad = "=" * (-len(part) % 4)
    return base64.urlsafe_b64decode(part + pad)


def check_secrets_in_js(base_url: str, timeout: float) -> list[Finding]:
    """
    Scan the homepage HTML and its JS bundles for secrets that should never
    be visible to the browser. Every match is masked before it is reported.
    """
    findings: list[Finding] = []

    # Collect text to scan: the homepage plus each bundle.
    home = http_client.get(base_url, timeout=timeout)
    blobs: list[tuple[str, str]] = []
    if home.ok:
        blobs.append((base_url, home.body))
    for js_url in _find_js_urls(base_url, timeout):
        b = http_client.get(js_url, timeout=timeout)
        if b.ok and b.status == 200:
            blobs.append((js_url, b.body))

    seen: set[str] = set()

    for where, text in blobs:
        for name, pattern in _SECRET_PATTERNS:
            for m in pattern.findall(text):
                if m in seen:
                    continue
                seen.add(m)
                findings.append(Finding(
                    check="exposed-secret",
                    severity="high",
                    title=f"{name} in front-end code",
                    url=where,
                    evidence=f"{name}: {mask(m)}",
                    advice="This key is shipped to every visitor. Rotate it "
                           "now, then move the real key to a server-side call "
                           "and expose only the public/anon key to the browser.",
                ))

        # Supabase service_role keys hide inside JWTs, so check any JWT's role.
        for tok in _JWT.findall(text):
            if tok in seen:
                continue
            try:
                payload = _b64url_decode(tok.split(".")[1]).decode(errors="replace")
            except Exception:
                continue
            if '"service_role"' in payload or '"role":"service_role"' in payload.replace(" ", ""):
                seen.add(tok)
                findings.append(Finding(
                    check="exposed-secret",
                    severity="high",
                    title="Supabase service_role key in front-end code",
                    url=where,
                    evidence=f"service_role JWT: {mask(tok)}",
                    advice="The service_role key bypasses row level security. "
                           "Rotate it and never ship it to the browser. Use "
                           "the anon key client-side instead.",
                ))

    return findings


# ---------------------------------------------------------------------------
# 5. weak JWT signing secret (tried offline, never against the site)
# ---------------------------------------------------------------------------

# A short list of embarrassingly common HS256 signing secrets. The point is
# not to be exhaustive. It is to catch the "I never changed the default"
# mistake. This runs entirely on your machine against a token the site
# already gave out. We do not send anything to the target for this.
_WEAK_JWT_SECRETS = [
    "secret", "secretkey", "secret_key", "jwtsecret", "jwt_secret",
    "changeme", "password", "admin", "test", "mysecret", "supersecret",
    "your-256-bit-secret", "your_jwt_secret", "key", "token", "s3cr3t",
    "default", "development", "dev", "qwerty", "123456",
]


def _crack_hs256(token: str) -> str | None:
    """
    Try the weak-secret list against one HS256 JWT, purely with local maths.

    We recompute the HMAC-SHA256 signature for each candidate secret and see
    if it matches the token's own signature. A match means that secret signed
    it. Nothing here goes near the network.
    """
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
        header = _b64url_decode(header_b64).decode(errors="replace")
    except Exception:
        return None

    if '"HS256"' not in header.replace(" ", ""):
        return None

    signing_input = f"{header_b64}.{payload_b64}".encode()
    try:
        actual_sig = _b64url_decode(sig_b64)
    except Exception:
        return None

    for secret in _WEAK_JWT_SECRETS:
        candidate = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
        if hmac.compare_digest(candidate, actual_sig):
            return secret
    return None


def check_weak_jwt(base_url: str, timeout: float) -> list[Finding]:
    """
    Find any HS256 JWTs the site hands out (in Set-Cookie headers or in the
    page/bundles) and test them offline against a tiny list of default
    secrets. If one matches, the app is signing tokens with a guessable key,
    which lets anyone forge their own tokens.
    """
    findings: list[Finding] = []
    tokens: set[str] = set()

    home = http_client.get(base_url, timeout=timeout)
    if home.ok:
        # Tokens set as cookies.
        for cookie in home.cookies:
            tokens.update(_JWT.findall(cookie))
        # Tokens printed into the page.
        tokens.update(_JWT.findall(home.body))

    for js_url in _find_js_urls(base_url, timeout):
        b = http_client.get(js_url, timeout=timeout)
        if b.ok:
            tokens.update(_JWT.findall(b.body))

    for tok in list(tokens)[:20]:
        secret = _crack_hs256(tok)
        if secret:
            findings.append(Finding(
                check="weak-jwt",
                severity="high",
                title="JWT signed with a weak secret",
                url=base_url,
                evidence=f"a token verifies with the secret {mask(secret, keep=2)} "
                         f"(found offline, nothing sent to the site)",
                advice="Anyone can forge valid tokens with this secret. "
                       "Replace it with a long random value from a secrets "
                       "manager and invalidate existing tokens.",
            ))

    return findings


# ---------------------------------------------------------------------------
# 6. subdomain takeover
# ---------------------------------------------------------------------------

# Fingerprints of a dangling subdomain: a CNAME still points at a hosting
# provider, but nothing is claimed there any more, so someone else could claim
# it and serve content from your name. Each entry is the service and a string
# that shows up on its "nothing here" page.
_TAKEOVER_FINGERPRINTS = [
    ("GitHub Pages", "There isn't a GitHub Pages site here"),
    ("Heroku", "No such app"),
    ("AWS S3", "NoSuchBucket"),
    ("AWS S3", "The specified bucket does not exist"),
    ("Vercel", "The deployment could not be found"),
    ("Netlify", "Not Found - Request ID"),
    ("Fastly", "Fastly error: unknown domain"),
    ("Shopify", "Sorry, this shop is currently unavailable"),
    ("Surge.sh", "project not found"),
    ("Readthedocs", "unknown to Read the Docs"),
]


def check_subdomain_takeover(subdomains: list[str], timeout: float) -> list[Finding]:
    """
    For each subdomain you pass in, fetch it over http(s) and look for one of
    the known "this service has nothing claimed here" pages. A match is a
    strong sign the subdomain is a takeover risk.

    This only runs on the subdomains you explicitly list. vibecheck does not
    enumerate or guess subdomains on its own.
    """
    findings: list[Finding] = []

    for sub in subdomains:
        host = sub.strip()
        if not host:
            continue
        if not host.startswith(("http://", "https://")):
            host = "https://" + host

        resp = http_client.get(host, timeout=timeout)
        if not resp.ok:
            continue

        for service, needle in _TAKEOVER_FINGERPRINTS:
            if needle.lower() in resp.body.lower():
                findings.append(Finding(
                    check="subdomain-takeover",
                    severity="high",
                    title=f"Possible subdomain takeover ({service})",
                    url=host,
                    evidence=f"response matches {service}'s unclaimed-site page",
                    advice="A DNS record still points at this provider but "
                           "nothing is claimed there. Remove the stale DNS "
                           "record, or reclaim the resource before someone "
                           "else does.",
                ))
                break

    return findings


# ---------------------------------------------------------------------------
# 7. over-permissive CORS
# ---------------------------------------------------------------------------

def check_cors(base_url: str, timeout: float) -> list[Finding]:
    """
    Send a made-up Origin header and see whether the server reflects it back
    while also allowing credentials. That combination means any website can
    read authenticated responses from this API in a victim's browser.

    Sending an Origin header is a normal part of a GET, so this stays within
    read-only, non-destructive territory.
    """
    findings: list[Finding] = []
    probe_origin = "https://vibecheck-probe.example"

    resp = http_client.get(base_url, timeout=timeout,
                           extra_headers={"Origin": probe_origin})
    if not resp.ok:
        return findings

    acao = resp.headers.get("access-control-allow-origin", "")
    acac = resp.headers.get("access-control-allow-credentials", "").lower()

    # A star with credentials looks scary, but browsers block that pair. Only a
    # reflected origin really lets another site read logged in responses.
    if acao == probe_origin and acac == "true":
        findings.append(Finding(
            check="cors",
            severity="high",
            title="CORS allows any origin with credentials",
            url=base_url,
            evidence=f"reflected Origin back as '{acao}' with "
                     f"Allow-Credentials: true",
            advice="Don't reflect arbitrary origins when credentials are "
                   "allowed. Keep a strict allow-list of trusted origins.",
        ))
    elif acao == "*":
        findings.append(Finding(
            check="cors",
            severity="low",
            title="CORS open to any origin",
            url=base_url,
            evidence="Access-Control-Allow-Origin is *",
            advice="A wildcard is fine for truly public data, but confirm "
                   "nothing behind this needs auth.",
        ))

    return findings


# ---------------------------------------------------------------------------
# 8. missing security headers and weak cookie flags
# ---------------------------------------------------------------------------

def _missing_cookie_flags(cookie: str) -> tuple[str, list[str]]:
    """
    Split one Set-Cookie header into its name and the safe flags it lacks.
    Only the attributes after the first ; count, so a cookie that happens to
    be called secure_id doesn't pass as having the Secure flag.
    """
    pair, *attributes = cookie.split(";")
    present = {a.partition("=")[0].strip().lower() for a in attributes}

    missing = []
    if "httponly" not in present:
        missing.append("HttpOnly (JS can read the cookie)")
    if "secure" not in present:
        missing.append("Secure (cookie can travel over plain http)")
    if "samesite" not in present:
        missing.append("SameSite (cross-site requests carry it)")
    return pair.partition("=")[0].strip(), missing


def check_security_headers(base_url: str, timeout: float) -> list[Finding]:
    """
    Read the response headers on the homepage and point out the common
    hardening headers that are missing, plus session cookies set without the
    Secure / HttpOnly / SameSite flags.
    """
    findings: list[Finding] = []

    resp = http_client.get(base_url, timeout=timeout)
    if not resp.ok:
        return findings

    h = resp.headers

    wanted = {
        "strict-transport-security":
            "no HSTS, so browsers may fall back to plain http",
        "content-security-policy":
            "no CSP, which is the main defence against injected scripts (XSS)",
        "x-content-type-options":
            "missing, so browsers may guess content types (MIME sniffing)",
        "x-frame-options":
            "missing (and no CSP frame-ancestors), so the site can be framed "
            "for clickjacking",
    }

    missing = []
    for header, why in wanted.items():
        if header == "x-frame-options":
            # frame-ancestors in CSP also covers this, so don't double-flag.
            csp = h.get("content-security-policy", "")
            if header not in h and "frame-ancestors" not in csp:
                missing.append(why)
        elif header not in h:
            missing.append(why)

    if missing:
        findings.append(Finding(
            check="security-headers",
            severity="low",
            title="Missing security headers",
            url=base_url,
            evidence="; ".join(missing),
            advice="Add the missing headers at your web server or framework. "
                   "At a minimum set HSTS, a CSP, and X-Content-Type-Options.",
        ))

    # Cookie flags, one cookie at a time so a safe one can't cover for another.
    unsafe = []
    for cookie in resp.cookies:
        name, flags_missing = _missing_cookie_flags(cookie)
        if flags_missing:
            unsafe.append(f"{name} is missing {', '.join(flags_missing)}")
    if unsafe:
        findings.append(Finding(
            check="cookie-flags",
            severity="medium",
            title="Cookie set without safe flags",
            url=base_url,
            evidence="; ".join(unsafe),
            advice="Set HttpOnly, Secure and SameSite on session cookies "
                   "so they can't be stolen by script or leaked over http.",
        ))

    return findings


# ---------------------------------------------------------------------------
# 9. leftover debug / docs / dev files
# ---------------------------------------------------------------------------

_LEFTOVER_PATHS = [
    ("/swagger.json", "API schema", "medium"),
    ("/swagger-ui.html", "API docs UI", "medium"),
    ("/openapi.json", "API schema", "medium"),
    ("/graphql", "GraphQL endpoint", "low"),
    ("/.DS_Store", "macOS folder index", "low"),
    ("/server-status", "Apache status page", "medium"),
    ("/phpinfo.php", "PHP info dump", "high"),
    ("/debug", "debug endpoint", "medium"),
    ("/.vscode/settings.json", "editor settings", "low"),
    ("/package.json", "dependency manifest", "low"),
]


def check_leftover_files(base_url: str, timeout: float) -> list[Finding]:
    """
    Request a short list of files and endpoints that often get left behind in
    a quick deploy. We confirm on a real 200 with non-HTML-shell content where
    it matters, to avoid an SPA that returns index.html for everything.
    """
    findings: list[Finding] = []

    for path, what, sev in _LEFTOVER_PATHS:
        resp = http_client.get(join(base_url, path), timeout=timeout)
        if not (resp.ok and resp.status == 200 and resp.body.strip()):
            continue

        head = resp.body[:500].lower()
        looks_like_spa_shell = ("<!doctype html" in head or "<html" in head)

        # For the JSON-ish ones, an HTML shell means it's a false hit.
        if path.endswith((".json", ".DS_Store")) and looks_like_spa_shell:
            continue

        findings.append(Finding(
            check="leftover-file",
            severity=sev,
            title=f"Leftover {what} exposed",
            url=join(base_url, path),
            evidence=f"{path} is publicly reachable",
            advice="Remove it from the deployed site or restrict access. "
                   "Dev and debug endpoints should never be public.",
        ))

    # A simple open-directory-listing smell test on the root.
    root = http_client.get(base_url, timeout=timeout)
    if root.ok and "Index of /" in root.body:
        findings.append(Finding(
            check="directory-listing",
            severity="medium",
            title="Open directory listing",
            url=base_url,
            evidence="response contains an 'Index of /' listing",
            advice="Turn off automatic directory listing in your web server.",
        ))

    return findings


# ---------------------------------------------------------------------------
# 10. SSRF / open redirect smell test (passive, no payloads sent)
# ---------------------------------------------------------------------------

# Parameter names that commonly carry a URL and, if unvalidated, enable SSRF
# or open redirects. We only flag their presence. We never put a payload in
# them, because proving these safely needs a human and a target you control.
_RISKY_PARAMS = {
    "url", "uri", "u", "link", "redirect", "redirect_url", "redirect_uri",
    "next", "return", "return_url", "returnurl", "dest", "destination",
    "continue", "callback", "image", "img", "fetch", "load", "file", "path",
    "proxy", "feed", "host", "domain", "site", "target", "data", "page",
}

_HREF_SRC = re.compile(r"""(?:href|src|action)=["']([^"']+)["']""", re.IGNORECASE)


def check_ssrf_open_redirect(base_url: str, timeout: float) -> list[Finding]:
    """
    Read the homepage, pull out every link and form target, and point out any
    that carry a parameter whose name suggests it takes a URL. These are the
    spots worth testing by hand for SSRF or open redirect.

    This check is deliberately passive. It sends no payloads and makes no
    guess about whether the parameter is actually vulnerable. It is a
    "look here" list, not an exploit.
    """
    findings: list[Finding] = []

    home = http_client.get(base_url, timeout=timeout)
    if not home.ok:
        return findings

    flagged: set[str] = set()

    for ref in _HREF_SRC.findall(home.body):
        absu = _absolute(base_url, ref)
        query = urllib.parse.urlsplit(absu).query
        if not query:
            continue
        params = dict(urllib.parse.parse_qsl(query))
        risky = [p for p in params if p.lower() in _RISKY_PARAMS]
        if risky:
            key = f"{urllib.parse.urlsplit(absu).path}?{','.join(sorted(risky))}"
            if key in flagged:
                continue
            flagged.add(key)
            findings.append(Finding(
                check="ssrf-open-redirect",
                severity="info",
                title="URL-taking parameter worth testing by hand",
                url=absu,
                evidence=f"parameter(s) {', '.join(risky)} look like they take "
                         f"a URL",
                advice="Check by hand whether this follows arbitrary URLs "
                       "(SSRF) or redirects to any domain (open redirect). "
                       "vibecheck did not send any test payload here.",
            ))

    return findings[:15]


# ---------------------------------------------------------------------------
# the registry the CLI drives
# ---------------------------------------------------------------------------

# Each entry: short name, the function, and whether it needs the subdomain
# list instead of the base URL. The CLI uses this to run everything, or just
# one named check.
SITE_CHECKS = [
    ("git", check_exposed_git),
    ("config", check_exposed_dotfiles),
    ("sourcemap", check_source_maps),
    ("secrets", check_secrets_in_js),
    ("jwt", check_weak_jwt),
    ("cors", check_cors),
    ("headers", check_security_headers),
    ("leftover", check_leftover_files),
    ("ssrf", check_ssrf_open_redirect),
]
