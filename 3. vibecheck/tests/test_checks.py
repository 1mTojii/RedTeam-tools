"""
Tests for vibecheck.

Two kinds live here. The first kind are pure unit tests for the bits that do
not need a network at all: the redaction helpers and the offline JWT cracker.
The second kind spin up the deliberately vulnerable test server on a background
thread and run the real checks against it, so we prove end to end that the
tool actually flags the mistakes it is meant to.

Run with:
    python tests/test_checks.py
"""

import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from vibecheck import checks
from vibecheck.redact import mask, mask_env_line
from vibecheck.checks import _crack_hs256


# ---------- offline unit tests (no network) ----------

def test_mask_hides_the_middle():
    out = mask("sk_live_51HxQabcdef1234567890")
    assert "sk_l" in out
    assert "7890" in out
    assert "51HxQabcdef" not in out


def test_mask_tiny_secret_shows_nothing():
    out = mask("abcd")
    assert "abcd" not in out


def test_mask_env_line_redacts_value():
    out = mask_env_line("STRIPE_SECRET_KEY=sk_live_abcdef1234567890")
    assert out.startswith("STRIPE_SECRET_KEY=")
    assert "abcdef1234567890" not in out


def test_crack_finds_weak_secret():
    # A real HS256 token signed with "secret", built inline.
    import base64 as b64mod
    import hashlib
    import hmac as hmacmod

    def b(raw):
        return b64mod.urlsafe_b64encode(raw).rstrip(b"=").decode()

    header = b(b'{"alg":"HS256","typ":"JWT"}')
    payload = b(b'{"sub":"1"}')
    signing_input = f"{header}.{payload}".encode()
    sig = hmacmod.new(b"secret", signing_input, hashlib.sha256).digest()
    token = f"{header}.{payload}.{b(sig)}"

    assert _crack_hs256(token) == "secret"


def test_crack_ignores_strong_secret():
    import base64 as b64mod
    import hashlib
    import hmac as hmacmod

    def b(raw):
        return b64mod.urlsafe_b64encode(raw).rstrip(b"=").decode()

    header = b(b'{"alg":"HS256","typ":"JWT"}')
    payload = b(b'{"sub":"1"}')
    signing_input = f"{header}.{payload}".encode()
    sig = hmacmod.new(b"a-very-long-random-value-nobody-guesses-9f8a7",
                      signing_input, hashlib.sha256).digest()
    token = f"{header}.{payload}.{b(sig)}"

    assert _crack_hs256(token) is None


def test_secret_patterns_know_old_and_new_key_formats():
    # Glued together here so no key shaped string sits in the repo.
    patterns = dict(checks._SECRET_PATTERNS)
    filler = "aB3dE6gH9j" * 4
    for name, key in [
        ("OpenAI key", "sk-" + filler),
        ("OpenAI key", "sk-" + "proj-" + filler[:12] + "_x-" + filler),
        ("GitHub token", "ghp" + "_" + filler),
        ("GitHub token", "github" + "_pat_" + filler[:22] + "_" + filler),
    ]:
        assert patterns[name].findall(f'const k="{key}";') == [key], name


def test_private_key_pattern_knows_every_header():
    # ssh-keygen writes OPENSSH these days, so that one matters the most.
    pattern = dict(checks._SECRET_PATTERNS)["Private key block"]
    for kind in ["", "RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED "]:
        header = "-----BEGIN " + kind + "PRIVATE KEY-----"
        assert pattern.findall(f"const k = `{header}`") == [header], kind
    assert not pattern.findall("-----BEGIN PUBLIC KEY-----")


# ---------- cookies ----------

def test_every_cookie_is_checked():
    # The unsafe one comes first. Only the last cookie used to be looked at,
    # so a safe cookie at the end hid it.
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Set-Cookie", "secure_id=abc; Path=/")
            self.send_header("Set-Cookie", "theme=dark; HttpOnly; Secure; SameSite=Lax")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        found = checks.check_security_headers(
            f"http://127.0.0.1:{server.server_port}", timeout=3.0)
    finally:
        server.shutdown()
        server.server_close()

    evidence = [f.evidence for f in found if f.check == "cookie-flags"]
    assert len(evidence) == 1
    assert "secure_id is missing HttpOnly" in evidence[0]
    assert "Secure (cookie" in evidence[0]
    assert "theme" not in evidence[0]


# ---------- config files and script paths ----------

def _run_against(check, pages):
    """Serve a dict of path to body on a free port and run one check on it."""
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200 if self.path in pages else 404)
            self.end_headers()
            self.wfile.write(pages.get(self.path, "").encode())

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        return check(f"http://127.0.0.1:{server.server_port}/app/", timeout=3.0)
    finally:
        server.shutdown()
        server.server_close()


def test_secrets_in_json_config_are_spotted_and_masked():
    # All on one line, the way a minified config looks.
    body = ('{"apiUrl": "https://api.example", "jwtSecret": "correcthorsebattery",'
            ' "Db": "Server=db;User=sa;Password=hunter2hunter2;"}')
    found = _run_against(checks.check_exposed_dotfiles, {"/config.json": body})
    assert [f.severity for f in found] == ["high"]
    assert "jwtSecret=" in found[0].evidence
    assert "Db=" in found[0].evidence
    assert "apiUrl" not in found[0].evidence
    assert "correcthorsebattery" not in found[0].evidence
    assert "hunter2hunter2" not in found[0].evidence


def test_json_config_without_secrets_stays_medium():
    body = '{"apiUrl": "https://api.example", "publicKey": "abc", "token": ""}'
    found = _run_against(checks.check_exposed_dotfiles, {"/config.json": body})
    assert [f.severity for f in found] == ["medium"]


def test_relative_scripts_load_from_the_page_folder():
    # The page lives at /app/, so main.js means /app/main.js and not /main.js.
    key = "AKIA" + "ABCDEFGH" * 2
    found = _run_against(checks.check_secrets_in_js, {
        "/app/": '<script src="main.js"></script>',
        "/app/main.js": f'const k = "{key}"',
    })
    assert [f.title for f in found] == ["AWS access key id in front-end code"]


# ---------- CORS ----------

def test_cors_star_is_low_but_reflected_origin_is_high():
    # Browsers refuse a star together with credentials, so that pair can't leak
    # a logged in page. Sending the caller's own origin back can.
    real_get = checks.http_client.get
    try:
        for allowed, severity in [("*", "low"), ("https://vibecheck-probe.example", "high")]:
            checks.http_client.get = lambda *a, **kw: checks.http_client.Response(
                ok=True, status=200, headers={
                    "access-control-allow-origin": allowed,
                    "access-control-allow-credentials": "true"})
            found = checks.check_cors("http://site.example", timeout=1.0)
            assert [f.severity for f in found] == [severity], allowed
    finally:
        checks.http_client.get = real_get


# ---------- live tests against the vulnerable server ----------

def _start_test_server():
    sys.path.insert(0, str(Path(__file__).parent.parent / "test_server"))
    import vuln_server

    server = __import__("http.server", fromlist=["HTTPServer"]).HTTPServer(
        (vuln_server.HOST, vuln_server.PORT), vuln_server.VulnHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    time.sleep(0.3)
    return server, f"http://{vuln_server.HOST}:{vuln_server.PORT}"


def test_live_server_flags_the_mistakes():
    server, base = _start_test_server()
    try:
        found = {}
        for name, fn in checks.SITE_CHECKS:
            for f in fn(base, timeout=3.0):
                found.setdefault(f.check, []).append(f)

        # The headline mistakes must each be caught.
        assert "exposed-git" in found, "missed the public .git folder"
        assert "exposed-config" in found, "missed the readable .env"
        assert "exposed-secret" in found, "missed the Stripe key in the bundle"
        assert "source-map" in found, "missed the public source map"
        assert "weak-jwt" in found, "missed the weak JWT secret"
        assert "cors" in found, "missed the over-permissive CORS"
        assert "security-headers" in found, "missed the missing headers"
        assert "cookie-flags" in found, "missed the unsafe cookie flags"
        assert "leftover-file" in found, "missed /swagger.json"
        assert "ssrf-open-redirect" in found, "missed the ?url= parameter"

        # And a found secret must never be printed in full anywhere. We pull
        # the fake key from the test server (it is assembled from pieces there,
        # so no literal key string lives in this repo) and check the whole
        # thing never shows up unmasked in a finding.
        import vuln_server
        full_key = vuln_server.FAKE_STRIPE_KEY
        for f in found["exposed-secret"]:
            assert full_key not in f.evidence
    finally:
        server.shutdown()


if __name__ == "__main__":
    test_mask_hides_the_middle()
    test_mask_tiny_secret_shows_nothing()
    test_mask_env_line_redacts_value()
    test_crack_finds_weak_secret()
    test_crack_ignores_strong_secret()
    test_secret_patterns_know_old_and_new_key_formats()
    test_every_cookie_is_checked()
    test_private_key_pattern_knows_every_header()
    test_secrets_in_json_config_are_spotted_and_masked()
    test_json_config_without_secrets_stays_medium()
    test_relative_scripts_load_from_the_page_folder()
    test_cors_star_is_low_but_reflected_origin_is_high()
    test_live_server_flags_the_mistakes()
    print("All tests passed.")
