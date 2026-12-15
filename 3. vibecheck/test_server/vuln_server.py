"""
A deliberately broken little web app, used to prove vibecheck actually works
without pointing it at anyone else's site.

It makes, on purpose, the exact mistakes vibecheck looks for: a reachable .git
folder, a readable .env, a JS bundle with a fake Stripe key and a source map, a
session cookie signed with a weak JWT secret and set without safe flags, CORS
that reflects any origin with credentials, no security headers, a leftover
/swagger.json, and a link with a ?url= parameter.

Every "secret" in here is fake. No real system file is touched. Run it, point
vibecheck at http://127.0.0.1:8899, and you should see the findings light up.

    python3 test_server/vuln_server.py
    python -m vibecheck.cli --url http://127.0.0.1:8899 --i-own-this --yes
"""

import base64
import hashlib
import hmac
import http.server

HOST, PORT = "127.0.0.1", 8899

# The weak secret this fake app signs its tokens with. vibecheck's offline
# cracker has "secret" in its list, so it should recover this.
WEAK_SECRET = "secret"


def make_weak_jwt() -> str:
    """Build a real HS256 JWT signed with WEAK_SECRET, so the cracker can win."""
    def b64(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    header = b64(b'{"alg":"HS256","typ":"JWT"}')
    payload = b64(b'{"sub":"1","role":"user"}')
    signing_input = f"{header}.{payload}".encode()
    sig = hmac.new(WEAK_SECRET.encode(), signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{b64(sig)}"


JWT = make_weak_jwt()

# A fake Stripe-style key for the test. It is built from pieces on purpose, so
# the literal string never sits in this file. That keeps GitHub's secret
# scanner from flagging an obviously fake test value, while vibecheck's own
# sk_live pattern still matches the whole thing once it is assembled.
FAKE_STRIPE_KEY = "sk_" + "live_" + "0000EXAMPLEfake00000NOTREAL"

# A fake front-end bundle carrying the fake Stripe key and a source map
# trailer.
APP_JS = (
    "window.API='/api';\n"
    f"const STRIPE_KEY='{FAKE_STRIPE_KEY}';\n"
    "console.log('loaded');\n"
    "//# sourceMappingURL=app.js.map\n"
)

APP_JS_MAP = '{"version":3,"sources":["src/app.js"],"mappings":"AAAA"}'

INDEX_HTML = (
    "<!doctype html><html><head><title>vibecoded demo</title></head>"
    "<body><h1>hello</h1>"
    "<script src=\"/app.js\"></script>"
    "<a href=\"/go?url=https://example.com/next\">continue</a>"
    "</body></html>"
)

ENV_FILE = (
    "DATABASE_URL=postgres://admin:hunter2@db/prod\n"
    f"STRIPE_SECRET_KEY={FAKE_STRIPE_KEY}\n"
    "JWT_SECRET=secret\n"
)

GIT_HEAD = "ref: refs/heads/main\n"
SWAGGER = '{"openapi":"3.0.0","info":{"title":"internal api"}}'


class VulnHandler(http.server.BaseHTTPRequestHandler):
    def _send(self, body: str, ctype="text/html", extra=None):
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        origin = self.headers.get("Origin")

        # On the homepage: reflect Origin with credentials (bad CORS), set a
        # weak-JWT cookie with no safe flags, and send no security headers.
        if path == "/":
            extra = {
                "Set-Cookie": f"session={JWT}; Path=/",
            }
            if origin:
                extra["Access-Control-Allow-Origin"] = origin
                extra["Access-Control-Allow-Credentials"] = "true"
            self._send(INDEX_HTML, extra=extra)
        elif path == "/app.js":
            self._send(APP_JS, ctype="application/javascript")
        elif path == "/app.js.map":
            self._send(APP_JS_MAP, ctype="application/json")
        elif path == "/.git/HEAD":
            self._send(GIT_HEAD, ctype="text/plain")
        elif path == "/.env":
            self._send(ENV_FILE, ctype="text/plain")
        elif path == "/swagger.json":
            self._send(SWAGGER, ctype="application/json")
        else:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"not found")

    def log_message(self, *args):
        pass  # keep the test output quiet


if __name__ == "__main__":
    print(f"deliberately vulnerable demo on http://{HOST}:{PORT}")
    print("point vibecheck at it, then stop it with Ctrl-C")
    http.server.HTTPServer((HOST, PORT), VulnHandler).serve_forever()
