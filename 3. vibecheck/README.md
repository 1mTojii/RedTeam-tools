# vibecheck

A safe, read-only scanner for the mistakes people leave behind in quickly
built ("vibecoded") web apps. You point it at a site you own, and it checks for
the usual suspects: a public `.git` folder, a readable `.env`, API keys baked
into the JavaScript, source maps, weak JWT secrets, subdomain takeover, loose
CORS, missing security headers, and leftover debug files.

Every check only reads. It asks the server for things a normal visitor could
also ask for and looks at the answer. It never sends an exploit payload, never
tries to write anything, and never touches a target until you have confirmed
you are allowed to test it.

> [!WARNING]
> Only run this on systems you own or have written permission to test. It is
> built for learning and for checking your own projects before you ship them.

## Why this exists

I kept seeing the same TikTok-tier mistakes in apps that got built fast and
pushed faster. A live Stripe key sitting in the front-end bundle. The whole
`.git` folder deployed to prod. A JWT still signed with the word `secret`. So I
built one tool that walks through the common ones in a single pass, confirms
each on real evidence instead of a guess, and tells me in plain words how to
fix it. Same reason as lfihunter: I understand a mistake far better once I have
written the thing that catches it.

## What it checks

| Check | Looks for | Severity |
|---|---|---|
| `git` | A reachable `/.git/` folder in the web root | high |
| `config` | Readable `.env`, `config.json` and friends, values masked | high / medium |
| `secrets` | Stripe, OpenAI, AWS, Google, Slack, GitHub keys and Supabase service_role keys in the front-end, all masked | high |
| `jwt` | HS256 tokens signed with a common default secret, cracked offline | high |
| `cors` | A server that reflects any origin and allows credentials | high |
| `sourcemap` | Public `.js.map` files that rebuild your original source | low |
| `headers` | Missing HSTS, CSP, X-Content-Type-Options, X-Frame-Options, and unsafe cookie flags | low / medium |
| `leftover` | `/swagger.json`, `/phpinfo.php`, `/.DS_Store`, open directory listings and so on | high / medium / low |
| `ssrf` | URL-taking parameters (`?url=`, `?redirect=`) worth testing by hand | info |
| takeover | Subdomains pointing at an unclaimed hosting service | high |

## Two things it will not do

**It will not scan a site until you confirm you own it.** You pass
`--i-own-this`, and then you type the target's hostname back. Get it wrong and
it stops without sending a single request. Use `--yes` in CI once you trust the
target.

**It will not print a real secret.** If it finds a live key or password,
everything sensitive is masked before it reaches your terminal, your report, or
a screen share. You see enough to know which key it is, never the key itself.

**It does not attack.** The SSRF and open-redirect check is deliberately
passive. It points at the suspicious parameter and tells you to test it by
hand, because proving those safely needs a human and a target you control. It
never fires a payload.

## Usage

```bash
# the full pass
python -m vibecheck.cli --url https://yoursite.example --i-own-this

# one check only
python -m vibecheck.cli --url https://yoursite.example --i-own-this --only secrets

# add a subdomain takeover pass (one host per line, it never guesses them)
python -m vibecheck.cli --url https://yoursite.example --i-own-this --subdomains subs.txt

# save the findings
python -m vibecheck.cli --url https://yoursite.example --i-own-this --json out.json --csv out.csv
```

## Sample output

```
[HIGH] Public .git folder  (exposed-git)
      url      : https://target.example/.git/HEAD
      evidence : /.git/HEAD returned: ref: refs/heads/main
      fix      : Delete the .git folder from the deployed site, or block /.git.

[HIGH] Stripe live secret key in front-end code  (exposed-secret)
      url      : https://target.example/app.js
      evidence : Stripe live secret key: sk_l...StUv  (32 chars)
      fix      : This key is shipped to every visitor. Rotate it now.

------------------------------------------------------------
Summary
  high   : 5
  medium : 2
  low    : 2
  info   : 1
------------------------------------------------------------
```

## Try it without a real target

`test_server/vuln_server.py` is a small server that makes every mistake
vibecheck looks for, on purpose, with fake secrets and no real system files
touched. Run it and scan it to see the tool work end to end.

```bash
python3 test_server/vuln_server.py                                    # terminal 1
python -m vibecheck.cli --url http://127.0.0.1:8899 --i-own-this --yes # terminal 2
```

This is also how it was built and verified. The test suite stands the same
server up and asserts that all ten checks fire and that no secret ever leaks
into a finding.

## Project structure

```
vibecheck/
├── vibecheck/
│   ├── http_client.py  # the one place that talks to the network, GET only
│   ├── finding.py      # the shape every result takes
│   ├── redact.py       # masks secrets so they never get printed
│   ├── checks.py       # all ten checks, one function each
│   ├── reporter.py     # colored terminal output
│   ├── exporter.py     # JSON and CSV export
│   └── cli.py          # flags, the authorization gate, orchestration
├── test_server/
│   └── vuln_server.py  # deliberately vulnerable demo, for testing
└── tests/
    └── test_checks.py
```

Everything uses the standard library only, so there is nothing to install.

## Running tests

```bash
python tests/test_checks.py
```

## A note on how this was built

AI assisted, understood and tested by me. I wrote the vulnerable test server
and the test suite so I could prove every check actually fires and that secrets
stay masked, rather than trusting it blind. Same honesty as the rest of the
lab.

## Ideas for extending it

- A `--wordlist` flag for the JWT secret list, loaded from a file
- An allow-list of secret patterns loaded from a config, so teams can add their
  own key formats
- A rate limit flag, so a big site can be checked gently
- Check `robots.txt` and `security.txt` for leaked internal paths

## License

MIT
