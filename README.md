<p align="center">
  <img src="assets/banner.svg" width="100%" alt="RedTeam-tools, LFI fuzzing, port scanning, own test targets" />
</p>

<p align="center">
  <a href="https://github.com/1mTojii/RedTeam-tools/actions/workflows/tests.yml"><img src="https://github.com/1mTojii/RedTeam-tools/actions/workflows/tests.yml/badge.svg" alt="Tests" /></a>
  <img src="https://img.shields.io/badge/Python-0a0a12?style=for-the-badge&logo=python&logoColor=ff2e88" alt="Python" />
  <img src="https://img.shields.io/badge/Java-0a0a12?style=for-the-badge&logo=openjdk&logoColor=00f0ff" alt="Java" />
</p>

My offensive toolkit. I build these to understand how attacks actually work, so I know what to look for when I'm on the defending side.

> [!WARNING]
> Only use these on systems you own or have written permission to test. Everything here is for learning.

## `> ls ./tools`

| # | Tool | What it does | Language | Tests |
|---|---|---|---|---|
| 1 | [PortScanner (trashnmap)](1.%20PortScanner%20-%20trashnmap) | A very basic TCP connect scanner. Use Nmap for real work. This one is for learning how scanning works. | Java | no |
| 2 | [lfihunter](2.%20lfihunter) | A path traversal (LFI) fuzzer. Swaps a `FUZZ` marker in a URL for curated payloads and only reports a hit when the real file's signature shows up in the response. | Python | yes |
| 3 | [vibecheck](3.%20vibecheck) | A safe, read only scanner for common vibecoded app mistakes. It checks for exposed .git folders, secrets in the front end, weak JWT secrets, subdomain takeover and more. Only reads, never attacks, and only runs on a target you confirm you own. | Python | yes |

The same PortScanner also lives in [BlueTeam-tools](https://github.com/1mTojii/BlueTeam-tools), since the same tool works for both sides.

## `> words --explain`

| Word | Plain meaning |
|---|---|
| LFI | Local File Inclusion. A bug where a website can be tricked into showing files from its own server, like `/etc/passwd`. |
| Path traversal | Using `../` to climb out of the folder a website meant to read from. |
| Payload | One attack string the tool tries, for example `../../../../etc/passwd`. |
| Signature | Text that only appears in the real file, used to prove a hit is real and not a guess. |
| False positive | The tool says "hit" when there wasn't one. |

## `> run --quick`

lfihunter comes with its own deliberately vulnerable test server, so you can try it without touching anyone else's system:

```bash
cd "2. lfihunter"
python test_server/vuln_server.py                  # terminal 1: start the test target
python -m lfihunter.cli --url "http://127.0.0.1:8877/index.php?page=FUZZ"   # terminal 2
```

vibecheck has one too. Its test server makes every mistake vibecheck looks for, with fake secrets only:

```bash
cd "3. vibecheck"
python test_server/vuln_server.py                                       # terminal 1: start the test target
python -m vibecheck.cli --url http://127.0.0.1:8899 --i-own-this --yes  # terminal 2
```

## `> cat results.log`

| Target | Payloads sent | Flagged |
|---|---|---|
| lfihunter's own vulnerable server | 53 | 48 hits |
| A safe server serving a static page | 53 | 0 (no false positives) |

**Known gaps, not fixed yet:**
- The banner shows the total payload count even when `--category` narrows the run down.
- The tests don't check a real hit yet. The vulnerable test server could be used for that.

## `> roadmap`

- [ ] USB Rubber Ducky scripts
- [ ] Test lfihunter against real vulnerable apps in my [home lab](https://github.com/1mTojii/Tojii-s-Lab)

---

<sub><code>// part of <a href="https://github.com/1mTojii">1mTojii</a>'s lab. see also <a href="https://github.com/1mTojii/BlueTeam-tools">BlueTeam-tools</a>.</code></sub>
