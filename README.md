# Sentowl

**A 24/7 security guard for small businesses — it finds the ways in, watches the logs, and blocks attackers in real time.**

[![Tests](https://github.com/Jseb0/sentowl/actions/workflows/tests.yml/badge.svg)](https://github.com/Jseb0/sentowl/actions/workflows/tests.yml) ![Python](https://img.shields.io/badge/python-3.9%2B-blue)

![Sentowl live guard](docs/images/live-guard.png)

Small businesses get hit by the same automated attacks as big ones, but without a security team to stop them. Most tools hand the owner a long technical report and leave them to it. Sentowl explains what's wrong in plain English, puts the most serious thing first, and — on the online version — blocks common attacks by itself.

## What it does

| | |
|---|---|
| **Finds** | Scans websites, domains, email setup, GitHub projects, Macs and Linux servers for known weak spots. |
| **Watches** | Runs around the clock and emails the owner the moment something changes. |
| **Stops** | Blocks attackers at the server's firewall or at Cloudflare — every block is temporary and can be undone. |
| **Asks** | Checks 97 of the 510 risks by itself, and asks the owner simple questions about the rest. |
| **Judges** | An optional AI reviews unclear cases — boxed in so it can only add a temporary block, never undo one or hide a warning. |

It never changes a customer's files or settings, and it never claims to stop every attack.

![The dashboard](docs/images/overview.png)

## How it works

Sentowl comes in two parts:

- **The checker** — a local app (one command, no installs) that scans your own site, code and machines and walks you through fixing what it finds.
- **The live guard** — the online version: it reads a server's logs, recognises attacks (password guessing, break-ins, probing, crypto-miners) and blocks the source at the firewall for 1–24 hours. For sites behind Cloudflare, it blocks at the edge instead.

A few deliberate security choices sit behind it: the web interface can only ever send the guard a *block/unblock order*, never a command — so a compromised front-end still can't run code on the server; each customer gets an isolated database; secrets are encrypted; and the local app uses only Python's standard library to stay dependency-free.

## Tech

Python 3 · Flask · SQLite · vanilla JS/CSS (strict CSP) · nftables · Cloudflare API · Claude API · Docker / Caddy / systemd · GitHub Actions CI (tested on macOS and Linux)

## Does it work?

Every change is tested on GitHub's Mac and Linux runners — **99 tests** on the core app and **64** on the online version. One test spins up a real server, attacks it, and confirms the guard cuts the attacker off in about four seconds while the owner keeps access.

## Run it yourself

```
git clone https://github.com/Jseb0/sentowl.git
cd sentowl
python3 run.py
```

It opens in your browser. Hit **Open the practice shop** to switch on an attack and watch Sentowl catch it.

## The docs

| If you're… | Read |
|---|---|
| Thinking of hiring me | [For employers](docs/FOR-EMPLOYERS.md) |
| Curious how it's built | [Architecture](docs/ARCHITECTURE.md) |
| Running it | [User guide](docs/USER-GUIDE.md) |
| Looking at the security model | [Security](SECURITY.md) |

## Why I built it

Small businesses get hit by the same automated attacks as big ones, but they can't afford a security team — so most just hope for the best. I wanted to build something real for them: not a demo, a tested, deployable product. The idea and every product decision were mine — full coverage of 510 risks, a guard that warns and blocks but never "fixes", and as much automated as possible. I directed the build, tested it against my own live site, and took it all the way to something that passes on CI and holds up to a real attack.

## License

All rights reserved — free to read, not to reuse.
