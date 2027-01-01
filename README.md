# Sentowl

**A security guard for a small business's website, code, computers and servers.** It finds the ways in, watches for attacks day and night, and blocks attackers while they're trying.

[![Tests](https://github.com/Jseb0/sentowl/actions/workflows/tests.yml/badge.svg)](https://github.com/Jseb0/sentowl/actions/workflows/tests.yml) [![Online version](https://github.com/Jseb0/sentowl/actions/workflows/online.yml/badge.svg)](https://github.com/Jseb0/sentowl/actions/workflows/online.yml)

![The home screen: an eye made of 510 lines, one for each risk, with three sticking out in red to fix](docs/images/overview.png)

![The live guard page, showing two blocked attackers and one decision for the owner](docs/images/live-guard.png)

*Real screens with demo data.*

## Start here

| If you are | Read |
|---|---|
| Thinking of hiring Justin | [For employers](docs/FOR-EMPLOYERS.md) |
| Thinking of buying or backing Sentowl | [For buyers](docs/FOR-BUYERS.md) |
| An engineer | [How it works](docs/ARCHITECTURE.md) and [Security](SECURITY.md) |
| Seeing a demo, or giving one | [Five-minute demo](docs/DEMO.md) |
| Running it | [User guide](docs/USER-GUIDE.md) or [Going live](docs/GO-LIVE.md) |

## The problem

Small businesses get attacked by the same bots as big ones, but they don't have a security team. Most tools hand them a long technical report and leave them to it. Sentowl says what's wrong in plain English, puts the most serious thing first, and stops common attacks by itself.

## What it does

| | |
|---|---|
| **Finds** | Checks websites, domains, GitHub projects, Macs and Linux servers for known weak spots. |
| **Watches** | Runs around the clock and emails the owner when something urgent changes. |
| **Stops** | Blocks attackers at the server's firewall or at Cloudflare for 1 to 24 hours. Every block can be undone. |
| **Asks** | Tracks 510 risks. It checks 97 of the 510 by itself and asks simple questions about the rest. |
| **Judges** | An optional AI looks at unclear cases. It can only add a temporary block, never undo one or hide a warning. |

It never changes a customer's files or settings, and it never promises to stop every attack.

## Does it work?

Every change is tested on GitHub's Mac and Linux machines. One test builds the real server, attacks it from separate made-up addresses, and checks the result:

- the website attacker was cut off about 4 seconds after the attack
- the owner could still get in
- blocking carried on while Sentowl's own website was down
- one button took every block down

You can watch it run under [Actions](https://github.com/Jseb0/sentowl/actions), in **Online version**. The attack itself is in [deploy/attack_it.py](deploy/attack_it.py).

## Try it in two minutes

You need Python 3.9 or newer, and nothing else.

```
python3 run.py
```

Your browser opens. Press **Open the practice shop** and switch on some attacks. It's a pretend business that only exists inside Sentowl.

## Where it is today

**Working:** everything above, tested automatically.

**Built, but not yet used for real:** sending emails through an email company, taking payments with Stripe, blocking through a live Cloudflare account, and the AI. Each needs an account key. They're tested with stand-ins.

**Not built yet:** Windows, live guarding for Macs, teams sharing an account, and checks inside Google Workspace, Microsoft 365 and cloud accounts. See the [roadmap](docs/ROADMAP.md).

It isn't online yet and has no customers.

## How it was made

The idea and the product decisions are Justin Sebastian's. The code, tests and documents were written by Claude, Anthropic's AI, under his direction. That's why the commits carry Claude's name. [For employers](docs/FOR-EMPLOYERS.md) says who did what.

## Licence

Private, all rights reserved. See [LICENSE](LICENSE).
