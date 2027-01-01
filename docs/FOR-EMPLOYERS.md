# For employers

Sentowl is a working security product for small businesses. This page says who did what, and where to look if you have five minutes or thirty.

## Who did what

**Justin Sebastian** came up with the product and directed it:

- had the idea of an agent that patrols a company's systems day and night
- set the scope: any business, not only small shops, with patrols that customers switch on and off
- pushed for full coverage, which grew the list to 510 risks
- asked why so much still needed a person, which led to the GitHub checks and the setup questions
- decided it should stop attacks and warn, but never fix things by itself
- put his own website forward for the first live test

**Claude,** Anthropic's AI, wrote the code, tests and documents from that direction, and suggested the name.

So this project shows product thinking and directing an AI to build something large. For his other work, see [his GitHub](https://github.com/Jseb0).

## If you have five minutes

1. Look at the screenshots: [home screen](images/overview.png), [live guard](images/live-guard.png), [a report](images/report.png), [the patrols](images/patrols.png).
2. Open [Actions](https://github.com/Jseb0/sentowl/actions), pick the newest **Online version** run and read **Attack this machine and check the guard stops it**.

## If you have thirty

| Look at | For |
|---|---|
| [How it works](ARCHITECTURE.md) | The parts, and why each big decision was made |
| [sentowl/guard.py](../sentowl/guard.py) | Spotting and blocking attacks, with a short fixed list of allowed actions |
| [tests/test_guard.py](../tests/test_guard.py) | The sections "NeverHurtingTheOwner" and "Tricks" |
| [hosted/brain.py](../hosted/brain.py) | Keeping an AI on a tight leash |
| [Security](../SECURITY.md) | What could go wrong, and what stops it |

## Problems worth asking about

- **Getting the wrong person blocked.** A hacker can type someone else's address as their username, so it lands in the log. How does the guard avoid blocking that person?
- **Locking out the owner.** What happens if the owner mistypes their password eight times?
- **False alarms.** The first real check, on a live website, gave four wrong answers. What were they, and what changed?
- **A hacked Sentowl.** If someone took over the website, what could they make a customer's server do?

## The tools

Python, Flask, SQLite, plain JavaScript, Docker, Caddy, nftables, GitHub Actions, and the GitHub, Cloudflare, Stripe and Claude APIs. The part that runs on customers' computers uses only Python's standard library.
