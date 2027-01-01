# For buyers

What Sentowl is, what you'd get, what's proven and what isn't.

## In one paragraph

Sentowl is a subscription security service for small businesses, startups and app makers. Customers connect their website, GitHub and computers. Sentowl finds weak spots, explains them in plain English, watches around the clock and blocks common attacks. It's built and tested, but it isn't online yet.

## Where it stands

| | |
|---|---|
| Customers | None yet |
| Income | None yet |
| Online | No. It runs on one small server, and [the steps are written down](GO-LIVE.md) |
| Websites checked for real | One, the owner's own |
| Checked by an outside security tester | No |
| Terms and privacy pages | Written as drafts, not yet checked by a lawyer |

## What you'd get

- All the code: the app, the online service, the live guard and the program for customers' computers
- The list of [510 risks](../sentowl/risks.csv), each with what goes wrong, how to protect against it and what to do next
- More than 160 automatic tests, including one that attacks a real server
- Accounts with a second login step, email alerts, backups, and Stripe payments that are ready to switch on
- Server setup with one command, and guides for running it

Not included unless agreed: the Sentowl name and any web address. Neither has been checked or registered yet.

## What makes it different

- **Plain English.** Every problem says what it is, why it matters and how to fix it.
- **Honest answers.** "Couldn't check" is never shown as safe, and nobody can tick away a problem it can see.
- **It stops things, carefully.** It starts by only watching. Blocks are temporary and can be undone, and it avoids blocking the owner.
- **One place.** Website, code, computers and servers, plus questions about what software can't see.

## What to know before you decide

- **It's early.** Real use will turn up faults that tests don't.
- **Several parts need live accounts to prove:** email sending, Stripe, Cloudflare blocking and the AI.
- **Certificate alerts haven't worked on the one real site yet.** The public log it relies on came back empty each time.
- **97 of the 510 risks are checked automatically.** Customers answer questions about the rest. Most of those could be automated by connecting more accounts.
- **Other companies do parts of this.** Website scanners, server blockers and compliance tools all exist. Nobody has tested yet whether small businesses will pay for this mix.
- **Most of the code was written by an AI.** Ask a lawyer how that affects ownership where you are, and agree it in writing.

## Running costs

One small Linux server, a web address and an email-sending account. Stripe takes a fee from each payment. The AI is charged by use, is off by default and has a daily limit.

## What it's built on

The online version uses Flask, gunicorn, cryptography and segno, plus the packages they need. All have permissive open-source licences (MIT, BSD or Apache 2.0). The exact versions are in [hosted/requirements.txt](../hosted/requirements.txt). It runs in Docker behind Caddy, which is Apache 2.0.

## Checking it yourself

1. Read [How it works](ARCHITECTURE.md) and [Security](../SECURITY.md).
2. Ask for the [five-minute demo](DEMO.md).
3. Read the newest test runs under [Actions](https://github.com/Jseb0/sentowl/actions).
4. Have your own engineer and security tester look before any money changes hands.

To talk about it, contact [Justin on GitHub](https://github.com/Jseb0).
