# Roadmap

All 510 risks are live in the app. Sentowl checks 97 of the 510 by itself, including 32 of the 45 marked "First". Another 302 can become automatic by connecting more accounts. The last 111 [need a person](NEEDS-A-PERSON.md), though 22 of those could be automated one day.

The full list is in [risks.csv](../sentowl/risks.csv).

| Patrol | Risks | Automatic now | Can be automatic | Needs a person | What to connect next |
|---|---:|---:|---:|---:|---|
| Website | 54 | 21 | 33 | 0 | More checks from outside |
| Domain | 16 | 10 | 6 | 0 | More checks from outside |
| Email | 35 | 0 | 30 | 5 | Google Workspace and Microsoft 365 |
| Logins | 46 | 0 | 37 | 9 | Google Workspace and Microsoft 365 |
| Cloud | 48 | 1 | 40 | 7 | AWS, Google Cloud or Azure |
| Devices | 39 | 11 | 19 | 9 | Sentowl on every computer, plus Windows |
| Network | 41 | 4 | 29 | 8 | A scan from inside the office |
| Servers | 44 | 13 | 30 | 1 | Watching logs and behaviour over time |
| Code | 60 | 35 | 21 | 4 | Tests against the running app |
| AI tools | 31 | 1 | 27 | 3 | A link to the AI tools in use |
| Suppliers | 16 | 0 | 7 | 9 | Supplier news |
| Backups | 26 | 1 | 14 | 11 | The backup system |
| General | 54 | 0 | 9 | 45 | Records systems, and watching over time |

## Order of work

1. **Done:** website, domain, code, GitHub, Mac and Linux patrols, all 510 risks in the app, setup questions, the online version with accounts, email alerts and payments, and the live guard that blocks attacks with an AI for unclear cases.
2. **Test it on real businesses** and fix what it gets wrong. See [Going live](GO-LIVE.md).
3. **Connect Google Workspace and Microsoft 365.** This is the biggest group, and turns most Email and Logins questions into automatic checks.
4. **Windows computers, and teams** sharing one account.
5. **Connect cloud accounts,** starting with AWS.
6. **Use the AI for more:** read policies and contracts to answer questions for the owner to confirm.
7. **Live guard for Macs and Windows.**

## Rules that don't change

- Only check sites and systems the owner has agreed to.
- Ask the owner before doing anything big or hard to undo.
- Never show "couldn't check" or "not asked yet" as safe.
- The guard only picks from a short fixed list of actions that can be undone. The website can never send a server a command.
- Never claim it stops every attack.
