# How it works

## The parts

```mermaid
flowchart LR
  subgraph customer["The customer's side"]
    site["Website and domain"]
    gh["GitHub projects"]
    pc["Mac or Linux computer"]
    srv["Linux server with live guard"]
    cf["Cloudflare account"]
  end
  subgraph service["Sentowl online"]
    web["Pages and API"]
    fleet["Scheduler"]
    desk["Guard desk"]
    db[("One database per customer")]
    brain["AI judge, optional"]
  end
  owner["Owner's browser and email"]

  fleet -- "looks from outside" --> site
  fleet -- "read-only key" --> gh
  pc -- "report every hour" --> web
  srv -- "events every 15 seconds" --> web
  web -- "mode, never-block list, blocks" --> srv
  web --> desk
  desk -- "block, undo, attack mode" --> cf
  desk -- "unclear cases only" --> brain
  fleet --> db
  desk --> db
  owner <--> web
  fleet -- "alerts" --> owner
```

There are two ways to run it. On one Mac, `run.py` starts a private page on that computer. Online, `hosted/` adds accounts, the scheduler, email and the live guard. Both use the same checks.

## Stopping an attack

```mermaid
sequenceDiagram
  participant A as Attacker
  participant S as Customer's server
  participant G as Live guard on that server
  participant O as Sentowl online
  participant B as Owner
  A->>S: Guesses passwords
  S->>G: Writes each try in the log
  G->>G: 8 tries in 10 minutes, so it's sure
  G->>G: Is this address safe to block?
  G->>S: Blocks it in the firewall for 1 hour
  G->>O: Reports what it saw and did
  O->>B: Shows it, and emails if it's urgent
  B->>O: Can press Undo
  O->>G: Sends the undo within 15 seconds
```

The guard decides on the server itself, so it keeps working if the website is down.

## The big decisions

**The guard has a short, fixed list of powers.** It can block an address for up to a day, undo that, and pause a known crypto miner. The website can only ask for things on that list, and the server checks each one again. So someone who took over the website still couldn't run a command on a customer's server.

**Rules first, AI second.** Clear attacks are handled by fixed rules in seconds, for free, and the same way every time. The AI only sees unclear cases. It answers in a fixed format, "block" or "leave", and the same safety checks apply afterwards. Attackers write parts of the logs, so everything it reads is treated as evidence and never as orders.

**"Couldn't check" is its own answer.** Each check ends as a problem, worth a look, fine, or unknown. If a lookup fails or a check crashes, the answer is unknown. This came from the first real check, where an empty reply from a public log was shown as a pass.

**A quick look isn't proof.** If a scan finds no sign of a coding mistake, the owner is still asked. Only thorough checks can mark a risk as sorted by themselves.

**One database per customer.** Each customer has their own folder and file, so a missed filter in a query can't show one customer another's data. It limits how many customers fit on one server, which is fine for the first few hundred.

**One worker process.** The scheduler and the pages share a process, so no separate queue is needed. Growing past one server means splitting them.

**Almost nothing to install on customers' computers.** The program they run is one file that uses only Python's standard library, so there are no other packages to trust.

**Proof before power.** Anyone can have a site looked at from outside, as any visitor could. Deeper checks and keeping watch need proof of ownership.

## Where things are

| Path | What it does |
|---|---|
| `sentowl/checks.py` | Website and domain checks |
| `sentowl/code.py`, `github.py`, `computer.py` | Code, GitHub and computer checks |
| `sentowl/net.py` | Every outside connection. Refuses private addresses |
| `sentowl/watch.py` | Storage, spotting changes, raising alerts |
| `sentowl/catalog.py`, `setup.py`, `risks.csv` | The 510 risks, and which ones apply |
| `sentowl/guard.py` | The live guard: detector, firewall and limits |
| `sentowl/agent.py` | The program that connects a computer |
| `sentowl/practice.py` | The pretend shop |
| `hosted/app.py`, `accounts.py` | Pages, logins and the API |
| `hosted/fleet.py` | Scheduler, email and backups |
| `hosted/desk.py`, `cloudflare.py`, `brain.py` | Guard orders, blocking in front of websites, the AI |
| `hosted/billing.py` | Stripe |
| `deploy/` | Docker, HTTPS, server setup and the live tests |

## Tests

| Folder | What it proves |
|---|---|
| `tests/` | The checks and the guard, including tricks an attacker might try. Runs on Mac and Linux |
| `tests_hosted/` | Logins, limits, payments, customers kept apart, and what the AI can't do |
| `deploy/try_it.py` | The real server, used like a new customer over HTTPS |
| `deploy/attack_it.py` | The real server under real attack |

```
python3 -m unittest discover -s tests
pip install -r hosted/requirements.txt
python3 -m unittest discover -s tests_hosted
```
