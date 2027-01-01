# Security

Sentowl holds sensitive things: customers' weak spots, read-only GitHub keys and Cloudflare keys. This page says what could go wrong, what stops it, and what's still missing.

**Found a problem?** Tell [Justin on GitHub](https://github.com/Jseb0) privately. Please don't post it in public.

## What could go wrong

| If someone | What stops it |
|---|---|
| Guesses a customer's password | Limits on tries, passwords checked against known leaks, and a second login step |
| Tricks a customer's browser into sending orders | Every order must come from Sentowl's own pages and carry a secret from that session |
| Tries to see another customer's data | Each customer has a separate database, and there are tests for it |
| Steals the database | Passwords are scrambled with scrypt. Customers' keys are encrypted, and the secret that opens them is kept apart from the database |
| Uses Sentowl to reach private systems | Only public internet addresses are allowed, including ones hidden inside IPv6 addresses |
| Uses Sentowl to scan someone else | Deeper checks and watching need proof of ownership, and there are limits on checks |
| Takes over Sentowl's website | Servers only accept a mode, a never-block list, and blocks to add or remove. Never a command |
| Takes over a customer's computer | Its reports are treated as untrusted. Only known fields of limited length are kept |
| Plants lies in a log file | Log lines are matched from start to end, and the text is cleaned before anyone or the AI sees it |
| Tries to talk the AI round | The AI can only add a temporary block, on an address already in the evidence, after the normal safety checks |
| Sends fake payment messages | Stripe's signature and the time are checked |

## Protecting the owner

- The guard starts by only watching.
- It never blocks private addresses, Cloudflare, whoever is logged in to the server, or the never-block list.
- It asks first about anyone who has logged in properly before.
- Blocks end by themselves, even if Sentowl disappears.
- If nothing else works, run `sudo nft delete table inet sentowl` on the server.

## What's still missing

- **No outside security test yet.** One is needed before strangers use it.
- **Whoever controls the server controls the keys on it.** Keep `deploy/.env` private and the server up to date.
- **Backups stay on the same server** unless you copy them elsewhere.
- **No record of who logged in from where** is shown to customers yet.

## Using it fairly

Only check things you own or have written permission to check. Sentowl doesn't exploit what it finds.
