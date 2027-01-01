# User guide

How to run Sentowl on your own Mac, and what every part does. To run it online for customers, see [Going live](GO-LIVE.md).

## Start it on a Mac

1. Download the project: press the green **Code** button on GitHub, then **Download ZIP**, and unzip it.
2. Open Terminal, type `cd ` (with a space), drag the folder into the window and press Return.
3. Type `python3 run.py` and press Return. Your browser opens by itself.

It needs Python 3.9 or newer and nothing else. Press Control-C in Terminal to stop it.

## Try it safely first

Press **Open the practice shop**. It's a pretend shop that only exists inside Sentowl. Switch attacks on and watch the alerts appear.

## What it can check

**Your website.** Only check sites you own or have permission to check. 19 checks run straight away. 5 deeper ones stay locked until you prove the site is yours, and the app shows you how.

**A code project.** Give it a folder. It looks for keys in the code and its history, risky packages and common mistakes. It never runs the code, and never shows or saves a key it finds. To hide a false alarm, put `sentowl:ignore` on that line.

**GitHub.** Connect it with a read-only key. Sentowl runs the code checks on every project at once, and looks at who can change your code, what's public, releases, build settings and GitHub's own warnings. The key is kept in your Mac's Keychain, or in a file only you can read on Linux. Press **Remove** to delete it from your computer, and delete it on GitHub too.

**This computer.** On a Mac it checks encryption, updates, the firewall, screen lock, admin accounts, browser add-ons, Wi-Fi and more. On a Linux server it also checks how people log in. Windows isn't supported yet.

Press **Keep watch** on any of them to check again every hour, every 6 hours or once a day.

**The live guard** (online version). On Linux servers it reads the login and web logs as they're written. On Cloudflare sites it looks at traffic every 2 minutes. It spots password guessing, break-ins, harmful requests, leaked files, floods, new admins, new login keys, back doors and crypto miners.

It starts by only watching. Choose **Stop attacks** and it blocks attackers for 1, 6, then 24 hours. It may only:

- block an address, and take the block down again
- turn on Cloudflare's attack mode for an hour during a flood
- pause a known crypto miner

It never blocks Cloudflare itself, private addresses, whoever is logged in to the server, or your never-block list. It asks first about anyone who has logged in properly before. **Undo everything** takes every block down. If you can't reach the page, run `sudo nft delete table inet sentowl` on the server.

**Your patrols.** There are 13. Switch off any that don't apply to you.

## Test it on GitHub

- Every change runs the tests on a Mac and on Linux. See the **Actions** tab.
- To check a real site without installing anything, open **Actions**, pick **Check a real site**, press **Run workflow**, type the address and tick the box.
- On your own computer, use `python3 run.py --check yourbusiness.com`, `--check-code FOLDER`, `--check-computer` or `--check-github`.

## What it doesn't do yet

- It doesn't fix anything. It never changes your files or settings.
- Live blocking only works in the online version, on Linux servers and sites that use Cloudflare. Macs are checked every hour but not guarded live.
- The AI is off until you add a key. It only judges unclear cases.
- On your own Mac it only watches while the Mac is awake and Sentowl is running. The online version watches around the clock.
- Each online account has one login. Teams can't share one yet.
- It can't see inside email accounts, cloud accounts or other people's devices, so it asks about those.
- A quick look at code that finds nothing isn't proof, so Sentowl still asks you.
- A clean report doesn't mean you can't be hacked.

## Where information goes

Reports and answers stay on your computer in `~/.sentowl`. To do its checks, Sentowl sends:

- the domain name to Cloudflare or Google (DNS), rdap.org (domain registration) and crt.sh (certificates)
- the names and versions of packages your code uses to osv.dev, which lists known holes. Your code itself is never sent.
- the names of packages your code uses to npm and PyPI, to see if they really exist
- your read-only key to GitHub, and nowhere else
