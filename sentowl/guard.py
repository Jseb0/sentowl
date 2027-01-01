"""The live guard for Linux servers. Spots attacks in the logs as they happen, and can block the attacker.

What it's allowed to do is short and fixed:
  - block an internet address for up to 24 hours, in its own firewall table
  - undo those blocks
  - pause a known crypto miner
It never edits your files or settings, and it never runs a command that the Sentowl website sends.
To remove every block by hand:  nft delete table inet sentowl
"""
import collections
import glob
import ipaddress
import json
import os
import re
import select
import signal
import subprocess
import time
import urllib.parse

from .computer import MINERS
from .net import public_ip

MINUTE, HOUR, DAY = 60, 3600, 86400
# kind: (how bad, what happened, why it matters, what the owner should do, what the guard may do)
KINDS = {
    "ssh_guess": ("note", "Someone is guessing passwords on your server", "Bots try thousands of passwords until one works.",
                  "Turn off password logins and use login keys.", "block"),
    "ssh_breakin": ("urgent", "Someone logged in after guessing passwords", "If that wasn't you mistyping, they're inside your server now.",
                    "If it wasn't you, block them, change that password and check what they did.", "ask"),
    "ssh_new_place": ("note", "A login from somewhere new", "It's fine if it was you or someone you trust.", "If nobody recognises it, block it and replace that account's key or password.", "ask"),
    "web_probe": ("note", "Someone is hunting for weak pages on your website", "They're looking for a forgotten file or admin page.", "Nothing, unless you see a private file was handed over.", "block"),
    "web_exploit": ("note", "Someone is trying to break into your website", "They're sending commands hidden in web addresses.", "Make sure your site's software is up to date.", "block"),
    "web_leak": ("urgent", "A private file was handed to a stranger", "It may hold passwords or keys.", "Take the file down and replace every password and key in it.", "block"),
    "web_login_guess": ("note", "Someone is guessing logins on your website", "They try leaked passwords on your customers' accounts.", "Limit login tries, and offer a second login step.", "block"),
    "web_flood": ("urgent", "One address is flooding your website", "It can make the site slow or take it down.", "Nothing if it was blocked. If it keeps coming back, put Cloudflare in front of the site.", "block"),
    "web_flood_many": ("urgent", "Many addresses are flooding your website at once", "This is an attack that can take the site down.", "Turn on Cloudflare's attack mode until it passes.", "shield"),
    "new_admin": ("urgent", "A new admin account appeared on your server", "Hackers add one so they can come back.", "If you didn't add it, remove it and check who did.", ""),
    "new_key": ("urgent", "A new login key was added to your server", "Whoever holds that key can log in.", "If you didn't add it, remove it.", ""),
    "new_job": ("urgent", "A new background job appeared on your server", "Hackers use these to keep their way in. New software adds them too.", "If you haven't installed anything, find out what it is.", ""),
    "new_script": ("urgent", "New program files appeared in your website folder", "It can be a hidden back door. It can also be your own update.", "If you didn't just update the site, look at these files now.", ""),
    "miner": ("urgent", "A crypto miner is running on your server", "Someone is using your server to make money.", "Find out how it got in, then rebuild the server from a clean copy.", "pause"),
}
# Everyone who visits through these looks the same, so blocking one would block real customers.
PROXIES = [ipaddress.ip_network(x) for x in (
    "173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 "
    "198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 "
    "2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32").split()]
BAIT = re.compile(r"/(\.env|\.git/|\.aws|\.ssh|\.svn|\.DS_Store|\.htpasswd|wp-config|phpmyadmin|pma/|adminer|phpinfo|info\.php|shell\.php|cmd\.php|eval-stdin|vendor/phpunit|cgi-bin/|"
                  r"actuator|server-status|solr/|boaform|hudson|manager/html|_ignition|telescope|backup\.(sql|zip|tar)|dump\.sql|database\.sql|db\.sql|config\.(json|yml|php\.bak)|id_rsa)", re.I)
SECRET = re.compile(r"/(\.env[\w.]*|\.git/config|\.aws/credentials|\.htpasswd|wp-config\.php\.\w+|id_rsa|[\w-]*(backup|dump|database)\.(sql|zip|tar\.gz))$", re.I)
EXPLOIT = re.compile(r"(\.\./\.\./|%2e%2e[/%]|/etc/passwd|\$\{jndi:|union(\s|\+|/\*.*?\*/)+(all(\s|\+)+)?select|(\s|\+|')or(\s|\+)+'?1'?\s*=\s*'?1|<script|/bin/(ba)?sh|;\s*(wget|curl)\s|"
                     r"base64_decode\(|php://|sleep\(\d+\)|benchmark\()", re.I)
LOGIN = re.compile(r"(log-?in|sign-?in|wp-login\.php|xmlrpc\.php|/session|/auth)", re.I)
WEB = re.compile(r'^(?:\S+ )??(?P<ip>[0-9a-fA-F:.]{3,45}) \S+ \S+ \[[^\]]+\] "(?P<method>[A-Z]{3,10}) (?P<path>\S+)[^"]*" (?P<status>\d{3}) (?P<size>\d+|-)')
# Anchored at both ends, and the last address on the line wins. Otherwise a hacker could log in as "x from 1.2.3.4 port 1"
# and get somebody else blocked.
_SSHD = r"^[^\[\]]{0,120}?sshd(?:-session)?\[(?P<pid>\d+)\]: "
SSH_BAD = re.compile(_SSHD + r"(?:(?P<failed>Failed) \w+ for (?:invalid user )?(?P<user>.*) from|Invalid user (?P<user2>.*) from|"
                     r"(?:Connection closed|Disconnected) (?:by|from) (?:authenticating|invalid) user (?P<user3>.*)) (?P<ip>[0-9a-fA-F:.]{3,45}) port \d+"
                     r"(?: ssh2)?(?: \[preauth\])?\s*$")
SSH_IN = re.compile(_SSHD + r"Accepted (?P<how>[\w/-]{1,40}) for (?P<user>\S{1,64}) from (?P<ip>[0-9a-fA-F:.]{3,45}) port \d+ ssh2(?:: .*)?\s*$")


def address(text):
    a = ipaddress.ip_address(text)
    return str(getattr(a, "ipv4_mapped", None) or a)


def tidy(text, most=160):
    """Attackers choose what goes in the logs, so strip anything that could confuse a reader."""
    return re.sub(r"[^\x20-\x7e]", "?", str(text))[:most]


def proxy(ip):
    a = ipaddress.ip_address(ip)
    return any(a in n for n in PROXIES if n.version == a.version)


class Detector:
    """Turns log lines into events. Holds no power of its own."""

    def __init__(self, known=()):
        self.seen = collections.defaultdict(collections.deque)
        self.told, self.known = {}, set(known)  # known: addresses that have logged in properly before
        self.rate, self.usual, self.swept = collections.Counter(), None, 0

    def count(self, what, now, window, item=1):
        q = self.seen[what]
        q.append((now, item))
        while q and q[0][0] < now - window:
            q.popleft()
        while len(q) > 5000:
            q.popleft()
        return q

    def event(self, kind, ip, now, detail, sure=True, again=10 * MINUTE):
        """One event for each attacker and kind, not one for every line."""
        key = (kind, ip, sure)
        if now - self.told.get(key, -DAY) < again:
            return []
        self.told[key] = now
        return [dict(kind=kind, ip=ip, detail=tidy(detail, 300), sure=sure, at=int(now))]

    def feed(self, source, line, now):
        if now - self.swept > MINUTE:
            self.sweep(now)
        try:
            return self.ssh(line, now) if source == "ssh" else self.web(line, now)
        except ValueError:  # not a real address, so not a real line
            return []

    def ssh(self, line, now):
        m = SSH_BAD.search(line)
        if m:
            ip, user = address(m["ip"]), tidy(m["user"] or m["user2"] or m["user3"] or "?", 40)
            # One try can write three lines. Count it once.
            counted = {p for _, p in self.seen.get(("pid", ip), ())}
            if m["pid"] in counted and not (m["failed"] and ("f" + m["pid"]) in counted):
                if m["failed"]:
                    self.count(("pid", ip), now, 10 * MINUTE, "f" + m["pid"])
                return []
            self.count(("pid", ip), now, 10 * MINUTE, m["pid"])
            if m["failed"]:
                self.count(("pid", ip), now, 10 * MINUTE, "f" + m["pid"])
            q = self.count(("ssh", ip), now, 10 * MINUTE, user)
            slow = self.count(("slow", ip), now, DAY, user)
            names = len({u for _, u in q})
            if len(q) >= 8 or len(slow) >= 30:
                return self.event("ssh_guess", ip, now, "%d failed logins, trying names like %s." % (max(len(q), len(slow)), ", ".join(sorted({u for _, u in slow})[:4])))
            if len(q) >= 4 and names >= 2:
                return self.event("ssh_guess", ip, now, "%d failed logins with %d different names." % (len(q), names), sure=False)
            return []
        m = SSH_IN.search(line)
        if m:
            ip, user = address(m["ip"]), tidy(m["user"], 40)
            bad = len([1 for t, _ in self.seen.get(("ssh", ip), ()) if t > now - 10 * MINUTE])
            new = ip not in self.known
            self.known.add(ip)
            if bad >= 5 and m["how"].startswith("password"):
                return self.event("ssh_breakin", ip, now, "%s logged in with a password after %d failed tries." % (user, bad), again=0)
            if new:
                return self.event("ssh_new_place", ip, now, "%s logged in with %s." % (user, "a password" if m["how"].startswith("password") else "a key"))
        return []

    def web(self, line, now):
        m = WEB.match(line[:4000])
        if not m:
            return []
        ip, path, status = address(m["ip"]), m["path"][:1000], int(m["status"])
        plain = urllib.parse.unquote_plus(path)
        bare, out = plain.split("?")[0], []
        self.rate[int(now // MINUTE)] += 1
        hits = self.count(("all", ip), now, MINUTE)
        if len(hits) >= 1000:
            out += self.event("web_flood", ip, now, "More than %d requests in a minute." % len(hits))
        if status == 200 and SECRET.search(bare) and m["size"] not in ("-", "0"):
            out += self.event("web_leak", ip, now, "%s was downloaded (%s bytes)." % (tidy(bare, 100), m["size"]))
        if BAIT.search(bare) and status != 200:
            paths = {p for _, p in self.count(("bait", ip), now, 10 * MINUTE, bare[:100])}
            if len(paths) >= 5:
                out += self.event("web_probe", ip, now, "Asked for %d pages like %s." % (len(paths), ", ".join(tidy(p, 40) for p in sorted(paths)[:3])))
            elif len(paths) >= 3:
                out += self.event("web_probe", ip, now, "Asked for %s." % ", ".join(tidy(p, 40) for p in sorted(paths)), sure=False)
        if EXPLOIT.search(plain) or EXPLOIT.search(path):
            n = len(self.count(("exploit", ip), now, 10 * MINUTE))
            out += self.event("web_exploit", ip, now, "%d harmful request%s, like %s" % (n, "" if n == 1 else "s", tidy(plain, 100)), sure=n >= 3)
        if m["method"] == "POST" and LOGIN.search(bare) and status not in (302, 303):
            n = len(self.count(("login", ip), now, 5 * MINUTE))
            if n >= 30:
                out += self.event("web_login_guess", ip, now, "%d login tries in 5 minutes on %s." % (n, tidy(bare, 60)))
            elif n >= 12:
                out += self.event("web_login_guess", ip, now, "%d login tries in 5 minutes on %s." % (n, tidy(bare, 60)), sure=False)
        return out

    def sweep(self, now):
        """Once a minute: forget old things, and compare the last minute's traffic with normal."""
        self.swept = now
        for k in [k for k, q in self.seen.items() if not q or q[-1][0] < now - (DAY if k[0] == "slow" else 10 * MINUTE)]:
            del self.seen[k]
        if len(self.seen) > 50_000:  # a flood of different addresses mustn't fill the memory
            self.seen.clear()
        self.told = {k: t for k, t in self.told.items() if t > now - DAY}

    def busy(self, now):
        """Call once a minute. Spots a flood that comes from many addresses at once."""
        last = self.rate.pop(int(now // MINUTE) - 1, 0)
        for k in [k for k in self.rate if k < now // MINUTE - 1]:
            del self.rate[k]
        usual, self.usual = self.usual, last if self.usual is None else self.usual * 0.95 + min(last, 5 * self.usual + 100) * 0.05
        who = sum(1 for k, q in self.seen.items() if k[0] == "all" and q and q[-1][0] >= now - 2 * MINUTE)
        if usual is not None and last > 3000 and last > 10 * max(usual, 50) and who > 50:
            return self.event("web_flood_many", "", now, "%d requests in a minute from %d addresses. Normal is about %d." % (last, who, usual), again=30 * MINUTE)
        return []


class Firewall:
    """Blocks addresses in a table of its own, so it can't disturb your other firewall rules. Blocks end by themselves."""
    SETUP = ("add table inet sentowl\ndelete table inet sentowl\ntable inet sentowl {\n"
             " set bad4 { type ipv4_addr; flags timeout; size 65535; }\n set bad6 { type ipv6_addr; flags timeout; size 65535; }\n"
             " chain incoming { type filter hook prerouting priority -150; policy accept; ip saddr @bad4 drop; ip6 saddr @bad6 drop; }\n}\n")

    def __init__(self):
        self.ready, self.until = False, {}

    def nft(self, text):
        try:
            return subprocess.run(["nft", "-f", "-"], input=text.encode(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def start(self):
        self.ready = self.nft(self.SETUP)
        return self.ready

    def block(self, ip, seconds, now):
        a = ipaddress.ip_address(ip)
        name = "bad%d" % a.version
        self.nft("delete element inet sentowl %s { %s }\n" % (name, a))  # so a repeat gets the new, longer time
        if not self.nft("add element inet sentowl %s { %s timeout %ds }\n" % (name, a, seconds)):
            return False
        self.until[str(a)] = now + seconds
        return True

    def unblock(self, ip):
        a = ipaddress.ip_address(ip)
        self.until.pop(str(a), None)
        self.nft("delete element inet sentowl bad%d { %s }\n" % (a.version, a))
        return True

    def clear(self):
        self.until = {}
        return self.nft("flush set inet sentowl bad4\nflush set inet sentowl bad6\n")

    def remove(self):
        self.until = {}
        self.nft("add table inet sentowl\ndelete table inet sentowl\n")


class Tail:
    """Follows a log file, even when it's rotated. Starts at the end, so old lines don't raise new alarms."""

    def __init__(self, path):
        self.path, self.file, self.id = path, None, None
        self.open(end=True)

    def open(self, end=False):
        try:
            self.file = open(self.path, encoding="utf-8", errors="replace")
            self.id = os.fstat(self.file.fileno()).st_ino
            if end:
                self.file.seek(0, 2)
        except OSError:
            self.file = None

    def lines(self, most=20_000):
        out = []
        if self.file:
            while len(out) < most:
                at = self.file.tell()
                line = self.file.readline(8000)
                if not line:
                    break
                if not line.endswith("\n") and len(line) < 8000:  # only half written so far
                    self.file.seek(at)
                    break
                out.append(line)
        try:
            st = os.stat(self.path)
            if not self.file or st.st_ino != self.id or st.st_size < self.file.tell():
                if self.file:
                    self.file.close()
                self.open()
        except OSError:
            pass
        return out


class Journal:
    """Follows SSH logins on servers that keep them in the system journal."""

    def __init__(self):
        self.p, self.rest = None, b""
        try:
            self.p = subprocess.Popen(["journalctl", "-f", "-n", "0", "-o", "short", "-t", "sshd", "-t", "sshd-session"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            os.set_blocking(self.p.stdout.fileno(), False)
        except OSError:
            self.p = None

    def lines(self):
        if not self.p or not select.select([self.p.stdout], [], [], 0)[0]:
            return []
        data = self.rest + (self.p.stdout.read(4_000_000) or b"")
        *full, self.rest = data.split(b"\n")
        return [l.decode("utf-8", "replace") for l in full]


def sources(have=()):
    """[(kind, follower)] for every log this server has, leaving out the ones in have."""
    out, known = [], {f.path for _, f in have if isinstance(f, Tail)}
    if not have:
        auth = [p for p in ("/var/log/auth.log", "/var/log/secure") if os.path.exists(p)]
        out.append(("ssh", Tail(auth[0]) if auth else Journal()))
    for pattern in ("/var/log/nginx/*access*.log", "/var/log/apache2/*access*.log", "/var/log/httpd/*access_log", "/var/log/caddy/*access*.log"):
        out += [("web", Tail(p)) for p in sorted(glob.glob(pattern))[:20] if p not in known]
    return out


def snapshot(root="/"):
    """The things on a server that hackers change to keep their way in."""
    def read(p):
        try:
            with open(os.path.join(root, p), encoding="utf-8", errors="replace") as f:
                return f.read(500_000).splitlines()
        except OSError:
            return []
    passwd = [l.split(":") for l in read("etc/passwd") if l.count(":") >= 6]
    admins = {p[0] for p in passwd if p[2] == "0"}
    for l in read("etc/group"):
        if l.split(":")[0] in ("sudo", "wheel", "admin") and l.count(":") >= 3:
            admins |= {x for x in l.split(":")[3].split(",") if x}
    keys = set()
    for p in passwd:
        for l in read(os.path.join(p[5].lstrip("/"), ".ssh/authorized_keys")):
            part = l.split()
            if part and not l.startswith("#"):
                blob = next((x for x in part if x.startswith("AAAA")), "")
                keys.add("%s: %s" % (p[0], (part[-1] if not part[-1].startswith("AAAA") else "no name") + " " + blob[-8:]))
    jobs = set()
    for d in ("etc/cron.d", "etc/cron.hourly", "etc/cron.daily", "var/spool/cron/crontabs", "var/spool/cron", "etc/systemd/system"):
        try:
            for n in os.listdir(os.path.join(root, d)):
                if not n.startswith(".") and (d != "etc/systemd/system" or n.endswith((".service", ".timer"))) and not os.path.isdir(os.path.join(root, d, n)):
                    jobs.add("%s/%s" % (d, n))
        except OSError:
            pass
    scripts = set()
    for base, dirs, files in os.walk(os.path.join(root, "var/www")):
        dirs[:] = [x for x in dirs if x not in ("node_modules", ".git", "cache")]
        scripts |= {os.path.relpath(os.path.join(base, f), root) for f in files if f.lower().endswith((".php", ".phtml", ".phar", ".jsp", ".jspx", ".aspx", ".cgi"))}
        if len(scripts) > 50_000:
            break
    return {"new_admin": sorted(admins), "new_key": sorted(keys), "new_job": sorted(jobs), "new_script": sorted(scripts)}


def differences(old, new, now):
    out = []
    for kind, names in new.items():
        added = sorted(set(names) - set(old[kind])) if kind in old else []
        if added:
            out.append(dict(kind=kind, ip="", sure=True, at=int(now), detail=tidy(", ".join(added[:5]) + (" and %d more" % (len(added) - 5) if len(added) > 5 else "") + ".", 300)))
    return out


def miners():
    """[(process id, name)] for well-known crypto miners."""
    out = []
    for p in glob.glob("/proc/[0-9]*/comm"):
        try:
            with open(p) as f:
                name = f.read().strip().lower()
            if any(name == m or name.startswith(m[:15]) for m in MINERS):
                out.append((int(p.split("/")[2]), name))
        except (OSError, ValueError):
            continue
    return out


class Guard:
    """Joins the detector and the firewall, and decides what's allowed. The website can only pick from the same short list."""
    LENGTHS = (HOUR, 6 * HOUR, DAY)

    def __init__(self, firewall, saved=None, logged_in=()):
        saved = saved or {}
        self.firewall, self.mode = firewall, saved.get("mode", "watch")
        self.trust = set(saved.get("trust", []))      # the owner's "never block" list
        self.safe = set(logged_in)                    # whoever is logged in right now
        self.detector = Detector(saved.get("known", []))
        self.times = collections.Counter(saved.get("times", {}))
        self.snapshot = saved.get("snapshot", {})
        self.paused, self.out = set(), []

    def save(self):
        return dict(mode=self.mode, trust=sorted(self.trust), known=sorted(self.detector.known)[-500:], times=dict(self.times.most_common(2000)), snapshot=self.snapshot,
                    blocks={ip: int(t) for ip, t in self.firewall.until.items()})

    def may_block(self, ip):
        """Returns why not, or an empty string."""
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return "that isn't an address"
        if not public_ip(ip):
            return "it's a private address"
        if proxy(ip):
            return "it belongs to Cloudflare, so blocking it would block real visitors"
        for t in self.trust:
            n = ipaddress.ip_network(t, strict=False)
            if n.version == a.version and a in n:
                return "it's on your never-block list"
        if ip in self.safe:
            return "someone is logged in to this server from there"
        return ""

    def handle(self, events, now):
        """Acts on what it's sure about, then reports everything."""
        for e in events:
            e["did"], may = "", KINDS[e["kind"]][4]
            if may == "block" and e["sure"] and self.mode == "stop":
                why = self.may_block(e["ip"]) or ("it has logged in properly before, so Sentowl asks first" if e["ip"] in self.detector.known else "")
                if why:
                    e["did"] = "not blocked, because " + why
                elif e["ip"] not in self.firewall.until or self.firewall.until[e["ip"]] < now:
                    e["did"] = self.block(e["ip"], now)
            self.out.append(e)
        del self.out[:-500]

    def block(self, ip, now, seconds=0):
        if not seconds:
            seconds = self.LENGTHS[min(self.times[ip], 2)]
            self.times[ip] += 1
        return "blocked %d" % seconds if self.firewall.block(ip, seconds, now) else "the firewall didn't work"

    def check_miners(self, now, find=miners, stop=lambda pid: os.kill(pid, signal.SIGSTOP)):
        for pid, name in find():
            if pid in self.paused:
                continue
            self.paused.add(pid)
            e = dict(kind="miner", ip="", sure=True, at=int(now), detail="%s (process %d)." % (tidy(name, 30), pid), did="")
            if self.mode == "stop":
                try:
                    stop(pid)
                    e["did"] = "paused"
                except OSError:
                    e["did"] = "couldn't be paused"
            self.out.append(e)

    def check_changes(self, now, new=None):
        new = new or snapshot()
        found = differences(self.snapshot, new, now)
        self.snapshot = new
        for e in found:
            e["did"] = ""
        self.out += found

    def obey(self, answer, now):
        """Takes the website's answer. Anything that isn't on the list is ignored."""
        done = []
        if answer.get("mode") in ("watch", "stop"):
            self.mode = answer["mode"]
        if isinstance(answer.get("trust"), list):
            good = set()
            for t in answer["trust"][:200]:
                try:
                    good.add(str(ipaddress.ip_network(str(t), strict=False)))
                except ValueError:
                    continue
            self.trust = good
            for ip in [i for i in self.firewall.until if self.may_block(i)]:
                self.firewall.unblock(ip)
        for o in (answer.get("orders") or [])[:200] if isinstance(answer.get("orders"), list) else []:
            if not isinstance(o, dict) or not isinstance(o.get("id"), int):
                continue
            did = "ignored"
            if o.get("do") == "block" and isinstance(o.get("ip"), str):
                why = self.may_block(o["ip"])
                seconds = o.get("seconds") if isinstance(o.get("seconds"), int) else HOUR
                did = "not blocked, because " + why if why else self.block(str(ipaddress.ip_address(o["ip"])), now, max(60, min(seconds, DAY)))
            elif o.get("do") == "unblock" and isinstance(o.get("ip"), str):
                try:
                    self.firewall.unblock(o["ip"])
                    did = "unblocked"
                except ValueError:
                    pass
            elif o.get("do") == "unblock_all":
                self.firewall.clear()
                did = "unblocked"
            done.append({"id": o["id"], "did": did})
        return done


def logged_in():
    """Addresses that are logged in over SSH now, so the guard can never lock the owner out mid-session."""
    try:
        text = subprocess.run(["who"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10).stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        text = ""
    found = set(re.findall(r"\(([0-9a-fA-F:.]{3,45})\)", text))
    mine = os.environ.get("SSH_CONNECTION", "").split()
    out = set()
    for x in found | set(mine[:1]):
        try:
            out.add(str(ipaddress.ip_address(x)))
        except ValueError:
            continue
    return out


def patrol(report, path, firewall=None, clock=time.time, sleep=time.sleep, follow=None, rounds=None):
    """The loop. report(events, done, status) sends news to the website and returns its answer, or None if it can't be reached."""
    try:
        with open(path) as f:
            saved = json.load(f)
    except (OSError, ValueError):
        saved = {}
    firewall = firewall or Firewall()
    works = firewall.start()
    look, follow = follow is None, follow or sources()
    g, done = Guard(firewall, saved, logged_in()), []
    if not g.snapshot:
        g.snapshot = snapshot()
    for ip, until in (saved.get("blocks") or {}).items():  # put blocks back after a restart, for the time they had left
        if until > clock() + 5 and not g.may_block(ip):
            firewall.block(ip, int(until - clock()), clock())
    kept = None

    def store():
        tmp = path + ".new"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(g.save(), f)
        os.replace(tmp, path)
    next_minute = next_report = 0
    while rounds is None or rounds > 0:
        rounds = None if rounds is None else rounds - 1
        now = clock()
        for kind, f in follow:
            for line in f.lines():
                g.handle(g.detector.feed(kind, line, now), now)
        if kept != firewall.until:
            kept = dict(firewall.until)
            store()
        if now >= next_minute:
            next_minute = now + MINUTE
            g.safe = logged_in()
            g.handle(g.detector.busy(now), now)
            g.check_miners(now)
            g.check_changes(now)
            if look:
                follow += sources(follow)  # a website may have been added since
            store()
        if now >= next_report or (g.out and now >= next_report - 10):
            batch = g.out[:100]
            answer = report(batch, done, dict(firewall=works, mode=g.mode, blocked=len([1 for t in firewall.until.values() if t > now]), logs=len(follow)))
            if answer is not None:
                before = (g.mode, sorted(g.trust))
                g.out, done = g.out[len(batch):], g.obey(answer, now)
                if before != (g.mode, sorted(g.trust)):
                    store()  # a restart must not forget what the owner chose
            next_report = now + 15
        sleep(1)
    return g
