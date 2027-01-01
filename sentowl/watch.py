"""Remembers what each site normally looks like, spots changes and raises alerts."""
import datetime as dt
import json
import os
import secrets
import sqlite3
import subprocess
import sys
import threading

from . import catalog, checks, code, computer, github, setup
from .net import Net, NetError
from .practice import HOST as PRACTICE, PracticeNet, Shop
from .vault import SHAPE, Vault

TABLES = """
CREATE TABLE IF NOT EXISTS sites(host TEXT PRIMARY KEY, token TEXT, proven INT DEFAULT 0, watching INT DEFAULT 0,
  every INT DEFAULT 21600, next TEXT DEFAULT '', added TEXT);
CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, host TEXT, at TEXT, report TEXT);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, host TEXT, at TEXT, level TEXT, text TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS answers(flaw TEXT PRIMARY KEY, answer TEXT, at TEXT);
CREATE TABLE IF NOT EXISTS patrols_off(name TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS setup(name TEXT PRIMARY KEY, answer TEXT);
"""
COMPUTER, GITHUB = "computer", "github"
CHANGES = {
    "ns": ("urgent", "Your domain's name servers changed",
           "If you didn't do this, call the company you bought the domain from now. Someone may be taking it over."),
    "mx": ("urgent", "The servers that receive your email changed",
           "If you didn't do this, someone may be getting your emails. Check your domain account now."),
    "cert_issuers": ("urgent", "A new company issued a certificate in your name",
                     "If you didn't ask for it, tell that company to cancel it, and look for a fake copy of your site."),
    "page_scripts": ("urgent", "New outside code appeared on your website",
                     "If you didn't add it, take it off. This is how card details get stolen at checkout."),
    "lookalikes": ("note", "A new web address similar to yours was registered", "See whether it's copying your site."),
    "admins": ("urgent", "A new admin account appeared", "If you didn't add it, remove it and change your passwords from another device."),
    "jobs": ("urgent", "A new background job appeared", "New apps often add one. If you haven't installed anything, find out what it is."),
    "remote_tools": ("urgent", "A remote-control app appeared", "If someone asked you to install it, remove it and change your passwords."),
    "managed": ("urgent", "This Mac was joined to an organisation", "If you don't know who did this, back up your files and get help."),
    "extensions": ("note", "A new browser add-on appeared", "Remove it if you didn't add it."),
    "ai_plugins": ("note", "A new AI plug-in appeared", "Remove it if you didn't add it."),
    "public_repos": ("urgent", "A code project became public", "If that wasn't on purpose, make it private and replace any keys in it."),
    "login_keys": ("urgent", "A new login key was added to your GitHub", "If you didn't add it, remove it and change your password."),
    "code_people": ("urgent", "Someone new can change your code", "If you didn't invite them, remove them."),
    "build_files": ("note", "A build file changed", "Check you know who changed it and why."),
    "editor": ("note", "A new code editor add-on appeared", "Remove it if you didn't add it."),
    "listening": ("note", "This computer opened a new door to others", "Turn it off if you don't need it."),
    "title": ("note", "Your home page title changed", "If you didn't change it, check the page."),
}


def now():
    return dt.datetime.now(dt.timezone.utc)


def stamp(t=None):
    return (t or now()).isoformat(timespec="seconds")


def kind(host):
    return "github" if host == GITHUB else "computer" if host == COMPUTER or host.startswith("computer:") else "code" if host.startswith("code:") else "site"


def label(host):
    if host.startswith("computer:"):
        return host[9:]
    return {"github": "GitHub", "computer": "This computer", "code": os.path.basename(host)}.get(kind(host), host)


def compare(old, new):
    """What's different since last time? Returns a list of (level, text, detail)."""
    out = []
    before = {f["id"]: f for f in old["findings"]}
    after = {f["id"]: f for f in new["findings"]}
    if new["down"] and not old["down"]:
        return [("urgent", "Your site stopped loading", "Check your web host's status page, then contact them.")]
    if old["down"] and not new["down"]:
        out.append(("good", "Your site is back", "Find out what caused it before it happens again."))
    known = old["state"].get("known", {})  # the last clear answer, so "couldn't check" in between isn't news
    for id, f in after.items():
        was = before.get(id)
        was_bad = was and (was["status"] == "problem" or (was["status"] == "unknown" and known.get(id, {}).get("status") == "problem"))
        if was and was["status"] == "unknown" and id in known:
            was = known[id]
        # When a check has just been unlocked, its results are new to you but not a new attack.
        if f["status"] == "problem" and not was_bad and not (old["down"] and not was):
            if was is None and (old["proven"] != new["proven"] or old.get("off", []) != new.get("off", [])):
                continue
            out.append(("urgent" if f["risk"] in ("Critical", "High") else "note", f["title"], f["fix"]))
        elif was_bad and f["status"] == "ok":
            out.append(("good", "Fixed. It was: " + was["title"], ""))
    for id, f in before.items():  # grouped checks, such as open ports, vanish once they're fixed
        if f["status"] == "problem" and id not in after and not new["down"] and old["proven"] == new["proven"] \
                and after.get("ports", {}).get("status") == "ok" and id.endswith("_open"):
            out.append(("good", "Fixed. It was: " + f["title"], ""))
    was, is_ = old["state"].get("releases"), new["state"].get("releases")
    swapped = sorted(k for k in (was or {}) if k in (is_ or {}) and was[k] != is_[k])
    if swapped:
        out.append(("urgent", "A release was swapped for different code", "%s. If you didn't do it, tell people not to install it." % ", ".join(swapped[:5])))
    was, is_ = old["state"].get("repos"), new["state"].get("repos")
    gone = sorted(set(was) - set(is_)) if was and is_ else []
    if gone:
        out.append(("urgent", "%d code project%s disappeared" % (len(gone), "" if len(gone) == 1 else "s"),
                    "%s. If you didn't delete, archive or rename anything, or change the key, change your GitHub password now." % ", ".join(gone[:5])))
    for key, (level, text, detail) in CHANGES.items():
        a, b = old["state"].get(key), new["state"].get(key)
        if a is None or b is None or a == b:
            continue
        if key not in ("ns", "mx", "title"):
            added = sorted(set(b) - set(a))
            if added:
                out.append((level, text, "%s. %s" % (", ".join(added[:5]), detail)))
        elif key == "title":
            out.append((level, text, 'It was "%s" and is now "%s". %s' % (a, b, detail)))
        else:
            out.append((level, text, "Now %s. %s" % (", ".join(b[:4]) or "empty", detail)))
    return out


class Owl:
    """Everything for one business: its sites, reports, alerts and answers.

    hosted: running on a shared server. Then nothing may read the server's own files or settings.
    """

    def __init__(self, folder=None, notify=True, hosted=False, vault=None, on_alerts=None, start=None):
        folder = folder or os.path.join(os.path.expanduser("~"), ".sentowl")
        os.makedirs(folder, mode=0o700, exist_ok=True)
        self.db = sqlite3.connect(os.path.join(folder, "sentowl.db"), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self.busy = set()
        self.offline = set()  # sites whose last check failed because this computer had no internet
        self.notify = notify
        self.hosted, self.on_alerts = hosted, on_alerts
        self.vault = vault or Vault(folder)
        self._start = start or (lambda host, job: threading.Thread(target=job, daemon=True).start())
        self.shop = Shop()
        with self.lock, self.db:
            self.db.executescript(TABLES)
            # The practice shop starts fresh each time.
            for t in ("sites", "reports", "alerts"):
                self.db.execute("DELETE FROM %s WHERE host=?" % t, (PRACTICE,))  # sentowl:ignore
        self.stop = threading.Event()

    def start_scan(self, host):
        self._start(host, lambda: self._safe_scan(host))

    def close(self):
        self.stop.set()
        with self.lock:
            self.db.close()

    def q(self, sql, *args):
        with self.lock, self.db:
            return self.db.execute(sql, args).fetchall()

    def net(self, host):
        return PracticeNet(self.shop) if host == PRACTICE else Net()

    # ---- sites -----------------------------------------------------------
    def add(self, host):
        practice = host == PRACTICE
        self.q("INSERT OR IGNORE INTO sites(host,token,proven,every,added) VALUES(?,?,?,?,?)",
               host, secrets.token_hex(12), int(practice), 10 if practice else 21600, stamp())

    def add_computer(self):
        self._own_computer_only()
        self.add(COMPUTER)
        return COMPUTER

    def _own_computer_only(self):
        if self.hosted:
            raise ValueError("Connect a computer with the Sentowl program instead.")

    def receive(self, host, report):
        """Takes a report that one of the owner's computers sent in."""
        with self.lock:
            old = self.latest(host)
            self._keep(host, old, report)

    def add_github(self, key):
        """Tries the key first, and only keeps it if GitHub accepts it."""
        key = key.strip()
        if not SHAPE.match(key):
            raise ValueError("That doesn't look like a GitHub key. It should start with github_pat_.")
        try:
            status, _ = github.GitHub(key).get("/user")
        except NetError as e:
            raise ValueError(str(e))
        if status != 200:
            raise ValueError("GitHub didn't accept that key. Make a new one and try again.")
        self.vault.save(key)
        self.add(GITHUB)
        return GITHUB

    def add_code(self, folder):
        """Returns the name to use, or raises ValueError with an explanation."""
        self._own_computer_only()
        folder = os.path.expanduser(folder.strip().strip("'\"").replace("\\ ", " "))
        folder = os.path.realpath(folder) if os.path.isabs(folder) else ""
        if not os.path.isdir(folder):
            raise ValueError("That folder can't be found. In Finder, hold Option, right-click the folder and choose Copy as Pathname.")
        if folder in (os.path.realpath(os.path.expanduser("~")), os.path.abspath(os.sep)) or folder.count(os.sep) < 2:
            raise ValueError("Pick one project's folder, not your whole computer.")
        self.add("code:" + folder)
        return "code:" + folder

    def setup(self):
        return {r["name"]: r["answer"] for r in self.q("SELECT * FROM setup")}

    def set_up(self, name, answer):
        self.q("INSERT OR REPLACE INTO setup VALUES(?,?)", name, answer)

    def off(self):
        return {r["name"] for r in self.q("SELECT name FROM patrols_off")}

    def set_patrol(self, name, on):
        self.q("DELETE FROM patrols_off WHERE name=?" if on else "INSERT OR IGNORE INTO patrols_off VALUES(?)", name)

    def answer(self, flaw, answer):
        if answer:
            self.q("INSERT OR REPLACE INTO answers VALUES(?,?,?)", flaw, answer, stamp())
        else:
            self.q("DELETE FROM answers WHERE flaw=?", flaw)

    def risks(self):
        """What's known about all 510 risks. The practice shop never counts."""
        sites = [s for s in self.q("SELECT host, watching FROM sites ORDER BY added") if s["host"] != PRACTICE]
        reports = [(label(s["host"]), r) for s in sites for r in [self.latest(s["host"])] if r]
        watching = [s["host"] for s in sites if s["watching"] and kind(s["host"]) == "site"]
        return catalog.status(reports, {a["flaw"]: (a["answer"], a["at"]) for a in self.q("SELECT * FROM answers")}, watching,
                              setup.hidden(self.setup()))

    def remove(self, host):
        if host == GITHUB:
            self.vault.forget()
        for t in ("sites", "reports", "alerts"):
            self.q("DELETE FROM %s WHERE host=?" % t, host)

    def site(self, host):
        rows = self.q("SELECT * FROM sites WHERE host=?", host)
        return dict(rows[0]) if rows else None

    def _look_for_proof(self, host):
        """Returns (found, sure, why). sure is False if the site or its DNS couldn't be read."""
        site, net, sure, why = self.site(host), self.net(host), True, []
        try:
            r = net.fetch("https://%s/.well-known/sentowl.txt" % host, limit=500, follow=False)
            if r.status == 200 and r.text.strip() == site["token"]:
                return True, True, ""
            sure = sure and r.status < 500
            why.append("The file wasn't there, or its code was different.")
        except NetError as e:
            sure = False
            why.append(str(e))
        try:
            if "sentowl=" + site["token"] in net.dns(host, "TXT")["answers"]:
                return True, True, ""
            why.append("The DNS record wasn't there yet. New ones can take an hour to appear.")
        except NetError as e:
            sure = False
            why.append(str(e))
        return False, sure, " ".join(why)

    def prove(self, host):
        """Checks for the owner's code on the site or in its DNS. Returns True or an explanation."""
        found, _, why = self._look_for_proof(host)
        if found:
            self.q("UPDATE sites SET proven=1 WHERE host=?", host)
        return found or why

    # ---- checking --------------------------------------------------------
    def latest(self, host):
        rows = self.q("SELECT report FROM reports WHERE host=? ORDER BY id DESC LIMIT 1", host)
        return json.loads(rows[0]["report"]) if rows else None

    def check(self, host, proven):
        off = self.off()
        if kind(host) == "computer":
            self._own_computer_only()
            return computer.run(host, computer.Machine(), off)
        if kind(host) == "github":
            return github.run(host, github.GitHub(self.vault.load()), Net(), off)
        if kind(host) == "code":
            self._own_computer_only()
            return code.run(host, host[5:], Net(), off)
        net = self.net(host)
        new = checks.run(host, net, proven, off)
        return None if new["down"] and not net.online() else new

    def scan(self, host):
        """Runs the checks once. Returns None if that site is already being checked."""
        with self.lock:
            site = self.site(host)
            if not site or host in self.busy:
                return None
            self.busy.add(host)
        try:
            # Proof can go stale, for example if the site is sold, so look again before the deeper checks.
            # If the site is simply down, that isn't a reason to forget who owns it.
            if site["proven"] and host != PRACTICE and kind(host) == "site":
                found, sure, _ = self._look_for_proof(host)
                if sure and not found:
                    self.q("UPDATE sites SET proven=0 WHERE host=?", host)
                    site["proven"] = 0
            new = self.check(host, bool(site["proven"]))
            if new is None:  # this computer has no internet, so the result means nothing
                self.offline.add(host)
                self.q("UPDATE sites SET next=? WHERE host=?", stamp(now() + dt.timedelta(minutes=2)), host)
                return None
            self.offline.discard(host)
            old = self.latest(host)
            self._keep(host, old, new)
            return new
        finally:
            with self.lock:
                self.busy.discard(host)

    def _keep(self, host, old, new):
        news, site = [], self.site(host)
        if not site:  # it was removed while being checked
            return
        known = dict(old["state"].get("known", {})) if old else {}
        if old:
            # If a fact couldn't be read this time, keep the last good one to compare against later.
            for k, v in old["state"].items():
                new["state"].setdefault(k, v)
            for level, text, detail in compare(old, new):
                self.q("INSERT INTO alerts(host,at,level,text,detail) VALUES(?,?,?,?,?)", host, new["at"], level, text, detail)
                news.append((level, text, detail))
                if level == "urgent":
                    self.tell(label(host), text)
            self.q("DELETE FROM alerts WHERE host=? AND id NOT IN (SELECT id FROM alerts WHERE host=? ORDER BY id DESC LIMIT 300)", host, host)
        known.update({f["id"]: {"status": f["status"], "title": f["title"]} for f in new["findings"] if f["status"] != "unknown"})
        new["state"]["known"] = known
        if self.site(host):
            self.q("INSERT INTO reports(host,at,report) VALUES(?,?,?)", host, new["at"], json.dumps(new))
            self.q("DELETE FROM reports WHERE host=? AND id NOT IN (SELECT id FROM reports WHERE host=? ORDER BY id DESC LIMIT 50)",
                   host, host)
            self.q("UPDATE sites SET next=? WHERE host=?", stamp(now() + dt.timedelta(seconds=site["every"])), host)
        if news and self.on_alerts:
            self.on_alerts(label(host), news)

    def tell(self, host, text):
        """Shows a Mac notification. Other systems only see the alert in the app."""
        if not self.notify or sys.platform != "darwin":
            return
        script = ["-e", "on run argv", "-e", 'display notification (item 1 of argv) with title "Sentowl" subtitle (item 2 of argv)',
                  "-e", "end run"]
        try:
            subprocess.run(["/usr/bin/osascript"] + script + [text, host], timeout=5,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            pass

    def watch(self, host, on, every=None):
        if every:
            self.q("UPDATE sites SET every=? WHERE host=?", every, host)
        every = self.site(host)["every"]
        self.q("UPDATE sites SET watching=?, next=? WHERE host=?", int(bool(on)), stamp(now() + dt.timedelta(seconds=every)), host)

    def patrol(self):
        """Runs in the background for as long as Sentowl is open."""
        while not self.stop.wait(1):
            for row in self.q("SELECT host FROM sites WHERE watching=1 AND next<=?", stamp()):
                self.start_scan(row["host"])

    def _safe_scan(self, host):
        try:
            self.scan(host)
        except Exception as e:
            self.q("INSERT INTO alerts(host,at,level,text,detail) VALUES(?,?,?,?,?)", host, stamp(), "urgent",
                   "A check failed to run", "Sentowl hit a problem (%s). Run it again by hand." % e.__class__.__name__)
            site = self.site(host)
            if site:
                self.q("UPDATE sites SET next=? WHERE host=?", stamp(now() + dt.timedelta(seconds=max(site["every"], 60))), host)
