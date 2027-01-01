"""Runs every customer's checks around the clock, sends the emails and makes the backups."""
import datetime as dt
import os
import shutil
import smtplib
import sqlite3
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage

from sentowl.practice import HOST as PRACTICE
from sentowl.vault import SHAPE
from sentowl.watch import Owl, kind, label, stamp

from . import cloudflare
from .accounts import DAY
from .brain import Brain
from .desk import Desk

QUIET = 3 * DAY  # a laptop can be off for a weekend


class SealedVault:
    """Keeps a customer's GitHub key encrypted. The secret that opens it isn't stored with the data."""

    def __init__(self, folder, accounts, name="github", shape=SHAPE):
        self.file, self.accounts, self.shape = os.path.join(folder, name + ".sealed"), accounts, shape

    def save(self, key):
        if not self.shape.match(key):
            raise ValueError("That doesn't look like a GitHub key. It should start with github_pat_.")
        fd = os.open(self.file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(self.accounts.seal(key))

    def load(self):
        try:
            with open(self.file) as f:
                return self.accounts.unseal(f.read())
        except OSError:
            return ""

    def forget(self):
        if os.path.exists(self.file):
            os.remove(self.file)


class Fleet:
    def __init__(self, config, accounts, workers=4):
        self.config, self.accounts = config, accounts
        self.pool = ThreadPoolExecutor(workers)
        self.owls, self.desks, self.waiting, self.lock = {}, {}, set(), threading.RLock()
        self.brain = Brain(config.ai["key"], config.ai["model"]) if config.ai["key"] else None
        self.beat, self.stop, self.backed_up = time.time(), threading.Event(), ""

    def folder(self, user):
        return os.path.join(self.config.data, "customers", user)

    def owl(self, user):
        with self.lock:
            if user not in self.owls:
                folder = self.folder(user)
                os.makedirs(folder, mode=0o700, exist_ok=True)
                self.owls[user] = Owl(folder, notify=False, hosted=True, vault=SealedVault(folder, self.accounts),
                                      on_alerts=lambda name, news, u=user: self.alert(u, name, news),
                                      start=lambda host, job, u=user: self.queue(u, host, job))
            return self.owls[user]

    def desk(self, user):
        with self.lock:
            if user not in self.desks:
                self.desks[user] = Desk(self.owl(user), self.accounts.clock, lambda name, title, text, u=user: self.alert(u, name, [("urgent", title, text)]),
                                        lambda u=user: self.cloudflare(u))
            return self.desks[user]

    def cloud_vault(self, user):
        return SealedVault(self.folder(user), self.accounts, "cloudflare", cloudflare.SHAPE)

    def cloudflare(self, user):
        key = self.cloud_vault(user).load()
        return cloudflare.Cloudflare(key) if key else None

    def connect_cloudflare(self, user, key):
        """Checks the key can do its job, by blocking and unblocking an address that nobody can have."""
        if not cloudflare.SHAPE.match(key):
            raise ValueError("That doesn't look like a Cloudflare key.")
        c = cloudflare.Cloudflare(key)
        sites = c.sites()[:10]
        if not sites:
            raise ValueError("This key can't see any websites. Check the Zone Read permission, and which sites it covers.")
        zone = sites[0][0]
        c.unblock(zone, c.block(zone, "192.0.2.1", "Sentowl: testing the key"))
        c.set_level(zone, c.level(zone))  # sets it to what it already is
        self.cloud_vault(user).save(key)
        self.desk(user).set("zones", [list(s) for s in sites])

    def watch_cloudflare(self, user):
        desk, c = self.desk(user), self.cloudflare(user)
        trouble = ""
        for zone, name in desk.zones() if c else []:
            try:
                top, pages = c.visitors(zone)
                usual = desk.get("usual " + zone, None)
                events, rate = cloudflare.spot(top, pages, 5, usual)
                desk.set("usual " + zone, rate if usual is None else usual * 0.95 + min(rate, 5 * usual + 100) * 0.05)
                desk.take("cf:%s/%s" % (zone, name), events)
            except (ValueError, KeyError, TypeError) as e:
                trouble = str(e) if isinstance(e, cloudflare.Trouble) else "Cloudflare sent something unexpected."
        if trouble != desk.get("cf_trouble", ""):
            desk.set("cf_trouble", trouble)

    def patrol(self, user, now):
        """The guard's round for one customer. Runs every 15 seconds, and looks at Cloudflare and the AI every 2 minutes."""
        desk = self.desk(user)
        desk.tick()
        live, changed = desk.get("live", {}), False
        for host, s in live.items():
            if now - s["at"] > 600 and not s.get("told"):
                s["told"] = changed = True
                text, detail = "The live guard on this server went quiet", "It hasn't been heard from for 10 minutes. The server may be down, or someone may have turned the guard off."
                desk.q("INSERT INTO alerts(host,at,level,text,detail) VALUES(?,?,?,?,?)", host, stamp(), "urgent", text, detail)
                self.alert(user, label(host), [("urgent", text, detail)])
        if changed:
            desk.set("live", live)
        if now - desk.get("looked", 0) >= 120:
            desk.set("looked", now)
            if desk.zones():
                self.queue(user, " cloudflare", lambda: self.watch_cloudflare(user))
            if self.brain and desk.get("ai", False):
                self.queue(user, " ai", lambda: desk.judge(self.brain, lambda: self.accounts.allow("ai " + user, 60, DAY) and self.accounts.allow("ai", self.config.ai["daily"], DAY)))

    def queue(self, user, host, job):
        with self.lock:
            if (user, host) in self.waiting:
                return
            self.waiting.add((user, host))

        def go():
            try:
                job()
            finally:
                with self.lock:
                    self.waiting.discard((user, host))
        self.pool.submit(go)

    def drop(self, user):
        """Deletes everything a customer has here, backups included."""
        with self.lock:
            self.desks.pop(user, None)
            owl = self.owls.pop(user, None)
            if owl:
                owl.close()
        shutil.rmtree(self.folder(user), ignore_errors=True)
        root = os.path.join(self.config.data, "backups")
        for day in os.listdir(root) if os.path.isdir(root) else []:
            shutil.rmtree(os.path.join(root, day, user), ignore_errors=True)

    # ---- emails ------------------------------------------------------------
    def mail(self, address, subject, body, user=""):
        body += "\n\n%s\n%s\n" % (self.config.business, self.config.url)
        self.accounts.q("INSERT INTO outbox(user,address,subject,body,next) VALUES(?,?,?,?,?)", user, address,
                        " ".join(subject.split())[:150], body, self.accounts.now())

    def alert(self, user, name, news):
        if name == PRACTICE:  # a pretend attack, so it only shows in the app
            return
        me = self.accounts.user(user)
        urgent = [n for n in news if n[0] == "urgent"]
        if not me or not me["mail_urgent"] or not urgent:
            return
        if not self.accounts.allow("alert " + user, 12, 3600):  # a big attack mustn't bury the inbox
            return
        lines = ["%s\n  %s" % (text, detail) if detail else text for _, text, detail in urgent[:10]]
        more = "\n\nAnd %d more." % (len(urgent) - 10) if len(urgent) > 10 else ""
        self.mail(me["email"], "%s: %s" % (name, urgent[0][1] if len(urgent) == 1 else "%d things need you" % len(urgent)),
                  "Sentowl noticed this on %s:\n\n%s%s\n\nSee the full report: %s/app\n\nYou can turn these emails off in Settings." %
                  (name, "\n\n".join(lines), more, self.config.url), user)

    def weekly(self, me):
        rows = self.owl(me["id"]).risks()
        bad = [r for r in rows if r["state"] == "problem"]
        ask = sum(r["state"] == "unknown" for r in rows)
        top = "\n".join("- %s (%s)" % (r["flaw"], r["risk"]) for r in sorted(bad, key=lambda r: ["Critical", "High", "Medium", "Low"].index(r["risk"]))[:5])
        stopped = self.desk(me["id"]).view()["week"]
        if stopped:
            top = "Sentowl stopped %d attack%s this week.%s" % (stopped, "" if stopped == 1 else "s", "\n\nThe most serious things to fix:\n" + top if bad else "")
        self.mail(me["email"], "Your week: %d to fix" % len(bad) if bad else "Your week: nothing to fix",
                  "%s\n\n%d risks aren't known yet. Answering a few questions brings that down.\n\n%s/app\n\nYou can turn this email off in Settings." %
                  (top if stopped else "The most serious things to fix:\n" + top if bad else "Sentowl didn't find anything new to fix. That isn't a promise that you can't be hacked.",
                   ask, self.config.url), me["id"])

    def post(self):
        """Sends waiting emails. Ones that fail are tried again, less and less often."""
        if self.config.test:
            return
        rows = self.accounts.q("SELECT * FROM outbox WHERE sent=0 AND tries<10 AND next<=? ORDER BY id LIMIT 50", self.accounts.now())
        if not rows:
            return
        s, server = self.config.smtp, None
        try:
            tls = ssl.create_default_context()
            if s["port"] == 465:
                server = smtplib.SMTP_SSL(s["host"], 465, timeout=30, context=tls)
            else:
                server = smtplib.SMTP(s["host"], s["port"], timeout=30)
                server.starttls(context=tls)
            if s["user"]:
                server.login(s["user"], s["password"])
        except (OSError, smtplib.SMTPException) as e:
            print("Email isn't working: %s" % e.__class__.__name__, file=sys.stderr, flush=True)
            self.accounts.q("UPDATE outbox SET next=? WHERE sent=0 AND next<=?", self.accounts.now() + 300, self.accounts.now())
            return
        for r in rows:
            m = EmailMessage()
            m["From"], m["To"], m["Subject"] = self.config.mail_from, r["address"], r["subject"]
            m.set_content(r["body"])
            try:
                server.send_message(m)
                self.accounts.q("UPDATE outbox SET sent=?, body='' WHERE id=?", self.accounts.now(), r["id"])
            except (OSError, smtplib.SMTPException):
                self.accounts.q("UPDATE outbox SET tries=tries+1, next=? WHERE id=?", self.accounts.now() + 120 * 2 ** r["tries"], r["id"])
        try:
            server.quit()
        except (OSError, smtplib.SMTPException):
            pass

    # ---- the round ----------------------------------------------------------
    def round(self):
        now = self.accounts.now()
        for row in self.accounts.q("SELECT * FROM users WHERE verified=1"):
            me = dict(row)
            if not self.accounts.can_use(me) or not os.path.isdir(self.folder(me["id"])):
                continue
            owl = self.owl(me["id"])
            try:
                self.patrol(me["id"], now)
            except Exception as e:  # one customer's trouble mustn't stop the round for everyone
                print("A guard round failed: %s: %s" % (e.__class__.__name__, e), file=sys.stderr, flush=True)
            for s in owl.q("SELECT host FROM sites WHERE watching=1 AND next<=?", stamp()):
                if s["host"] != PRACTICE and kind(s["host"]) != "computer":
                    owl.start_scan(s["host"])
            if me["mail_weekly"] and now - int(me["weekly_at"] or 0) > 7 * DAY:
                if me["weekly_at"]:
                    self.weekly(me)
                self.accounts.q("UPDATE users SET weekly_at=? WHERE id=?", str(now), me["id"])
        for a in self.accounts.q("SELECT * FROM agents WHERE quiet=0 AND seen<?", now - QUIET):
            self.accounts.q("UPDATE agents SET quiet=1 WHERE hash=?", a["hash"])
            owl, text = self.owl(a["user"]), "Sentowl hasn't heard from this computer for 3 days"
            detail = "It may just be switched off. If it's on, someone may have turned Sentowl off."
            owl.q("INSERT INTO alerts(host,at,level,text,detail) VALUES(?,?,?,?,?)", a["host"], stamp(), "urgent", text, detail)
            self.alert(a["user"], label(a["host"]), [("urgent", text, detail)])
        self.post()
        today = dt.datetime.fromtimestamp(now, dt.timezone.utc).strftime("%Y-%m-%d")
        if self.backed_up != today:
            self.accounts.tidy()
            self.back_up(today)
            self.backed_up = today
        self.beat = time.time()

    def back_up(self, day):
        """Copies every database safely while it's in use. Keeps 7 days."""
        root = os.path.join(self.config.data, "backups")
        here = os.path.join(root, day)
        os.makedirs(here, mode=0o700, exist_ok=True)

        def copy(source, target):
            src, dst = sqlite3.connect(source), sqlite3.connect(target)
            with dst:
                src.backup(dst)
            src.close()
            dst.close()
        copy(os.path.join(self.config.data, "accounts.db"), os.path.join(here, "accounts.db"))
        root_c = os.path.join(self.config.data, "customers")
        for user in os.listdir(root_c) if os.path.isdir(root_c) else []:
            if not self.accounts.user(user):
                continue
            os.makedirs(os.path.join(here, user), mode=0o700, exist_ok=True)
            copy(os.path.join(root_c, user, "sentowl.db"), os.path.join(here, user, "sentowl.db"))
            for name in ("github.sealed", "cloudflare.sealed"):
                if os.path.exists(os.path.join(root_c, user, name)):
                    shutil.copyfile(os.path.join(root_c, user, name), os.path.join(here, user, name))
        for old in sorted(os.listdir(root))[:-7]:
            shutil.rmtree(os.path.join(root, old), ignore_errors=True)

    def forever(self):
        while not self.stop.wait(15):
            try:
                self.round()
            except Exception as e:  # one bad round mustn't stop the watch. /healthz turns red if they all fail.
                print("A round failed: %s: %s" % (e.__class__.__name__, e), file=sys.stderr, flush=True)

    def healthy(self):
        return time.time() - self.beat < 300
