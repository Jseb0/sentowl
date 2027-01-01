"""Customers, passwords, sessions and connected computers."""
import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import struct
import threading
import time
import urllib.request

from cryptography.fernet import Fernet, InvalidToken

TABLES = """
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, email TEXT UNIQUE COLLATE NOCASE, pw TEXT, created TEXT, verified INT DEFAULT 0,
  plan TEXT, trial_ends TEXT, customer TEXT DEFAULT '', subscription TEXT DEFAULT '', totp TEXT DEFAULT '', totp_on INT DEFAULT 0,
  totp_used INT DEFAULT 0, recovery TEXT DEFAULT '[]', mail_urgent INT DEFAULT 1, mail_weekly INT DEFAULT 1, weekly_at TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY, user TEXT, csrf TEXT, expires INT, full INT);
CREATE TABLE IF NOT EXISTS links(hash TEXT PRIMARY KEY, user TEXT, kind TEXT, expires INT);
CREATE TABLE IF NOT EXISTS agents(hash TEXT PRIMARY KEY, user TEXT, host TEXT, seen INT, quiet INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS hits(what TEXT, at INT);
CREATE INDEX IF NOT EXISTS hits_what ON hits(what, at);
CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY, user TEXT, address TEXT, subject TEXT, body TEXT, tries INT DEFAULT 0, next INT, sent INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS hooks(id TEXT PRIMARY KEY, at INT);
"""
DAY = 86400
_heavy = threading.Semaphore(4)  # password checks are slow on purpose, so only a few run at once


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def hash_password(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    with _heavy:
        h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=67_108_864, dklen=32)
    return base64.b64encode(salt).decode() + "$" + base64.b64encode(h).decode()


DUMMY = hash_password("nobody has this password", b"0" * 16)


def check_password(pw, saved):
    return hmac.compare_digest(hash_password(pw, base64.b64decode(saved.split("$")[0])), saved)


def leaked(pw):
    """Asks Have I Been Pwned if this password is in known leaks. Only the first 5 characters of its fingerprint are sent."""
    h = hashlib.sha1(pw.encode()).hexdigest().upper()
    try:
        req = urllib.request.Request("https://api.pwnedpasswords.com/range/" + h[:5], headers={"User-Agent": "Sentowl", "Add-Padding": "true"})
        with urllib.request.urlopen(req, timeout=4) as r:
            return any(l.split(":")[0] == h[5:] and l.strip().split(":")[1] != "0" for l in r.read(200_000).decode().splitlines())
    except (OSError, ValueError, IndexError):
        return False  # a broken lookup mustn't stop someone signing up


def weak(pw, email=""):
    if len(pw) < 12:
        return "Use at least 12 characters. Three random words works well."
    if len(pw) > 200:
        return "That's too long. Use up to 200 characters."
    if len(set(pw)) < 5 or email.split("@")[0].lower() in pw.lower() and len(email.split("@")[0]) > 3:
        return "That password is too easy to guess."
    if leaked(pw):
        return "That password has been in a data leak. Pick a different one."
    return ""


def totp(secret, step):
    h = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    i = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[i:i + 4])[0] & 0x7FFFFFFF) % 1_000_000)


class Accounts:
    def __init__(self, config, clock=time.time):
        self.config, self.clock = config, clock
        os.makedirs(config.data, mode=0o700, exist_ok=True)
        self.db = sqlite3.connect(os.path.join(config.data, "accounts.db"), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock, self.db:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.executescript(TABLES)
        self.box = Fernet(base64.urlsafe_b64encode(hashlib.sha256(b"sentowl keys:" + config.secret.encode()).digest()))

    def q(self, sql, *args):
        with self.lock, self.db:
            return self.db.execute(sql, args).fetchall()

    def one(self, sql, *args):
        rows = self.q(sql, *args)
        return dict(rows[0]) if rows else None

    def now(self):
        return int(self.clock())

    def seal(self, text):
        return self.box.encrypt(text.encode()).decode()

    def unseal(self, text):
        try:
            return self.box.decrypt(text.encode()).decode()
        except InvalidToken:
            return ""

    # ---- limits ----------------------------------------------------------
    def allow(self, what, most, seconds):
        """Counts one try. Returns False once there have been too many."""
        with self.lock:
            if self.one("SELECT COUNT(*) n FROM hits WHERE what=? AND at>?", what, self.now() - seconds)["n"] >= most:
                return False
            self.q("INSERT INTO hits VALUES(?,?)", what, self.now())
            return True

    # ---- people ----------------------------------------------------------
    def user(self, id):
        return self.one("SELECT * FROM users WHERE id=?", id)

    def by_email(self, email):
        return self.one("SELECT * FROM users WHERE email=?", email)

    @staticmethod
    def clean_email(text):
        text = text.strip()
        return text if len(text) < 200 and re.match(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}$", text) else ""

    def sign_up(self, email, pw):
        """Returns the user's id, or None if the address already has a working account."""
        saved = hash_password(pw)
        with self.lock:
            old = self.by_email(email)
            if old and old["verified"]:
                return None
            if old:  # never confirmed, so whoever holds the inbox gets to start again
                self.q("UPDATE users SET pw=? WHERE id=?", saved, old["id"])
                self.q("DELETE FROM links WHERE user=?", old["id"])
                self.q("DELETE FROM sessions WHERE user=?", old["id"])
                return old["id"]
            id = secrets.token_hex(12)
            ends = dt.datetime.fromtimestamp(self.now() + self.config.trial * DAY, dt.timezone.utc).isoformat(timespec="seconds")
            self.q("INSERT INTO users(id,email,pw,created,plan,trial_ends) VALUES(?,?,?,?,?,?)", id, email, saved,
                   dt.datetime.fromtimestamp(self.now(), dt.timezone.utc).isoformat(timespec="seconds"), "trial" if self.config.paid else "free", ends)
            return id

    def log_in(self, email, pw):
        user = self.by_email(email)
        good = check_password(pw, user["pw"] if user else DUMMY)  # takes as long either way, so it can't be used to find accounts
        return user if user and good and user["verified"] else None

    def set_password(self, id, pw):
        self.q("UPDATE users SET pw=? WHERE id=?", hash_password(pw), id)
        self.q("DELETE FROM sessions WHERE user=?", id)
        self.q("DELETE FROM links WHERE user=?", id)

    def can_use(self, user):
        """Is this account allowed to run checks right now?"""
        if not self.config.paid or user["plan"] in ("free", "active"):
            return True
        return user["plan"] == "trial" and dt.datetime.fromisoformat(user["trial_ends"]).timestamp() > self.now()

    def delete(self, id):
        for t in ("sessions", "links", "agents", "outbox"):
            self.q("DELETE FROM %s WHERE user=?" % t, id)  # sentowl:ignore (fixed list of names)
        self.q("DELETE FROM users WHERE id=?", id)

    # ---- links in emails ---------------------------------------------------
    def link(self, user, kind, seconds):
        token = secrets.token_urlsafe(32)
        self.q("DELETE FROM links WHERE user=? AND kind=?", user, kind)
        self.q("INSERT INTO links VALUES(?,?,?,?)", digest(token), user, kind, self.now() + seconds)
        return token

    def use_link(self, token, kind, keep=False):
        with self.lock:
            row = self.one("SELECT * FROM links WHERE hash=? AND kind=? AND expires>?", digest(token), kind, self.now())
            if row and not keep:
                self.q("DELETE FROM links WHERE hash=?", row["hash"])
            return row["user"] if row else None

    # ---- sessions ----------------------------------------------------------
    def open_session(self, user, full=True):
        token = secrets.token_urlsafe(32)
        self.q("INSERT INTO sessions VALUES(?,?,?,?,?)", digest(token), user, secrets.token_urlsafe(24), self.now() + (14 * DAY if full else 600), int(full))
        return token

    def session(self, token):
        return self.one("SELECT * FROM sessions WHERE hash=? AND expires>?", digest(token), self.now()) if token else None

    def close_session(self, token):
        self.q("DELETE FROM sessions WHERE hash=?", digest(token or ""))

    # ---- second login step ---------------------------------------------------
    def start_totp(self, id):
        secret = base64.b32encode(secrets.token_bytes(20)).decode()
        self.q("UPDATE users SET totp=?, totp_on=0 WHERE id=? AND totp_on=0", self.seal(secret), id)
        return secret

    def check_code(self, id, code):
        """Accepts a code from the app once, or a recovery code once."""
        code = re.sub(r"[\s-]", "", code).lower()
        with self.lock:
            user = self.user(id)
            secret = self.unseal(user["totp"])
            step = self.now() // 30
            for s in (step, step - 1, step + 1):
                if secret and s > user["totp_used"] and hmac.compare_digest(totp(secret, s), code):
                    self.q("UPDATE users SET totp_used=? WHERE id=?", s, id)
                    return True
            left = json.loads(user["recovery"])
            if user["totp_on"] and digest(code) in left:
                left.remove(digest(code))
                self.q("UPDATE users SET recovery=? WHERE id=?", json.dumps(left), id)
                return True
        return False

    def turn_on_totp(self, id):
        codes = [secrets.token_hex(5) for _ in range(8)]
        self.q("UPDATE users SET totp_on=1, recovery=? WHERE id=?", json.dumps([digest(c) for c in codes]), id)
        return codes

    def turn_off_totp(self, id):
        self.q("UPDATE users SET totp='', totp_on=0, totp_used=0, recovery='[]' WHERE id=?", id)

    # ---- connected computers ---------------------------------------------------
    def connect_agent(self, user, host):
        token = secrets.token_urlsafe(32)
        self.q("INSERT INTO agents VALUES(?,?,?,?,0)", digest(token), user, host, self.now())
        return token

    def agent(self, token):
        row = self.one("SELECT * FROM agents WHERE hash=?", digest(token))
        if row:
            self.q("UPDATE agents SET seen=?, quiet=0 WHERE hash=?", self.now(), row["hash"])
        return row

    # ---- tidying -----------------------------------------------------------
    def tidy(self):
        now = self.now()
        self.q("DELETE FROM sessions WHERE expires<?", now)
        self.q("DELETE FROM links WHERE expires<?", now)
        self.q("DELETE FROM hits WHERE at<?", now - DAY)
        self.q("DELETE FROM outbox WHERE (sent>0 AND sent<?) OR tries>=10", now - 30 * DAY)
        self.q("DELETE FROM hooks WHERE at<?", now - 30 * DAY)
        old = dt.datetime.fromtimestamp(now - 7 * DAY, dt.timezone.utc).isoformat(timespec="seconds")
        self.q("DELETE FROM users WHERE verified=0 AND created<?", old)
