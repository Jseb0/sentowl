"""One customer's guard desk: what happened, what's blocked, what needs a decision, and every order given."""
import functools
import ipaddress
import json
import threading

from sentowl.guard import DAY, HOUR, KINDS, MINUTE, Guard, tidy

TABLES = """
CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY, host TEXT, kind TEXT, ip TEXT, detail TEXT, sure INT, first INT, last INT, times INT DEFAULT 1,
  state TEXT DEFAULT 'seen', judge TEXT DEFAULT '', judged INT DEFAULT 0, mailed INT DEFAULT 0);
CREATE INDEX IF NOT EXISTS incidents_last ON incidents(last);
CREATE TABLE IF NOT EXISTS moves(id INTEGER PRIMARY KEY, incident INT, host TEXT, what TEXT, ip TEXT, seconds INT, at INT, until INT, who TEXT, state TEXT, note TEXT DEFAULT '', ref TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS guard(name TEXT PRIMARY KEY, value TEXT);
"""
DRILL = "drill"


def one_at_a_time(fn):
    @functools.wraps(fn)
    def wrap(self, *a, **k):
        with self.lock:
            return fn(self, *a, **k)
    return wrap


def zone_of(host):
    return host[3:].split("/")[0] if host.startswith("cf:") else ""


class Desk:
    """host is 'computer:NAME' for a server, 'cf:ZONE/NAME' for a website behind Cloudflare, or 'drill'."""

    def __init__(self, owl, clock, mail=None, cloudflare=None):
        self.owl, self.clock, self.mail, self.cloudflare = owl, clock, mail, cloudflare  # cloudflare: gives a client, or None
        self.lock = threading.RLock()
        with owl.lock, owl.db:
            owl.db.executescript(TABLES)
        self.q = owl.q

    def now(self):
        return int(self.clock())

    def get(self, name, default):
        rows = self.q("SELECT value FROM guard WHERE name=?", name)
        return json.loads(rows[0]["value"]) if rows else default

    def set(self, name, value):
        self.q("INSERT OR REPLACE INTO guard VALUES(?,?)", name, json.dumps(value))

    @property
    def mode(self):
        return self.get("mode", "watch")

    def rules(self):
        """A copy of the guard's own safety rules, with the owner's never-block list."""
        g = Guard(None)
        g.trust = set(self.get("trust", []))
        return g

    # ---- news coming in -----------------------------------------------------
    @one_at_a_time
    def take(self, host, events):
        """Files events from a server or from Cloudflare. They may come from a hacked computer, so only known shapes are kept."""
        for e in events[:100] if isinstance(events, list) else []:
            if not isinstance(e, dict) or e.get("kind") not in KINDS:
                continue
            kind, ip = e["kind"], str(e.get("ip") or "")
            try:
                ip = str(ipaddress.ip_address(ip)) if ip else ""
            except ValueError:
                continue
            if KINDS[kind][4] in ("block", "ask") and not ip:
                continue
            detail, sure, did, now = tidy(e.get("detail", ""), 300), int(e.get("sure") is not False), str(e.get("did") or ""), self.now()
            old = self.q("SELECT * FROM incidents WHERE host=? AND kind=? AND ip=? AND last>? ORDER BY id DESC LIMIT 1", host, kind, ip, now - DAY)
            if old and (ip or old[0]["detail"] == detail):
                id, fresh = old[0]["id"], bool(sure and not old[0]["sure"])
                self.q("UPDATE incidents SET last=?, times=times+1, detail=?, sure=MAX(sure,?) WHERE id=?", now, detail, sure, id)
            else:
                self.q("INSERT INTO incidents(host,kind,ip,detail,sure,first,last) VALUES(?,?,?,?,?,?,?)", host, kind, ip, detail, sure, now, now)
                id, fresh = self.q("SELECT MAX(id) n FROM incidents")[0]["n"], True
            self.react(id, did, fresh)
        self.q("DELETE FROM incidents WHERE id NOT IN (SELECT id FROM incidents ORDER BY id DESC LIMIT 2000)")
        self.q("DELETE FROM moves WHERE id NOT IN (SELECT id FROM moves ORDER BY id DESC LIMIT 4000)")

    def react(self, id, did, fresh):
        i = self.q("SELECT * FROM incidents WHERE id=?", id)[0]
        level, title, why, todo, may = KINDS[i["kind"]]
        if did.startswith("blocked ") and did[8:].isdigit():
            self.move(i, "block", int(did[8:]), "rules", "done")
        elif did == "paused":
            self.q("UPDATE incidents SET state='stopped' WHERE id=?", id)
        elif did:
            self.q("UPDATE incidents SET state='asked', judge=? WHERE id=? AND state='seen'", "Not blocked: " + tidy(did.replace("not blocked, because ", ""), 150) + ".", id)
        elif may == "block" and i["sure"] and self.blocked(i):
            self.q("UPDATE incidents SET state='stopped' WHERE id=?", id)
        elif may == "block" and i["sure"] and self.mode == "stop" and zone_of(i["host"]):
            self.try_block(i, "rules")
        elif may == "shield" and self.mode == "stop" and self.zones():
            self.shield(i, "rules")
        elif may in ("ask", "shield") and i["state"] == "seen":
            self.q("UPDATE incidents SET state='asked' WHERE id=?", id)
        i = self.q("SELECT * FROM incidents WHERE id=?", id)[0]
        if level == "urgent" and i["sure"] and fresh and not i["mailed"] and self.mail and i["host"] != DRILL:
            self.q("UPDATE incidents SET mailed=1 WHERE id=?", id)
            done = {"stopped": "Sentowl paused it." if i["kind"] == "miner" else "Sentowl has blocked them." if i["ip"] else "Cloudflare's attack mode is on for an hour.", "asked": "Sentowl needs your decision."}.get(i["state"], "Sentowl hasn't blocked anything." if may else "")
            self.mail(self.name(i["host"]), title, " ".join(x for x in (i["detail"], why, done, todo) if x))

    # ---- stopping ------------------------------------------------------------
    def zones(self):
        return [z for z in self.get("zones", []) if isinstance(z, list)]

    def blocked(self, i):
        return bool(self.q("SELECT id FROM moves WHERE host=? AND what='block' AND ip=? AND state IN ('wanted','done') AND until>?", i["host"], i["ip"], self.now()))

    def try_block(self, i, who, seconds=0):
        """Returns an explanation if the address mustn't be blocked."""
        why = "" if i["host"] == DRILL else self.rules().may_block(i["ip"])
        if why:
            self.q("UPDATE incidents SET state='seen', judge=? WHERE id=?", "Not blocked: %s." % why, i["id"])
            return "Sentowl won't block that address, because %s." % why
        if who != "you" and self.blocked(i):
            self.q("UPDATE incidents SET state='stopped' WHERE id=?", i["id"])
            return ""  # already blocked, so leave its time alone
        if not seconds:
            before = self.q("SELECT COUNT(*) n FROM moves WHERE ip=? AND what='block'", i["ip"])[0]["n"]
            seconds = Guard.LENGTHS[min(before, 2)]
        self.move(i, "block", seconds, who, "wanted")
        return ""

    def move(self, i, what, seconds, who, state):
        """Writes down one order. Cloudflare ones are carried out now, and servers collect theirs within 15 seconds."""
        now = self.now()
        live = self.q("SELECT id FROM moves WHERE host=? AND what=? AND ip=? AND state IN ('wanted','done') AND until>?", i["host"], what, i["ip"], now)
        if live:
            self.q("UPDATE moves SET until=MAX(until,?) WHERE id=?", now + seconds, live[0]["id"])
            self.q("UPDATE incidents SET state='stopped' WHERE id=?", i["id"])
            return
        self.q("INSERT INTO moves(incident,host,what,ip,seconds,at,until,who,state) VALUES(?,?,?,?,?,?,?,?,?)", i["id"], i["host"], what, i["ip"], seconds, now, now + seconds, who,
               "done" if i["host"] == DRILL else state)
        self.q("UPDATE incidents SET state='stopped' WHERE id=?", i["id"])
        m = self.q("SELECT * FROM moves ORDER BY id DESC LIMIT 1")[0]
        if state == "wanted" and zone_of(i["host"]):
            self.carry_out(m)

    def carry_out(self, m):
        zone, c = zone_of(m["host"]), self.cloudflare and self.cloudflare()
        try:
            if not c:
                raise ValueError("Cloudflare isn't connected any more.")
            if m["what"] == "block":
                ref = c.block(zone, m["ip"], "Sentowl: temporary block %d" % m["id"])
            else:
                ref = c.level(zone)
                if ref != "under_attack":
                    c.set_level(zone, "under_attack")
            self.q("UPDATE moves SET state='done', ref=? WHERE id=?", ref, m["id"])
        except (ValueError, KeyError, TypeError) as e:
            self.q("UPDATE moves SET state='failed', note=? WHERE id=?", tidy(e, 200), m["id"])
            self.q("UPDATE incidents SET state='asked', judge=? WHERE id=?", "It couldn't be stopped: " + tidy(e, 200), m["incident"])

    def shield(self, i, who):
        """Turns on Cloudflare's attack mode for an hour. Visitors see a short check first."""
        zones = [z for z in self.zones() if "cf:" + z[0] + "/" + z[1] == i["host"]] or (self.zones() if not zone_of(i["host"]) else [])
        for id, name in zones:
            self.move(dict(i, host="cf:%s/%s" % (id, name), ip=""), "shield", HOUR, who, "wanted")
        return "" if zones else "Connect Cloudflare first. That's what stops a flood from many addresses."

    def undo(self, m, who="you"):
        """Takes one block down."""
        if m["state"] not in ("wanted", "done"):
            return
        zone, state, note = zone_of(m["host"]), "undone", ""
        if zone and m["state"] == "done":
            c = self.cloudflare and self.cloudflare()
            try:
                if not c:
                    raise ValueError("Cloudflare isn't connected any more, so take it down in Cloudflare.")
                if m["what"] == "block":
                    c.unblock(zone, m["ref"])
                elif m["ref"] != "under_attack" and c.level(zone) == "under_attack":  # leave it if someone changed it since
                    c.set_level(zone, m["ref"] or "medium")
            except ValueError as e:
                state, note = "done", "Still on: " + tidy(e, 200)
        elif m["host"].startswith("computer:") and m["state"] == "done":
            state = "undoing"
        self.q("UPDATE moves SET state=?, note=?, until=? WHERE id=?", state, note or ("Undone by " + who), self.now() + (5 * MINUTE if note else 0), m["id"])

    def stop_everything(self):
        """The big red button: back to only watching, and every block comes down."""
        self.set("mode", "watch")
        for m in self.q("SELECT * FROM moves WHERE state IN ('wanted','done')"):
            self.undo(m)
        for h in {s["host"] for s in self.q("SELECT host FROM sites WHERE host LIKE 'computer:%'")}:
            self.q("INSERT INTO moves(incident,host,what,ip,seconds,at,until,who,state) VALUES(0,?,'clear','',0,?,0,'you','wanted')", h, self.now())

    @one_at_a_time
    def tick(self):
        """Ends blocks whose time is up. Servers do their own, even if they can't reach us."""
        now = self.now()
        for m in self.q("SELECT * FROM moves WHERE state IN ('wanted','done') AND until>0 AND until<=?", now):
            if zone_of(m["host"]):
                self.undo(m, "the timer")
            else:
                self.q("UPDATE moves SET state='over' WHERE id=?", m["id"])

    # ---- servers collecting orders ----------------------------------------------
    @one_at_a_time
    def answer(self, host, done):
        """What a server should do now. Only ever a mode, a never-block list, and blocks to add or remove."""
        for d in done[:300] if isinstance(done, list) else []:
            if not isinstance(d, dict) or not isinstance(d.get("id"), int):
                continue
            rows = self.q("SELECT * FROM moves WHERE id=? AND host=?", d["id"], host)
            did = str(d.get("did"))
            if rows and rows[0]["state"] == "undoing" and did == "unblocked":
                self.q("UPDATE moves SET state='undone' WHERE id=?", d["id"])
            elif rows and rows[0]["state"] == "wanted":
                good = did.startswith("blocked") or did == "unblocked"
                self.q("UPDATE moves SET state=?, note=? WHERE id=?", "done" if good and rows[0]["what"] == "block" else "over" if good else "failed", "" if good else tidy(did, 200), d["id"])
                if not good and rows[0]["incident"]:
                    self.q("UPDATE incidents SET state='asked', judge=? WHERE id=?", tidy(did, 200).capitalize() + ".", rows[0]["incident"])
        orders = []
        for m in self.q("SELECT * FROM moves WHERE host=? AND state IN ('wanted','undoing') ORDER BY id LIMIT 100", host):
            orders.append({"id": m["id"], "do": "unblock_all" if m["what"] == "clear" else "unblock" if m["state"] == "undoing" else "block", "ip": m["ip"],
                           "seconds": max(60, m["until"] - self.now()) if m["state"] == "wanted" else 0})
        return {"mode": self.mode, "trust": self.get("trust", []), "orders": orders}

    # ---- the owner's buttons ------------------------------------------------------
    @one_at_a_time
    def judge(self, brain, allow):
        """Shows the unclear ones to the AI. It can only add a block, and only where the rules would allow one too."""
        now = self.now()
        rows = [i for i in self.q("SELECT * FROM incidents WHERE sure=0 AND judged=0 AND state='seen' AND last>? AND host!=? ORDER BY id LIMIT 20", now - HOUR, DRILL)
                if KINDS[i["kind"]][4] == "block"]
        if not rows or not allow():
            return
        facts = []
        for i in rows:
            other = self.q("SELECT DISTINCT kind FROM incidents WHERE ip=? AND id!=?", i["ip"], i["id"])
            facts.append(dict(what=KINDS[i["kind"]][1], evidence=i["detail"], seen=i["times"], minutes=round((i["last"] - i["first"]) / 60),
                              same_address_also=[KINDS[o["kind"]][1] for o in other][:5]))
        said = brain.judge(facts)
        for n, i in enumerate(rows):
            answer, why = said.get(n, ("", ""))
            if not answer:
                continue  # it'll be asked again next time, until the hour is up
            self.q("UPDATE incidents SET judged=1, judge=?, sure=? WHERE id=?", "AI: " + tidy(why, 250), int(answer == "block"), i["id"])
            if answer == "block" and self.mode == "stop":
                self.try_block(i, "AI")

    @one_at_a_time
    def act(self, what, data):
        """Returns an explanation if something can't be done."""
        if what == "mode":
            if data.get("mode") not in ("watch", "stop"):
                return "Pick one of the listed modes."
            self.set("mode", data["mode"])
        elif what == "stop_everything":
            self.stop_everything()
        elif what == "ai":
            self.set("ai", data.get("on") is True)
        elif what == "trust":
            return self.trust(str(data.get("ip", "")).strip(), data.get("on") is True)
        elif what in ("block", "ignore", "shield"):
            rows = self.q("SELECT * FROM incidents WHERE id=?", data.get("id") if isinstance(data.get("id"), int) else 0)
            if not rows:
                return "That isn't on the list any more."
            if what == "ignore":
                self.q("UPDATE incidents SET state='ignored' WHERE id=?", rows[0]["id"])
            elif what == "shield":
                return self.shield(rows[0], "you")
            elif rows[0]["ip"]:
                return self.try_block(rows[0], "you", DAY)
        elif what == "undo":
            rows = self.q("SELECT * FROM moves WHERE id=?", data.get("id") if isinstance(data.get("id"), int) else 0)
            if not rows:
                return "That isn't on the list any more."
            self.undo(rows[0])
        elif what == "drill":
            self.drill()
        else:
            return "Pick one of the listed actions."
        return ""

    def trust(self, text, on):
        try:
            n = ipaddress.ip_network(text, strict=False)
        except ValueError:
            return "Type an internet address, like 203.0.113.7."
        if on and n.num_addresses > (65536 if n.version == 4 else 2 ** 80):
            return "That's too many addresses at once."
        have = set(self.get("trust", []))
        have = have | {str(n)} if on else have - {str(n)}
        if len(have) > 200:
            return "You can keep up to 200 addresses on this list."
        self.set("trust", sorted(have))
        if on:
            for m in self.q("SELECT * FROM moves WHERE what='block' AND state IN ('wanted','done')"):
                if self.rules().may_block(m["ip"]):
                    self.undo(m)
        return ""

    def drill(self):
        """A pretend attack through the real detector. Nothing real is touched or blocked."""
        from sentowl.guard import Detector
        now, d, ev = self.now(), Detector(), []
        self.q("DELETE FROM moves WHERE host=?", DRILL)
        self.q("DELETE FROM incidents WHERE host=?", DRILL)
        for i in range(9):
            ev += d.feed("ssh", "Jan  1 03:12:%02d shop sshd[%d]: Failed password for invalid user %s from 203.0.113.4 port 4%03d ssh2" % (i, 900 + i, ("admin", "test", "oracle")[i % 3], i), now)
        for p in ("/.env", "/.git/HEAD", "/phpmyadmin/", "/backup.sql", "/wp-config.php.bak"):
            ev += d.feed("web", '203.0.113.77 - - [01/Jan/2027:03:13:00 +0000] "GET %s HTTP/1.1" 404 150 "-" "curl"' % p, now)
        ev += d.feed("web", '203.0.113.77 - - [01/Jan/2027:03:13:09 +0000] "GET /old/backup.sql HTTP/1.1" 200 90210 "-" "curl"', now)
        for i in range(6):
            ev += d.feed("ssh", "Jan  1 03:20:%02d shop sshd[%d]: Failed password for sam from 203.0.113.150 port 5%03d ssh2" % (i, 950 + i, i), now)
        ev += d.feed("ssh", "Jan  1 03:20:09 shop sshd[960]: Accepted password for sam from 203.0.113.150 port 5009 ssh2", now)
        stop = self.mode == "stop"
        for e in ev:
            e["did"] = "blocked 3600" if stop and e["sure"] and KINDS[e["kind"]][4] == "block" else ""
        self.take(DRILL, ev)

    # ---- the screen ------------------------------------------------------------
    def name(self, host):
        return "Drill" if host == DRILL else host.split("/", 1)[1] if zone_of(host) else host[9:]

    def view(self):
        now = self.now()

        def show(i):
            level, title, why, todo, may = KINDS[i["kind"]]
            return dict(id=i["id"], where=self.name(i["host"]), drill=i["host"] == DRILL, level=level, title=title, why=why, todo=todo, may=may, ip=i["ip"], detail=i["detail"], sure=bool(i["sure"]),
                        last=i["last"], times=i["times"], state=i["state"], judge=i["judge"], now=i["ip"] != "" and self.blocked(i))
        rows = [show(i) for i in self.q("SELECT * FROM incidents WHERE last>? ORDER BY last DESC, id DESC LIMIT 200", now - 7 * DAY)]
        moves = [dict(id=m["id"], where=self.name(m["host"]), drill=m["host"] == DRILL, what=m["what"], ip=m["ip"], until=m["until"], who=m["who"], state=m["state"], note=m["note"])
                 for m in self.q("SELECT * FROM moves WHERE what!='clear' AND (state IN ('wanted','undoing') OR (state='done' AND until>?)) ORDER BY id DESC LIMIT 200", now)]
        return dict(mode=self.mode, ai=self.get("ai", False), trust=[t.replace("/32", "").replace("/128", "") for t in self.get("trust", [])], ask=[r for r in rows if r["state"] == "asked"],
                    log=[r for r in rows if r["state"] != "asked" and r["sure"]][:60], maybe=sum(not r["sure"] for r in rows), blocked=moves,
                    seen=[r["last"] for r in self.q("SELECT last FROM incidents WHERE last>? AND sure AND host!=? ORDER BY last", now - 7 * DAY, DRILL)],
                    week=self.q("SELECT COUNT(*) n FROM moves WHERE what IN ('block','shield') AND host!=? AND at>? AND state!='failed'", DRILL, now - 7 * DAY)[0]["n"],
                    zones=[z[1] for z in self.zones()], cloudflare=self.get("cf_trouble", ""))
