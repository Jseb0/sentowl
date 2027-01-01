"""Run with:  python3 -m unittest discover -s tests_hosted   (needs: pip install -r hosted/requirements.txt)"""
import hashlib
import hmac
import json
import os
import re
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from hosted import accounts as acc  # noqa: E402
from hosted.app import build_agent, create_app  # noqa: E402
from hosted.config import Config  # noqa: E402
from sentowl import catalog, github, watch  # noqa: E402
from sentowl.practice import HOST as SHOP, PracticeNet, Shop  # noqa: E402

URL = "https://owl.example"
PW = "correct-horse-battery"
REAL_LEAKED = acc.leaked


class Base(unittest.TestCase):
    extra = {}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        env = dict(TEST_MODE="yes", PUBLIC_URL=URL, SECRET_KEY="k" * 40, DATA_DIR=self.tmp.name, SIGNUPS="open", CONTACT_EMAIL="me@owl.example", **self.extra)
        for p in (mock.patch.object(acc, "leaked", lambda pw: pw == "password-in-a-leak"),):
            p.start()
            self.addCleanup(p.stop)
        self.app = create_app(Config(env), start=False)
        self.acc, self.fleet = self.app.sentowl["accounts"], self.app.sentowl["fleet"]
        self.time = time.time()
        self.acc.clock = lambda: self.time

    def tearDown(self):
        self.fleet.pool.shutdown(wait=True)
        for o in self.fleet.owls.values():
            o.close()
        self.acc.db.close()
        self.tmp.cleanup()

    def client(self):
        return self.app.test_client()

    def post(self, c, path, data=None, origin=URL, **kw):
        h = dict(kw.pop("headers", {}))
        if origin:
            h["Origin"] = origin
        return c.post(path, data=data, base_url=URL, headers=h, **kw)

    def get(self, c, path, **kw):
        return c.get(path, base_url=URL, **kw)

    def mails(self, to=None):
        return [dict(m) for m in self.acc.q("SELECT * FROM outbox ORDER BY id") if to in (None, m["address"])]

    def token(self, kind, to):
        return re.findall(r"/%s/([\w-]+)" % kind, self.mails(to)[-1]["body"])[0]

    def join(self, email="ann@shop.example", pw=PW):
        c = self.client()
        self.assertEqual(self.post(c, "/signup", dict(email=email, password=pw, agree="yes")).status_code, 200)
        self.assertEqual(self.post(c, "/verify/" + self.token("verify", email)).status_code, 200)
        self.assertEqual(self.post(c, "/login", dict(email=email, password=pw)).status_code, 303)
        return c

    def key(self, c):
        return re.search(r'name="key" content="([^"]+)"', self.get(c, "/app").text).group(1)

    def api(self, c, what, data=None, key=None):
        h = {"X-Sentowl": self.key(c) if key is None else key}
        if data is None:
            return c.get("/api/" + what, base_url=URL, headers=h)
        return self.post(c, "/api/" + what, headers=h, json=data)

    def id(self, email="ann@shop.example"):
        return self.acc.by_email(email)["id"]


class SigningIn(Base):
    def test_sign_up_to_app(self):
        c = self.join()
        self.assertEqual(self.get(c, "/app").status_code, 200)
        s = self.api(c, "state").json
        self.assertTrue(s["hosted"])
        self.assertEqual(len(self.api(c, "risks").json), 510)

    def test_email_must_be_confirmed_first(self):
        c = self.client()
        self.post(c, "/signup", dict(email="a@b.example", password=PW, agree="yes"))
        self.assertEqual(self.post(c, "/login", dict(email="a@b.example", password=PW)).status_code, 401)
        t = self.token("verify", "a@b.example")
        self.assertEqual(self.get(c, "/verify/" + t).status_code, 200)  # a scanner opening the link doesn't use it up
        self.assertEqual(self.post(c, "/verify/" + t).status_code, 200)
        self.assertEqual(self.post(c, "/verify/" + t).status_code, 400)  # works once

    def test_bad_passwords(self):
        c = self.client()
        for pw in ("short", "aaaaaaaaaaaaaa", "password-in-a-leak", "annabelle-1234"):
            self.assertEqual(self.post(c, "/signup", dict(email="annabelle@b.example", password=pw, agree="yes")).status_code, 400, pw)
        self.assertEqual(self.mails(), [])

    def test_strangers_cannot_find_out_who_has_an_account(self):
        self.join()
        c = self.client()
        pages = [self.post(c, "/signup", dict(email=e, password=PW, agree="yes")).data for e in ("ann@shop.example", "new@shop.example")]
        self.assertEqual(*pages)
        pages = [self.post(c, "/forgot", dict(email=e)).data for e in ("ann@shop.example", "nobody@shop.example")]
        self.assertEqual(*pages)
        pages = [self.post(c, "/login", dict(email=e, password="wrong-wrong-wrong")).data.replace(e.encode(), b"") for e in ("ann@shop.example", "nobody@shop.example")]
        self.assertEqual(*pages)
        self.assertIn("already have an account", self.mails("ann@shop.example")[-2]["subject"])

    def test_password_guessing_is_stopped(self):
        self.join()
        c = self.client()
        got = [self.post(c, "/login", dict(email="ann@shop.example", password="guess%d-guess" % i)).status_code for i in range(10)]
        self.assertEqual((got[0], got[-1]), (401, 429))
        self.assertEqual(self.post(c, "/login", dict(email="ann@shop.example", password=PW)).status_code, 429)
        self.time += 1000
        self.assertEqual(self.post(c, "/login", dict(email="ann@shop.example", password=PW)).status_code, 303)

    def test_reset(self):
        c, other = self.join(), self.client()
        self.post(other, "/forgot", dict(email="ann@shop.example"))
        t, new = self.token("reset", "ann@shop.example"), "brand-new-password"
        self.assertEqual(self.post(other, "/reset/" + t, dict(password="short")).status_code, 400)
        self.assertEqual(self.post(other, "/reset/" + t, dict(password=new)).status_code, 200)
        self.assertEqual(self.post(other, "/reset/" + t, dict(password=new)).status_code, 400)
        self.assertEqual(self.get(c, "/app").status_code, 302)  # signed out everywhere
        self.assertEqual(self.post(other, "/login", dict(email="ann@shop.example", password=new)).status_code, 303)
        self.post(other, "/forgot", dict(email="ann@shop.example"))
        t = self.token("reset", "ann@shop.example")
        self.time += 3700
        self.assertEqual(self.get(other, "/reset/" + t).status_code, 400)

    def turn_on(self, c):
        csrf = re.search(r'name="csrf" value="([^"]+)"', self.get(c, "/settings").text).group(1)
        r = self.post(c, "/settings/totp-start", dict(csrf=csrf, password=PW))
        secret = re.search(r"<code>([A-Z2-7 ]+)</code>", r.text).group(1).replace(" ", "")
        r = self.post(c, "/settings/totp-on", dict(csrf=csrf, code=acc.totp(secret, int(self.time) // 30)))
        return secret, re.findall(r"<code>([0-9a-f]{10})</code>", r.text), csrf

    def test_second_step(self):
        c = self.join()
        secret, codes, csrf = self.turn_on(c)
        self.assertEqual(len(codes), 8)
        d = self.client()
        self.assertEqual(self.post(d, "/login", dict(email="ann@shop.example", password=PW)).location, "/login/code")
        self.assertEqual(self.get(d, "/app").status_code, 302)  # halfway isn't in
        self.assertEqual(self.get(d, "/settings").status_code, 302)
        now = acc.totp(secret, int(self.time) // 30)
        self.assertEqual(self.post(d, "/login/code", dict(code=now)).status_code, 401)  # already used once to turn it on
        self.time += 60
        self.assertEqual(self.post(d, "/login/code", dict(code=acc.totp(secret, int(self.time) // 30))).status_code, 303)
        self.assertEqual(self.get(d, "/app").status_code, 200)
        for want in (303, 401):  # a recovery code works once
            e = self.client()
            self.post(e, "/login", dict(email="ann@shop.example", password=PW))
            self.assertEqual(self.post(e, "/login/code", dict(code=codes[0])).status_code, want)
        r = self.post(c, "/settings/totp-off", dict(csrf=csrf, password=PW, code="000000"))
        self.assertEqual(r.status_code, 400)
        self.assertNotIn(secret, json.dumps([dict(x) for x in self.acc.q("SELECT * FROM users")]))  # stored encrypted

    def test_code_guessing_is_stopped(self):
        c = self.join()
        self.turn_on(c)
        d = self.client()
        self.post(d, "/login", dict(email="ann@shop.example", password=PW))
        got = [self.post(d, "/login/code", dict(code="%06d" % i)).status_code for i in range(10)]
        self.assertEqual(got[-1], 429)

    def test_known_answer_for_codes(self):
        self.assertEqual(acc.totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59 // 30), "287082")  # from the official standard, RFC 6238

    def test_log_out(self):
        c = self.join()
        cookie = c.get_cookie("__Host-sentowl", domain="owl.example").value
        self.post(c, "/logout")
        d = self.client()
        d.set_cookie("__Host-sentowl", cookie, domain="owl.example", secure=True)
        self.assertEqual(self.get(d, "/app").status_code, 302)


class Attacks(Base):
    def test_other_websites_cannot_send_orders(self):
        c = self.join()
        key = self.key(c)
        for origin in (None, "https://evil.example", "null", "http://owl.example"):
            self.assertEqual(self.post(c, "/logout", origin=origin).status_code, 403, origin)
            self.assertEqual(c.post("/api/add", json={}, base_url=URL, headers={"X-Sentowl": key, **({"Origin": origin} if origin else {})}).status_code, 403)
        self.assertEqual(self.api(c, "state", key="wrong").status_code, 403)
        self.assertEqual(self.get(c, "/app").status_code, 200)

    def test_wrong_host(self):
        self.assertEqual(self.client().get("/login", base_url="https://evil.example").status_code, 400)

    def test_nothing_is_open_without_logging_in(self):
        c = self.client()
        for p in ("/app", "/settings", "/settings/export"):
            self.assertEqual(self.get(c, p).status_code, 302, p)
        for p in ("state", "risks"):
            self.assertEqual(self.get(c, "/api/" + p).status_code, 403)
        for p in ("/api/add", "/billing/start", "/settings/delete"):
            self.assertIn(self.post(c, p, json={}).status_code, (302, 403, 404), p)
        for p in ("/../accounts.db", "/accounts.db", "/index.html", "/pages/base.html", "/static/app.js"):
            self.assertEqual(self.get(c, p).status_code, 404, p)

    def test_customers_cannot_see_each_other(self):
        ann, bob = self.join(), self.join("bob@shop.example")
        owl = self.fleet.owl(self.id())
        owl.add("ann-secret.example")
        owl.answer("Ransomware", "not_sorted")
        for what in ("state", "risks"):
            self.assertNotIn("ann-secret", self.api(bob, what).text)
        self.assertEqual({r["state"] for r in self.api(bob, "risks").json}, {"unknown"})
        for what in ("scan", "remove", "prove", "watch"):
            self.assertEqual(self.api(bob, what, {"host": "ann-secret.example"}).status_code, 404, what)
        self.assertNotIn("ann-secret", self.get(bob, "/settings/export").text)
        self.assertIn("ann-secret", self.get(ann, "/settings/export").text)
        self.assertEqual(self.api(bob, "state", key=self.key(ann)).status_code, 403)

    def test_nobody_can_read_the_servers_own_files(self):
        c = self.join()
        for what, data in (("add_code", {"folder": "/etc"}), ("add_computer", {})):
            self.assertEqual(self.api(c, what, data).status_code, 404)
        owl = self.fleet.owl(self.id())
        for host in ("code:/etc", "computer"):
            owl.add(host)  # even if one got in somehow
            with self.assertRaises(ValueError):
                owl.check(host, True)
        for bad in ("127.0.0.1", "localhost", "169.254.169.254", "http://[::1]", "router.local"):
            self.assertEqual(self.api(c, "add", {"address": bad, "permission": True}).status_code, 400, bad)

    def test_watching_needs_proof(self):
        c = self.join()
        self.fleet.owl(self.id()).add("someone-else.example")
        self.assertEqual(self.api(c, "watch", {"host": "someone-else.example", "on": True}).status_code, 400)

    def test_big_changes_need_the_password_again(self):
        c = self.join()
        csrf = re.search(r'name="csrf" value="([^"]+)"', self.get(c, "/settings").text).group(1)
        for what in ("password", "delete", "totp-start"):
            self.assertEqual(self.post(c, "/settings/" + what, dict(csrf=csrf, password="wrong-wrong-wrong", new="another-good-one")).status_code, 400, what)
            self.assertEqual(self.post(c, "/settings/" + what, dict(csrf="x", password=PW)).status_code, 403, what)
        self.assertIsNotNone(self.acc.by_email("ann@shop.example"))

    def test_limits(self):
        c, key = self.join(), None
        key = self.key(c)
        for i in range(10):
            self.fleet.owl(self.id()).add("s%d.example" % i)
        self.assertIn("up to 10", self.api(c, "add", {"address": "x.example.com", "permission": True}, key).json["error"])
        codes = {self.api(c, "scan", {"host": "nope"}, key).status_code for _ in range(61)}
        self.assertIn(429, codes)
        self.assertEqual(self.post(c, "/api/answer", json={"flaw": "x" * 500_000}, headers={"X-Sentowl": key}).status_code, 413)

    def test_page_protections(self):
        r = self.get(self.client(), "/login")
        self.assertIn("default-src 'none'", r.headers["Content-Security-Policy"])
        self.assertNotIn("unsafe", r.headers["Content-Security-Policy"])
        for h in ("Strict-Transport-Security", "X-Frame-Options", "Referrer-Policy"):
            self.assertIn(h, r.headers)
        self.assertEqual(r.headers["Referrer-Policy"], "same-origin")  # browsers hide Origin with "no-referrer", which would block every form
        c = self.join()
        r = self.post(c, "/login", dict(email="ann@shop.example", password=PW))
        r = self.post(self.client(), "/login", dict(email="ann@shop.example", password=PW))
        for word in ("Secure", "HttpOnly", "SameSite=Lax", "__Host-"):
            self.assertIn(word, r.headers["Set-Cookie"])

    def test_typed_text_is_never_run(self):
        r = self.post(self.client(), "/login", dict(email='"><script>alert(1)</script>', password="x"))
        self.assertNotIn("<script>alert", r.text)

    def test_nothing_secret_is_stored_in_the_open(self):
        c = self.join()
        cookie = c.get_cookie("__Host-sentowl", domain="owl.example").value
        key = "github_pat_" + "z" * 40
        with mock.patch.object(github.GitHub, "get", lambda *a, **k: (200, {"login": "me"})), mock.patch.object(watch.Owl, "start_scan", lambda *a: None):
            self.assertEqual(self.api(c, "add_github", {"key": key}).status_code, 200)
        self.assertEqual(self.fleet.owl(self.id()).vault.load(), key)
        self.acc.q("PRAGMA wal_checkpoint(TRUNCATE)")
        blob = b""
        for base, _, files in os.walk(self.tmp.name):
            for f in files:
                with open(os.path.join(base, f), "rb") as h:
                    blob += h.read()
        for secret in (PW, cookie, key):
            self.assertNotIn(secret.encode(), blob)
        self.assertNotIn(key, self.api(c, "state").text + self.get(c, "/settings/export").text)
        self.api(c, "remove", {"host": "github"})
        self.assertEqual(self.fleet.owl(self.id()).vault.load(), "")


class Computers(Base):
    def setUp(self):
        super().setUp()
        self.c = self.join()

    def connect(self, name="Mac"):
        code = self.api(self.c, "connect_code", {}).json["code"]
        return code, self.client().post("/agent/connect", json=dict(code=code, name=name), base_url=URL)

    def report(self, token, **data):
        return self.client().post("/agent/report", json=data, base_url=URL, headers={"Authorization": "Bearer " + token})

    def test_connect_and_report(self):
        code, r = self.connect()
        token = r.json["token"]
        self.assertEqual(self.client().post("/agent/connect", json=dict(code=code), base_url=URL).status_code, 400)  # works once
        f = dict(id="encryption", status="problem", title="Not encrypted", risk="High", flaws=["Devices not encrypted"], fix="Turn it on")
        self.assertEqual(self.report(token, findings=[f], state={"admins": ["ann"]}).status_code, 200)
        self.assertEqual({r["flaw"] for r in self.api(self.c, "risks").json if r["state"] == "problem"}, {"Devices not encrypted"})
        self.assertEqual(self.mails()[-1]["subject"], "A computer was connected")
        self.report(token, findings=[f], state={"admins": ["ann", "eve"]})
        self.assertEqual(self.mails()[-1]["subject"], "Mac: A new admin account appeared")
        self.assertEqual(self.connect()[1].status_code, 200)
        self.assertEqual([s["label"] for s in self.api(self.c, "state").json["sites"]], ["Mac", "Mac 2"])

    def test_removing_it_cuts_it_off(self):
        token = self.connect()[1].json["token"]
        self.api(self.c, "remove", {"host": "computer:Mac"})
        self.assertEqual(self.report(token, findings=[]).status_code, 401)
        self.assertEqual(self.report("rubbish", findings=[]).status_code, 401)

    def test_a_hacked_computer_cannot_do_harm(self):
        token = self.connect("../../<script>x")[1].json["token"]
        bad = [dict(id="../x", status="ok"), dict(id="a", status="great"), "text", None, 7,
               dict(id="b", status="problem", title="T" * 9999 + "\u202e\x00", flaws=["Made up", "Ransomware"] * 9, risk="Huge", extra="x")] + [dict(id="c%d" % i, status="ok", flaws=[]) for i in range(500)]
        self.assertEqual(self.report(token, findings=bad, state={"admins": [1, {"a": 1}], "releases": {"x": "y"}, "ns": ["evil"], "jobs": "no"}).status_code, 200)
        s = self.api(self.c, "state").json["sites"][0]
        ids = [f["id"] for f in s["report"]["findings"]]
        self.assertEqual(ids[0], "b")
        self.assertLessEqual(len(ids), 80)
        f = s["report"]["findings"][0]
        self.assertEqual((len(f["title"]), f["risk"], set(f["flaws"])), (160, "", {"Ransomware"}))
        self.assertEqual(set(s["report"]["state"]), {"admins", "known"})
        self.assertNotIn("<", s["host"])
        for data in ([], "x", {"findings": [{"id": "a", "status": "ok", "flaws": [{}, [1]]}]}, {"findings": {"a": 1}}, {"findings": [], "state": [1]}):
            r = self.client().post("/agent/report", json=data, base_url=URL, headers={"Authorization": "Bearer " + token})
            self.assertIn(r.status_code, (200, 400), data)

    def test_going_quiet_raises_one_alert(self):
        self.connect()
        self.time += 3 * 86400 + 60
        self.fleet.round()
        self.fleet.round()
        self.assertEqual(len([m for m in self.mails() if "hasn't heard" in m["subject"]]), 1)

    def test_the_program_holds_only_what_it_needs(self):
        import io
        import zipfile
        names = zipfile.ZipFile(io.BytesIO(build_agent())).namelist()
        self.assertEqual({n.split("/")[-1] for n in names if not n.endswith("/")}, {"__main__.py", "__init__.py", "agent.py", "catalog.py", "checks.py", "computer.py", "guard.py", "net.py", "risks.csv"})


class AroundTheClock(Base):
    def owl(self):
        self.join()
        owl = self.fleet.owl(self.id())
        owl.add("shop.example")
        owl.q("UPDATE sites SET proven=1, watching=1, next=''")
        self.shop = Shop()
        self.shop.set_all(False)

        def check(host, proven):
            n = PracticeNet(self.shop)
            from sentowl import checks
            return checks.run(SHOP, n, True)
        owl.check = check
        owl._look_for_proof = lambda host: (True, True, "")
        return owl

    def wait(self):
        for _ in range(100):
            if not self.fleet.waiting:
                return
            time.sleep(0.05)

    def test_it_finds_an_attack_by_itself_and_emails(self):
        owl = self.owl()
        self.fleet.round()
        self.wait()
        before = len(self.mails())
        self.fleet.round()  # not due again yet
        self.wait()
        self.assertEqual(len(owl.q("SELECT * FROM reports")), 1)
        self.shop.set("new_script", True)
        owl.q("UPDATE sites SET next=''")
        self.fleet.round()
        self.wait()
        new = self.mails()[before:]
        self.assertEqual([m["subject"] for m in new], ["shop.example: New outside code appeared on your website"])
        self.assertEqual(new[0]["address"], "ann@shop.example")

    def test_couldnt_check_does_not_cause_repeat_alerts(self):
        owl = self.owl()
        self.shop.set("weak_cookie", True)
        self.fleet.round()
        self.wait()
        real = owl.check

        def blip(host, proven):
            r = real(host, proven)
            for f in r["findings"]:
                if f["id"] == "cookies":
                    f.update(status="unknown", risk="")
            return r
        for check in (blip, real, blip, real):
            owl.check = check
            owl.scan("shop.example")
        self.assertEqual(owl.q("SELECT * FROM alerts"), [])
        self.shop.set("weak_cookie", False)
        owl.scan("shop.example")
        self.assertEqual([a["level"] for a in owl.q("SELECT * FROM alerts")], ["good"])

    def test_email_choices_are_respected(self):
        self.join()
        self.acc.q("UPDATE users SET mail_urgent=0")
        n = len(self.mails())
        self.fleet.alert(self.id(), "x", [("urgent", "a", "b")])
        self.assertEqual(len(self.mails()), n)
        self.acc.q("UPDATE users SET mail_urgent=1")
        self.fleet.alert(self.id(), "x\r\nBcc: evil@x.example", [("urgent", "a", "b"), ("note", "c", "")])
        self.assertNotIn("\n", self.mails()[-1]["subject"])

    def test_weekly_summary(self):
        self.owl()
        self.fleet.round()
        self.time += 8 * 86400
        self.fleet.round()
        self.assertEqual(len([m for m in self.mails() if m["subject"].startswith("Your week")]), 1)

    def test_emails_are_sent_and_retried(self):
        sent = []

        class Post:
            broken = True

            def __init__(self, *a, **k): pass
            def starttls(self, context): assert context.check_hostname
            def login(self, *a): pass
            def quit(self): pass

            def send_message(self, m):
                if Post.broken:
                    raise OSError
                sent.append(m)
        self.app.sentowl["config"].test = False
        self.app.sentowl["config"].mail_from = "owl@owl.example"
        self.fleet.mail("a@b.example", "Hi", "Body")
        with mock.patch("smtplib.SMTP", Post):
            self.fleet.post()
            Post.broken = False
            self.fleet.post()  # too soon to try again
            self.assertEqual(sent, [])
            self.time += 200
            self.fleet.post()
            self.fleet.post()
        self.assertEqual([m["To"] for m in sent], ["a@b.example"])

    def test_backups_and_deleting_everything(self):
        self.owl()
        id = self.id()
        self.fleet.round()
        self.wait()
        self.time += 86400
        self.fleet.round()
        root = os.path.join(self.tmp.name, "backups")
        self.assertEqual(len(os.listdir(root)), 2)
        import sqlite3
        b = sqlite3.connect(os.path.join(root, sorted(os.listdir(root))[-1], id, "sentowl.db"))
        self.assertEqual(b.execute("SELECT COUNT(*) FROM reports").fetchone()[0], 1)
        b.close()
        c = self.client()
        self.post(c, "/login", dict(email="ann@shop.example", password=PW))
        csrf = re.search(r'name="csrf" value="([^"]+)"', self.get(c, "/settings").text).group(1)
        self.assertEqual(self.post(c, "/settings/delete", dict(csrf=csrf, password=PW)).status_code, 200)
        self.assertEqual([p for p, _, _ in os.walk(self.tmp.name) if id in p], [])
        self.assertEqual(self.acc.q("SELECT * FROM users"), [])

    def test_health(self):
        self.assertTrue(self.fleet.healthy())
        self.fleet.beat -= 400
        self.assertFalse(self.fleet.healthy())


class Paying(Base):
    extra = dict(STRIPE_KEY="sk_test_x", STRIPE_PRICE="price_x", STRIPE_WEBHOOK_SECRET="whsec_x", PRICE_TEXT="£10 a month", TRIAL_DAYS="14")

    def event(self, kind, thing, id="evt_1", secret="whsec_x", at=None):
        body = json.dumps(dict(id=id, type=kind, data=dict(object=thing))).encode()
        at = str(int(at or time.time()))
        sig = hmac.new(secret.encode(), at.encode() + b"." + body, hashlib.sha256).hexdigest()
        return self.client().post("/stripe", data=body, base_url=URL, headers={"Stripe-Signature": "t=%s,v1=%s" % (at, sig)}).status_code

    def test_trial_pay_cancel(self):
        c = self.join()
        id = self.id()
        self.assertEqual(self.api(c, "practice/start", {}).status_code, 200)
        self.time += 15 * 86400 - 3600
        self.post(c, "/login", dict(email="ann@shop.example", password=PW))
        self.assertEqual(self.api(c, "practice/start", {}).status_code, 402)
        self.assertTrue(self.api(c, "state").json["paused"])
        done = dict(mode="subscription", client_reference_id=id, customer="cus_1", subscription="sub_1")
        self.assertEqual(self.event("checkout.session.completed", done, secret="wrong"), 400)
        self.assertEqual(self.event("checkout.session.completed", done, at=time.time() - 4000), 400)  # an old message played back
        self.assertEqual(self.acc.user(id)["plan"], "trial")
        self.assertEqual(self.event("checkout.session.completed", done), 200)
        self.assertEqual(self.api(c, "practice/start", {}).status_code, 200)
        self.assertEqual(self.event("customer.subscription.deleted", dict(id="sub_1", customer="cus_1"), "evt_2"), 200)
        self.assertEqual(self.api(c, "practice/start", {}).status_code, 402)
        self.assertEqual(self.event("checkout.session.completed", done), 200)  # the same message twice changes nothing
        self.assertEqual(self.acc.user(id)["plan"], "ended")

    def test_starting_a_payment(self):
        c, asked = self.join(), []
        b = self.app.sentowl["billing"]
        b.ask = lambda method, path, **d: asked.append((method, path, d)) or {"url": "https://checkout.stripe.com/x"}
        csrf = re.search(r'name="csrf" value="([^"]+)"', self.get(c, "/settings").text).group(1)
        r = self.post(c, "/billing/start", dict(csrf=csrf))
        self.assertEqual((r.status_code, r.location), (303, "https://checkout.stripe.com/x"))
        self.assertEqual(asked[0][2]["client_reference_id"], self.id())


class Starting(unittest.TestCase):
    def test_it_refuses_unsafe_settings(self):
        good = dict(PUBLIC_URL=URL, SECRET_KEY="k" * 40, SIGNUPS="invite", INVITE_CODE="owls-only-1", SMTP_HOST="m", MAIL_FROM="a@b.example", CONTACT_EMAIL="a@b.example")
        Config(good)
        for bad in (dict(PUBLIC_URL="http://x"), dict(SECRET_KEY="short"), dict(SECRET_KEY="change-me" * 9), dict(INVITE_CODE=""), dict(SMTP_HOST=""),
                    dict(SIGNUPS="open"), dict(STRIPE_KEY="x"), dict(SIGNUPS="maybe")):
            with self.assertRaises(SystemExit, msg=bad):
                Config(dict(good, **bad))

    def test_invites(self):
        with tempfile.TemporaryDirectory() as t:
            app = create_app(Config(dict(TEST_MODE="yes", PUBLIC_URL=URL, SECRET_KEY="k" * 40, DATA_DIR=t, INVITE_CODE="owls-only-1")), start=False)
            with mock.patch.object(acc, "leaked", lambda pw: False):
                for code, want in (("nope", 400), ("", 400), ("owls-only-1", 200)):
                    r = app.test_client().post("/signup", data=dict(email="a@b.example", password=PW, agree="yes", invite=code), base_url=URL, headers={"Origin": URL})
                    self.assertEqual(r.status_code, want)
            app.sentowl["accounts"].db.close()

    def test_leaked_password_lookup(self):
        h = hashlib.sha1(b"hello").hexdigest().upper()

        class Answer:
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def read(self, n): return ("%s:12\r\n%s:0\r\n" % (h[5:], "A" * 35)).encode()
        asked = []
        with mock.patch("urllib.request.urlopen", lambda r, timeout: asked.append(r.full_url) or Answer()):
            self.assertTrue(REAL_LEAKED("hello"))
            self.assertFalse(REAL_LEAKED("something else"))
        self.assertTrue(all(len(u.split("/")[-1]) == 5 for u in asked))


if __name__ == "__main__":
    unittest.main()
