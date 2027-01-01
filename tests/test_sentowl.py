"""Run with:  python3 -m unittest discover -s tests"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentowl import catalog, checks, code, computer, github, practice, setup, watch  # noqa: E402
from sentowl.checks import finding  # noqa: E402
from sentowl.app import make_server  # noqa: E402
from sentowl.vault import Vault  # noqa: E402
from sentowl.net import BadAddress, CertProblem, Net, NetError, Reply, clean_address, main_domain  # noqa: E402

HOST = practice.HOST


def problems(r):
    return {f["id"] for f in r["findings"] if f["status"] == "problem"}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.owl = watch.Owl(self.tmp.name, notify=False)
        self.shop = self.owl.shop

    def tearDown(self):
        self.owl.db.close()
        self.tmp.cleanup()


class PracticeShop(Base):
    def setUp(self):
        super().setUp()
        self.shop.set_all(False)
        self.owl.add(HOST)

    def test_safe_site_has_no_false_alarms(self):
        r = self.owl.scan(HOST)
        self.assertEqual(problems(r), set())
        self.assertEqual([f for f in r["findings"] if f["status"] == "unknown"], [])
        self.owl.scan(HOST)
        self.assertEqual(self.owl.q("SELECT * FROM alerts"), [])

    def test_every_starting_weakness_is_found(self):
        expect = dict(no_dmarc="email_fakes", no_headers="headers", weak_cookie="cookies", old_jquery="old_parts",
                      version_leak="leaks", cert_soon="cert_end")
        for name, id in expect.items():
            with self.subTest(name):
                self.shop.set_all(False)
                self.shop.set(name, True)
                self.assertEqual(problems(self.owl.scan(HOST)), {id})

    def test_all_ten_attacks_raise_an_urgent_alert_and_clear(self):
        caught = []
        for name in practice.ATTACKS:
            self.shop.set_all(False)
            self.owl.scan(HOST)
            self.owl.q("DELETE FROM alerts")
            self.shop.set(name, True)
            self.owl.scan(HOST)
            urgent = [a["text"] for a in self.owl.q("SELECT * FROM alerts WHERE level='urgent'")]
            if urgent:
                caught.append(name)
            self.owl.q("DELETE FROM alerts")
            self.owl.scan(HOST)  # still broken: no repeat alert
            self.assertEqual(self.owl.q("SELECT * FROM alerts"), [], name)
        self.assertEqual(caught, list(practice.ATTACKS))

    def test_fixes_are_reported(self):
        for name in ("db_open", "backup_left", "offline", "defaced"):
            with self.subTest(name):
                self.shop.set(name, True)
                self.owl.scan(HOST)
                self.owl.q("DELETE FROM alerts")
                self.shop.set_all(False)
                self.owl.scan(HOST)
                self.assertTrue(self.owl.q("SELECT * FROM alerts WHERE level='good'"))
                self.assertFalse(self.owl.q("SELECT * FROM alerts WHERE level='urgent'"))

    def test_deeper_checks_stay_locked_without_proof(self):
        for n in ("db_open", "backup_left", "admin_open", "debug_on"):
            self.shop.set(n, True)
        r = checks.run(HOST, self.owl.net(HOST), proven=False)
        self.assertEqual(problems(r), set())
        self.assertEqual(len(r["locked"]), 5)

    def test_proof_survives_an_outage_but_not_removal(self):
        site = "real-site.example"
        self.owl.add(site)
        token = self.owl.site(site)["token"]
        mode = {"now": "file"}

        class N(practice.PracticeNet):
            def _one(self, url, h, limit, verify):
                if mode["now"] == "down":
                    raise NetError("down")
                if url.endswith("/.well-known/sentowl.txt") and mode["now"] == "file":
                    return Reply(url, 200, [], token.encode() + b"\n")
                return Reply(url, 404, [], b"no")
        self.owl.net = lambda host: N(self.shop)
        self.assertIs(self.owl.prove(site), True)
        for now, proven in (("file", 1), ("down", 1), ("gone", 0)):
            mode["now"] = now
            self.owl.scan(site)
            self.assertEqual(self.owl.site(site)["proven"], proven, now)
        self.assertIsInstance(self.owl.prove(site), str)

    def test_your_own_wifi_dropping_is_not_an_attack(self):
        self.owl.scan(HOST)
        real = self.owl.net

        def no_wifi(host):
            n = real(host)
            n.online = lambda: False
            return n
        self.owl.net = no_wifi
        self.shop.set("offline", True)
        self.assertIsNone(self.owl.scan(HOST))
        self.assertEqual(self.owl.q("SELECT * FROM alerts"), [])
        self.assertIn(HOST, self.owl.offline)
        self.owl.net = real
        self.owl.scan(HOST)
        self.assertEqual([a["text"] for a in self.owl.q("SELECT * FROM alerts")], ["Your site stopped loading"])
        self.assertEqual(self.owl.offline, set())

    def test_file_contents_are_never_kept(self):
        self.shop.set("backup_left", True)
        self.assertNotIn("customers", json.dumps(self.owl.scan(HOST)))

    def test_patrol_scans_by_itself(self):
        self.owl.scan(HOST)
        self.owl.watch(HOST, True)
        self.owl.q("UPDATE sites SET next=''")
        self.shop.set("db_open", True)
        t = threading.Thread(target=self.owl.patrol, daemon=True)
        t.start()
        for _ in range(60):
            if self.owl.q("SELECT * FROM alerts WHERE level='urgent'"):
                break
            threading.Event().wait(0.1)
        self.owl.stop.set()
        t.join(3)
        self.assertTrue(self.owl.q("SELECT * FROM alerts WHERE level='urgent'"))


class Fake(practice.PracticeNet):
    """Lets a test change one answer at a time."""
    def __init__(self, shop, **over):
        super().__init__(shop)
        self.over = over

    def dns(self, name, kind, skip_checks=False):
        got = self.over.get((name, kind)) if (name, kind) in self.over else self.over.get("%s %s" % (name, kind))
        return dict(status=0, signed=True, answers=got) if got is not None else super().dns(name, kind, skip_checks)


class Rules(Base):
    def setUp(self):
        super().setUp()
        self.shop.set_all(False)

    def one(self, fn, net, **state):
        s = checks.Scan(HOST, net, True)
        s.home = net.fetch("https://%s/" % HOST)
        s.state.update(state)
        return fn(s)

    def test_email_rules(self):
        D = "_dmarc." + HOST
        cases = [
            (["v=spf1 -all"], ["v=DMARC1; p=reject"], "ok", ""),
            (["v=spf1 ~all"], ["v=DMARC1;p=quarantine"], "ok", ""),
            (["v=spf1 redirect=_spf.x.example"], ["v=DMARC1; p=reject"], "ok", ""),
            (["v=spf1 ~all"], ["v=DMARC1; p=none; sp=reject"], "problem", "Medium"),
            (["v=spf1 +all"], ["v=DMARC1; p=reject"], "problem", "High"),
            (["v=spf1 all"], ["v=DMARC1; p=reject"], "problem", "High"),
            (["v=spf1 ?all"], ["v=DMARC1; p=reject"], "problem", "High"),
            (["v=spf1 -all", "v=spf1 ~all"], ["v=DMARC1; p=reject"], "problem", "High"),
            ([], [], "problem", "High"),
            (["google-site-verification=x"], ["v=DMARC1; p=reject"], "problem", "High"),
        ]
        for spf, dmarc, status, risk in cases:
            net = Fake(self.shop, **{HOST + " TXT": spf, D + " TXT": dmarc})
            f = self.one(checks.email_fakes, net)
            self.assertEqual((f["status"], f["risk"]), (status, risk), (spf, dmarc, f["found"]))

    def test_domain_that_never_sends_email(self):
        net = Fake(self.shop, **{HOST + " MX": ["0 ."], HOST + " TXT": [], "_dmarc." + HOST + " TXT": []})
        f = self.one(checks.email_fakes, net)
        self.assertEqual(f["title"], "Criminals could send email from this domain")
        self.assertEqual(self.one(checks.mta_sts, net)["status"], "ok")

    def test_forgotten_address(self):
        net = Fake(self.shop, **{"old.%s CNAME" % HOST: ["gone.host.example."]})
        f = self.one(checks.dangling, net, names=[HOST, "old." + HOST, "www." + HOST])
        self.assertEqual(f["status"], "problem")
        self.assertIn("old." + HOST, f["found"])

    def test_registration(self):
        import datetime as dt
        for days, risk in ((5, "Critical"), (20, "High"), (50, "Medium"), (200, "")):
            net = Fake(self.shop)
            end = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days, hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
            net.registration = lambda d, e=end: {"events": [{"eventAction": "expiration", "eventDate": e}], "status": []}
            got = self.one(checks.registration, net)
            self.assertEqual(got[0]["risk"], risk)
            self.assertEqual(got[1]["status"], "problem")

    def test_soft_404_is_not_a_leak(self):
        net = Fake(self.shop)
        page = b"<html><title>Shop</title>A=1 CREATE an account</html>"
        net._one = lambda url, h, limit, v: Reply(url, 200, [("Content-Type", "text/html")], page)
        self.assertEqual(self.one(checks.private_files, net)["status"], "ok")
        self.assertEqual(self.one(checks.admin_pages, net)["status"], "ok")
        self.assertEqual(self.one(checks.debug, net)["status"], "ok")

    def test_private_file_kinds(self):
        samples = {"/.env": b"APP_KEY=x\nDB_PASSWORD=y", "/.git/HEAD": b"ref: refs/heads/main\n",
                   "/backup.zip": b"PK\x03\x04aaa", "/wp-config.php.bak": b"<?php define('DB_PASSWORD','x');",
                   "/.htpasswd": b"bob:$apr1$abc$def"}
        net = Fake(self.shop)
        net._one = lambda url, h, limit, v: Reply(url, 200, [], samples[url.split(HOST)[1]]) \
            if url.split(HOST)[1] in samples else Reply(url, 404, [], b"no")
        s = checks.Scan(HOST, net, True)
        found = checks.private_files(s)["found"]
        for p in samples:
            self.assertIn(p + " (", found)

    def test_cors(self):
        net = Fake(self.shop)
        for creds, want in (("true", "problem"), ("", "ok")):
            net._one = lambda url, h, limit, v, c=creds: Reply(url, 200, [
                ("Access-Control-Allow-Origin", h.get("Origin", "")), ("Access-Control-Allow-Credentials", c)], b"")
            self.assertEqual(self.one(checks.cors, net)["status"], want)

    def test_bad_certificate(self):
        net, real = Fake(self.shop), practice.PracticeNet._one

        def one(url, h, limit, verify):
            if verify and url.startswith("https"):
                raise CertProblem("certificate has expired")
            return real(net, url, h, limit, verify)
        net._one = one
        r = checks.run(HOST, net, True)
        self.assertIn("https", problems(r))
        self.assertFalse(r["down"])

    def test_broken_or_unreachable_checks_never_look_fine(self):
        net = Fake(self.shop)

        def boom(*a, **k):
            raise NetError("busy")
        net.certificates, net.registration, net.accepts_old_tls = boom, boom, lambda h: 1 / 0
        r = {f["id"]: f["status"] for f in checks.run(HOST, net, True)["findings"]}
        for id in ("cert_log", "registration", "old_tls", "dangling"):
            self.assertEqual(r[id], "unknown", id)

    def test_blip_is_not_reported_as_a_change(self):
        """If a record can't be read once, that isn't an attack, and it isn't forgotten either."""
        self.owl.add(HOST)
        self.owl.scan(HOST)
        real = self.owl.net

        def flaky(host):
            n = real(host)
            n.certificates = lambda d: (_ for _ in ()).throw(NetError("busy"))
            return n
        self.owl.net = flaky
        self.owl.scan(HOST)
        self.owl.net = real
        self.assertEqual(self.owl.q("SELECT * FROM alerts"), [])
        self.shop.set("fake_cert", True)
        self.owl.scan(HOST)
        self.assertTrue(self.owl.q("SELECT * FROM alerts WHERE text LIKE 'A new company%'"))

    def test_every_check_names_a_real_risk(self):
        for c in checks.CHECKS:
            self.assertTrue(c["flaws"], c["name"])


class LiveFaults(Base):
    """Faults found on the first real website. None of them may come back."""
    def setUp(self):
        super().setUp()
        self.shop.set_all(False)

    def scan(self, **over):
        net = Fake(self.shop, **{k: v for k, v in over.items() if " " in k})
        if "logs" in over:
            net.certificates = lambda d: over["logs"]
        return {f["id"]: f for f in checks.run(HOST, net, True)["findings"]}

    def test_empty_certificate_logs_are_not_a_pass(self):
        got = self.scan(logs=[])
        self.assertEqual(got["cert_log"]["status"], "unknown")
        self.assertEqual(got["dangling"]["status"], "unknown")

    def test_empty_logs_do_not_cause_a_false_alarm_later(self):
        self.owl.add(HOST)
        real = self.owl.net

        def empty(host):
            n = real(host)
            n.certificates = lambda d: []
            return n
        self.owl.net = empty
        self.owl.scan(HOST)
        self.owl.net = real
        self.owl.scan(HOST)
        self.assertEqual(self.owl.q("SELECT * FROM alerts"), [])

    def test_endings_that_always_use_https(self):
        for host, status, hsts in (("synite.app", "look", False), ("synite.com", "problem", True)):
            net = Fake(self.shop)
            net._one = lambda url, h, limit, v: Reply(url, 200, [], b"<title>x</title>")
            s = checks.Scan(host, net)
            s.home = net.fetch("https://%s/" % host)
            self.assertEqual(checks.https(s)["status"], status)
            self.assertEqual("Strict-Transport-Security" in checks.headers(s)[0]["found"], hsts)

    def test_email_advice_fits_what_is_missing(self):
        D = "_dmarc." + HOST + " TXT"
        self.assertIn("already have SPF", self.scan(**{HOST + " TXT": ["v=spf1 ~all"], D: []})["email_fakes"]["fix"])
        self.assertNotIn("already have SPF", self.scan(**{HOST + " TXT": [], D: []})["email_fakes"]["fix"])


class WholeBusiness(Base):
    def states(self):
        return {r["flaw"]: r for r in self.owl.risks()}

    def test_all_510_risks_are_live(self):
        rows = self.owl.risks()
        self.assertEqual(len(rows), 510)
        self.assertEqual({r["state"] for r in rows}, {"unknown"})  # nothing counts as safe until it's checked
        for r in rows:
            self.assertTrue(r["wrong"] and r["safe"] and r["next"] and r["patrol"] in catalog.PATROLS, r["flaw"])

    def test_every_check_points_at_a_real_risk(self):
        for c in checks.CHECKS + code.CHECKS + computer.CHECKS + github.CHECKS:
            self.assertTrue(c["flaws"] and set(c["flaws"]) <= set(catalog.RISKS), c["name"])

    def test_readme_and_roadmap_tell_the_truth(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        n = len(catalog.automatic())
        for name in ("README.md", "docs/ROADMAP.md"):
            with open(os.path.join(root, name), encoding="utf-8") as f:
                self.assertIn("%d of the 510" % n, f.read(), name)

    def test_every_link_in_the_docs_works(self):
        import glob
        import re
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for page in glob.glob(os.path.join(root, "*.md")) + glob.glob(os.path.join(root, "docs", "*.md")):
            with open(page, encoding="utf-8") as f:
                for link in re.findall(r"\]\(([^)#\s]+)", f.read()):
                    if not link.startswith(("http", "mailto:")):
                        self.assertTrue(os.path.exists(os.path.join(os.path.dirname(page), link)), "%s links to %s" % (os.path.basename(page), link))

    def test_answers_count_and_run_out(self):
        f = "No second login step (MFA)"
        for answer, state in (("sorted", "fine"), ("not_sorted", "problem"), ("na", "na"), ("unsure", "unknown"), ("", "unknown")):
            self.owl.answer(f, answer)
            self.assertEqual(self.states()[f]["state"], state)
        self.owl.q("INSERT OR REPLACE INTO answers VALUES(?,?,?)", f, "sorted", "2020-01-01T00:00:00+00:00")
        self.assertEqual((self.states()[f]["state"], self.states()[f]["old"]), ("unknown", True))

    def test_nobody_can_tick_away_a_problem_sentowl_sees(self):
        f = "Leaked API keys"
        bad = {"findings": [finding("keys", "Code", "problem", "Keys in code", flaws=[f])]}
        got = {r["flaw"]: r for r in catalog.status([("x", bad)], {f: ("sorted", watch.stamp())})}
        self.assertEqual((got[f]["state"], got[f]["by"]), ("problem", "sentowl"))

    def test_a_quick_look_is_not_proof(self):
        f = "Injection (such as SQL)"
        good = {"findings": [finding("injection", "Website", "ok", "None spotted", flaws=[f])]}
        self.assertEqual({r["flaw"]: r["state"] for r in catalog.status([("x", good)], {})}[f], "unknown")
        self.assertEqual({r["flaw"]: r["state"] for r in catalog.status([("x", good)], {f: ("sorted", watch.stamp())})}[f], "fine")

    def test_practice_shop_never_counts(self):
        self.owl.add(HOST)
        self.owl.scan(HOST)
        self.assertEqual({r["state"] for r in self.owl.risks()}, {"unknown"})

    def test_switching_a_patrol_off_and_on(self):
        self.shop.set("db_open", True)
        self.owl.add(HOST)
        self.owl.set_patrol("Servers", False)
        self.assertNotIn("Database", json.dumps(self.owl.scan(HOST)["findings"]))
        self.owl.set_patrol("Servers", True)
        self.assertIn("db", json.dumps(self.owl.scan(HOST)["findings"]))
        self.assertEqual(self.owl.q("SELECT * FROM alerts"), [])  # you switched it on, nobody attacked


class Code(Base):
    def setUp(self):
        super().setUp()
        self.dir = tempfile.TemporaryDirectory()
        self.net = Net()
        self.net.known_holes = lambda used: {}
        self.net.package_exists = lambda kind, name: True

    def tearDown(self):
        self.dir.cleanup()
        super().tearDown()

    def write(self, name, text):
        path = os.path.join(self.dir.name, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def scan(self):
        return {f["id"]: f for f in code.run("code", self.dir.name, self.net)["findings"]}

    def git(self, *a):
        subprocess.run(["git", "-C", self.dir.name, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"] + list(a),
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    AWS = "AKIA" + "ABCDEFGHIJKLMNOP"

    def test_finds_keys_but_never_shows_them(self):
        samples = {"a.py": self.AWS, "b.js": "ghp_" + "a1" * 18, "c.env": "sk_live_" + "a1" * 12, "d.txt": "sk-ant-" + "a1" * 20,
                   "e.pem": "-----BEGIN RSA PRIVATE " + "KEY-----\nabc", "f.yml": "postgres://" + "bob:Hunter2xyz@db1.site.com/x"}
        for n, k in samples.items():
            self.write(n, "x = '%s'\n" % k if n.endswith((".py", ".js")) else k + "\n")
        r = self.scan()
        self.assertEqual(r["keys"]["status"], "problem")
        p = code.Project(self.dir.name, self.net)
        for n in samples:
            self.assertTrue(list(code.find_keys(p.text[n])), n)
        for k in samples.values():
            self.assertNotIn(k, json.dumps(r))

    def test_safe_code_has_no_false_alarms(self):
        self.write("app.py", "import yaml, os\nkey = os.environ['KEY']\nyaml.safe_load(x)\nyaml.load(x, Loader=yaml.SafeLoader)\n"
                             "db.execute('select * from t where id=?', (i,))\nurl = 'postgres://user:password@localhost/db'\nDEBUG = False\n")
        self.write("page.js", "el.textContent = name;\nel.innerHTML = '';\ndb.query('select 1', [a]);\n")
        self.assertEqual({k for k, f in self.scan().items() if f["status"] in ("problem", "look")}, set())

    def test_common_mistakes(self):
        self.write("a.py", 'db.execute(f"select {x}")\npickle.loads(data)\nDEBUG = True\njwt.decode(t, options={"verify_signature": False})\n'
                           '@csrf_exempt\nrender_template_string(page)\nsafe = 1 # \u202e x\n')
        self.write("b.js", "el.innerHTML = name;\n")
        self.write("C.java", 'st.executeQuery("select * from t where id=" + id);\n')
        self.write("docker-compose.yml", "services:\n  a:\n    privileged: true\n")
        r = self.scan()
        for id in ("injection", "loading", "debug_code", "tokens", "csrf", "templates", "invisible", "xss", "setup"):
            self.assertIn(r[id]["status"], ("problem", "look"), id)
        self.assertIn("C.java", r["injection"]["found"])

    def test_empty_folder_is_never_called_safe(self):
        self.write("notes.txt", "hello")
        self.assertEqual(self.scan()["injection"]["status"], "unknown")

    def test_deleted_keys_and_ignored_files(self):
        self.write("a.py", "k = '%s'\n" % self.AWS)
        self.write(".gitignore", ".env\n")
        self.write(".env", self.AWS)
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-qm", "one")
        self.assertEqual(self.scan()["history"]["status"], "ok")  # still there now, so it's reported once, as a live key
        self.write("a.py", "k = None\n")
        self.git("commit", "-qam", "two")
        r = self.scan()
        self.assertEqual((r["keys"]["status"], r["history"]["status"]), ("ok", "problem"))
        self.assertEqual(r["authors"]["status"], "look")

    def test_a_trap_in_the_project_does_not_run(self):
        self.write("a.py", "x = 1\n")
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-qm", "one")
        mark = os.path.join(self.dir.name, "ran")
        for k in ("core.fsmonitor", "diff.external", "core.pager", "gpg.program"):
            self.git("config", k, "touch " + mark)
        self.scan()
        self.assertFalse(os.path.exists(mark))

    def test_packages(self):
        self.write("requirements.txt", "reqeusts==2.0\nflask\nDjango==3.0 # old\n-r other.txt\n")
        self.write("package-lock.json", json.dumps({"packages": {"": {}, "node_modules/lodash": {"version": "4.17.0"},
                                                                 "node_modules/a/node_modules/@b/c": {"version": "1.0.0"}}}))
        self.assertEqual(code.packages(code.Project(self.dir.name, self.net)),
                         [("PyPI", "django", "3.0"), ("PyPI", "flask", ""), ("PyPI", "reqeusts", "2.0"), ("npm", "@b/c", "1.0.0"), ("npm", "lodash", "4.17.0")])
        self.net.known_holes = lambda used: {("npm", "lodash", "4.17.0"): ["GHSA-1"], ("npm", "@b/c", "1.0.0"): ["MAL-1"]}
        r = self.scan()
        self.assertEqual((r["holes"]["status"], r["hacked"]["status"], r["package_names"]["status"]), ("problem", "problem", "look"))
        self.assertNotIn("@b/c", r["holes"]["found"])

        def busy(used):
            raise NetError("busy")
        self.net.known_holes = busy
        self.assertEqual(self.scan()["holes"]["status"], "unknown")

    def test_made_up_packages(self):
        self.write("package.json", json.dumps({"dependencies": {"react": "1", "super-made-up": "1", "mine": "file:../mine", "also": "me/repo"}}))
        asked = []
        self.net.package_exists = lambda kind, name: asked.append(name) or name != "super-made-up"
        f = self.scan()["invented"]
        self.assertEqual((f["status"], f["found"], sorted(asked)), ("problem", "super-made-up (npm).", ["react", "super-made-up"]))

    def test_newer_checks(self):
        self.write("a.py", 'requests.get(u, verify=False)\nre.match(r"(\\w+)+$", x)\nurl = "https://x/auth?response_type=token"\n')
        self.write("b.js", 'const r = /^(a|b)+$/; fetch(u);\n')
        self.write(".github/workflows/a.yml", "jobs:\n  a:\n    runs-on: [self-hosted]\n")
        self.write("AndroidManifest.xml", '<manifest><uses-permission android:name="android.permission.READ_SMS"/><application android:allowBackup="true">'
                   '<activity android:name=".A"><intent-filter><data android:scheme="https"/></intent-filter></activity></application></manifest>')
        r = self.scan()
        for id in ("trust", "freeze", "oauth", "machines", "app_asks", "app_links", "app_backup"):
            self.assertEqual(r[id]["status"], "look", id)
        self.assertNotIn("b.js", r["freeze"]["found"])
        self.assertEqual(r["app_keys"]["status"], "ok")

    def test_build_files(self):
        self.write(".github/workflows/a.yml", "on: pull_request_target\njobs:\n  a:\n    steps:\n      - uses: x/y@v1\n"
                                              "      - run: echo ${{ github.event.pull_request.head.ref }}\n")
        r = self.scan()
        self.assertEqual((r["actions"]["status"], r["outside"]["status"]), ("problem", "problem"))

    def test_sentowl_passes_its_own_check(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        r = code.run("code", root, self.net)
        bad = [(f["title"], f["found"]) for f in r["findings"] if f["status"] == "problem"]
        self.assertEqual(bad, [])

    def test_only_a_project_folder_can_be_added(self):
        for bad in ("/", "~", "/nope/nope", ""):
            with self.assertRaises(ValueError, msg=bad):
                self.owl.add_code(bad)
        host = self.owl.add_code("'%s'" % self.dir.name)
        self.write("a.py", "x = 1\n")
        self.assertIsNotNone(self.owl.scan(host))


class PretendGitHub(github.GitHub):
    """A made-up account. Answers are looked up by path, and anything missing is a 404."""
    def __init__(self, folder):
        super().__init__("x")
        self.folder, self.calls = folder, []
        repo = dict(private=True, fork=False, archived=False, default_branch="main", size=10, has_issues=True)
        self.answers = {"/user": {"login": "me", "two_factor_authentication": True}, "/user/keys": [],
                        "/user/repos": [dict(repo, full_name="me/app", name="app")]}
        b = "/repos/me/app"
        self.answers.update({b + "/collaborators": [{"login": "me", "permissions": {"push": True}}], b + "/keys": [],
                             b + "/branches/main": {"protected": True}, b + "/dependabot/alerts": [], b + "/secret-scanning/alerts": [],
                             b + "/code-scanning/alerts": [], b + "/tags": [{"name": "v1", "commit": {"sha": "a" * 40}}],
                             b + "/rules/branches/main": [{"type": "non_fast_forward"}, {"type": "pull_request"}, {"type": "required_status_checks"}],
                             b + "/contents/.github/workflows": [{"name": "ci.yml", "type": "file", "sha": "1" * 40}],
                             b + "/actions/permissions/workflow": {"default_workflow_permissions": "read"}, b + "/issues": [], b + "/issues/comments": []})

    def get(self, path, **ask):
        self.calls.append(path)
        got = self.answers.get(path)
        if isinstance(got, Exception):
            raise got
        return (404, None) if got is None else (200, got)

    def copy(self, repo, folder):
        if self.folder is None:
            raise NetError("it couldn't be copied")
        shutil.copytree(self.folder, folder)


class GitHubPatrol(Base):
    def setUp(self):
        super().setUp()
        self.dir = tempfile.mkdtemp()
        with open(os.path.join(self.dir, "a.py"), "w") as f:
            f.write("x = 1\n")
        self.gh = PretendGitHub(self.dir)
        self.net = Net()
        self.net.known_holes = lambda used: {}
        self.net.package_exists = lambda kind, name: True

    def tearDown(self):
        shutil.rmtree(self.dir)
        super().tearDown()

    def scan(self):
        self.report = github.run("github", self.gh, self.net)
        return {f["id"]: f for f in self.report["findings"]}

    def test_a_safe_account_has_no_false_alarms(self):
        r = self.scan()
        self.assertEqual({k for k, f in r.items() if f["status"] in ("problem", "look")}, set())
        self.assertEqual({k for k, f in r.items() if f["status"] == "unknown"}, {"history", "authors"})  # the pretend copy has no history

    def test_trouble_is_found(self):
        b, a = "/repos/me/app", self.gh.answers
        a["/user"] = {"login": "me", "two_factor_authentication": False}
        a["/user/repos"][0]["private"] = False
        a[b + "/collaborators"].append({"login": "bob", "permissions": {"push": True}})
        a[b + "/keys"] = [{"title": "old server", "read_only": False}]
        a[b + "/branches/main"], a[b + "/rules/branches/main"] = {"protected": False}, []
        a[b + "/dependabot/alerts"], a[b + "/secret-scanning/alerts"] = [{}], [{}]
        a[b + "/actions/permissions/workflow"] = {"default_workflow_permissions": "write"}
        a[b + "/issues"] = [{"title": "help", "body": "my key is AKIA" + "ABCDEFGHIJKLMNOP", "html_url": "https://github.com/me/app/issues/1"}]
        with open(os.path.join(self.dir, "a.py"), "w") as f:
            f.write("k = 'AKIA" + "ABCDEFGHIJKLMNOP'\n")
        r = self.scan()
        for id, status in dict(login="problem", public="look", people="look", force="look", review="look", tests="look", warnings="problem",
                               github_keys="problem", build="look", posts="problem", keys="problem").items():
            self.assertEqual(r[id]["status"], status, id)
        self.assertIn("bob can change app", r["people"]["found"])
        self.assertNotIn("ABCDEFGHIJKLMNOP", json.dumps(self.report))

    def test_what_the_key_cannot_see_is_never_called_safe(self):
        self.gh.answers = {k: v for k, v in self.gh.answers.items() if k in ("/user/repos",)}
        self.gh.folder = None
        r = self.scan()
        self.assertEqual({f["status"] for k, f in r.items() if k not in ("public", "posts", "warnings", "build", "force", "review", "tests")}, {"unknown"})
        for id in ("warnings", "force"):
            self.assertNotEqual(r[id]["status"], "ok", id)
        self.assertIn("app (it couldn't be copied)", r["missed"]["found"])

    def test_bad_key(self):
        self.gh.answers["/user"] = NetError("GitHub didn't accept the key.")
        self.assertEqual([f["status"] for f in github.run("github", self.gh, self.net)["findings"]], ["unknown"])

    def test_changes_raise_alerts(self):
        self.owl.check = lambda host, proven: github.run(host, self.gh, self.net)
        self.owl.add("github")
        self.owl.scan("github")
        self.owl.scan("github")
        self.assertEqual(self.owl.q("SELECT * FROM alerts"), [])
        b, a = "/repos/me/app", self.gh.answers
        a[b + "/tags"] = [{"name": "v1", "commit": {"sha": "b" * 40}}, {"name": "v2", "commit": {"sha": "c" * 40}}]
        a[b + "/collaborators"].append({"login": "eve", "permissions": {"push": True}})
        a["/user/keys"] = [{"title": "new laptop", "created_at": "2027-01-01T00:00:00Z"}]
        a["/user/repos"][0]["private"] = False
        self.owl.scan("github")
        self.assertEqual({x["text"] for x in self.owl.q("SELECT * FROM alerts")},
                         {"A release was swapped for different code", "Someone new can change your code", "A new login key was added to your GitHub", "A code project became public"})
        self.owl.q("DELETE FROM alerts")
        a["/user/repos"] = [dict(a["/user/repos"][0], name="other", full_name="me/other")]
        self.owl.scan("github")
        self.assertIn("1 code project disappeared", {x["text"] for x in self.owl.q("SELECT * FROM alerts")})

    def test_it_only_ever_asks(self):
        with open(github.__file__, encoding="utf-8") as f:
            text = f.read()
        for word in ("method=", "PATCH", "DELETE", "POST", "git push"):
            self.assertNotIn(word, text)
        self.assertNotIn("=write", github.KEY_PAGE)

    def test_the_key_never_follows_a_redirect_elsewhere(self):
        h = github.SameHostOnly()
        for url in ("https://evil.example/", "http://api.github.com/"):
            with self.assertRaises(NetError):
                h.redirect_request(urllib.request.Request("https://api.github.com/x"), None, 302, "", {}, url)

    def test_key_is_checked_and_kept_private(self):
        for bad in ("", "hello", "github_pat_" + "a" * 30 + "\ndelete-keychain", "sk_live_x"):
            with self.assertRaises(ValueError):
                self.owl.add_github(bad)
        v, key = Vault(self.tmp.name, mac=False), "github_pat_" + "a" * 40
        v.save(key)
        self.assertEqual((v.load(), os.stat(v.file).st_mode & 0o777), (key, 0o600))
        v.forget()
        self.assertEqual(v.load(), "")

    @unittest.skipUnless(os.environ.get("CI"), "only on GitHub's computers, so it never touches your scheduled jobs")
    def test_connect_program_schedules_itself(self):
        from sentowl import agent
        with open(os.path.join(self.tmp.name, "agent.pyz"), "w") as f:
            f.write("print(1)")
        with unittest.mock.patch.object(agent, "HOME", self.tmp.name), unittest.mock.patch.object(agent, "COPY", os.path.join(self.tmp.name, "agent.pyz")), \
                unittest.mock.patch.object(agent, "SAVED", os.path.join(self.tmp.name, "agent.json")):
            listing = lambda: subprocess.run(["launchctl", "list"] if sys.platform == "darwin" else ["crontab", "-l"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.decode()
            mark = "com.sentowl.agent" if sys.platform == "darwin" else agent.COPY
            self.assertIn("every hour", agent.schedule())
            self.assertEqual(listing().count(mark), 1)
            agent.schedule()  # twice doesn't double up
            self.assertEqual(listing().count(mark), 1)
            agent.remove()
            self.assertNotIn(mark, listing())

    @unittest.skipUnless(sys.platform == "darwin" and os.environ.get("CI"), "only on GitHub's Mac, so it never touches your Keychain")
    def test_mac_keychain(self):
        v, key = Vault(self.tmp.name), "github_pat_" + "a" * 40
        v.save(key)
        self.assertEqual(v.load(), key)
        v.forget()
        self.assertEqual(v.load(), "")
        self.assertFalse(os.path.exists(v.file))


class Setup(Base):
    def test_no_hides_and_yes_brings_back(self):
        f = "Lab results changed without a trace"
        state = lambda: {r["flaw"]: r for r in self.owl.risks()}[f]
        self.assertEqual(state()["state"], "unknown")
        self.owl.set_up("health", "no")
        self.assertEqual((state()["state"], state()["by"]), ("na", "setup"))
        self.owl.set_up("health", "yes")
        self.assertEqual(state()["state"], "unknown")

    def test_a_no_never_hides_something_sentowl_found(self):
        f = "Leaked API keys"
        bad = {"findings": [finding("keys", "Code", "problem", "Keys", flaws=[f])]}
        got = {r["flaw"]: r["state"] for r in catalog.status([("x", bad)], {}, hidden={f: "q"})}
        self.assertEqual(got[f], "problem")

    def test_questions_point_at_real_risks(self):
        for name, q, flaws in setup.QUESTIONS:
            self.assertTrue(flaws and set(flaws) <= set(catalog.RISKS), name)
        every = setup.hidden({n: "no" for n, _, _ in setup.QUESTIONS})
        for f in ("Weak or reused passwords", "No second login step (MFA)", "No offline backup", "Phishing emails", "Ransomware", "Missing updates"):
            self.assertNotIn(f, every)  # everyone needs these


class Pretend(computer.Machine):
    def __init__(self, system, folder, **said):
        super().__init__(folder, os.path.join(folder, "home"))
        self.system, self.said, self.ports = system, said, set()

    def run(self, *cmd, timeout=40):
        return self.said.get(os.path.basename(cmd[0]), "")

    def disk(self):
        return 50

    def clock(self):
        return 1

    def router_opens_doors(self):
        return False

    def listening(self):
        return self.ports


class Computer(Base):
    MAC_GOOD = dict(fdesetup="FileVault is On.", spctl="assessments enabled", csrutil="System Integrity Protection status: enabled.",
                    socketfilterfw="Firewall is enabled. (State = 1)", defaults="0", sw_vers="26.2", id="staff everyone",
                    sysadminctl="2027 sysadminctl[1:2] screenLock delay is immediate", dscl="GroupMembership: root justin",
                    profiles="Enrolled via DEP: No\nMDM enrollment: No", ps="COMM\n/sbin/launchd",
                    tmutil="Name : Disk\n/Volumes/B/%s-101010.backup" % __import__("datetime").date.today(),
                    system_profiler="Current Network Information:\n  Security: WPA3 Personal")
    MAC_BAD = dict(MAC_GOOD, fdesetup="FileVault is Off.", spctl="assessments disabled", socketfilterfw="Firewall is disabled. (State = 0)", defaults="3",
                   sw_vers="12.7", id="staff admin", sysadminctl="screenLock is off", profiles="MDM enrollment: Yes (User Approved)",
                   ps="/opt/xmrig\nAnyDesk", tmutil="tmutil: No destinations configured.", system_profiler="Current Network Information:\n Security: WEP")

    def scan(self, m):
        return {f["id"]: f for f in computer.run("computer", m)["findings"]}

    def put(self, name, text, mode=0o600):
        path = os.path.join(self.tmp.name, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, mode)

    def test_good_and_bad_mac(self):
        r = self.scan(Pretend("mac", self.tmp.name, **self.MAC_GOOD))
        self.assertEqual({k: f["found"] for k, f in r.items() if f["status"] != "ok"}, {})
        r = self.scan(Pretend("mac", self.tmp.name, **self.MAC_BAD))
        for id in ("encryption", "protection", "firewall", "updates", "version", "everyday", "screen", "managed", "mining", "remote", "time_machine", "weak_wifi"):
            self.assertIn(r[id]["status"], ("problem", "look"), id)

    def test_the_fix_matches_what_is_off(self):
        m = Pretend("mac", self.tmp.name, **dict(self.MAC_GOOD, csrutil="System Integrity Protection status: disabled."))
        fix = self.scan(m)["protection"]["fix"]
        self.assertIn("csrutil enable", fix)
        self.assertNotIn("Gatekeeper", fix)

    def test_silence_is_never_a_pass(self):
        r = self.scan(Pretend("mac", self.tmp.name))
        for id in ("encryption", "firewall", "mac_updates", "version", "screen", "managed", "admins", "time_machine"):
            self.assertEqual(r[id]["status"], "unknown", id)

    def test_server_logins(self):
        self.assertNotIn("password_logins", self.scan(Pretend("linux", self.tmp.name)))  # no SSH here
        for conf, extra, pw, root in (("", "", "problem", "ok"), ("PasswordAuthentication no\nPermitRootLogin yes", "", "ok", "problem"),
                                      ("Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no", "PasswordAuthentication yes", "problem", "ok"),
                                      ("#PasswordAuthentication no\nMatch User x\nPasswordAuthentication no", "", "problem", "ok")):
            self.put("etc/ssh/sshd_config", conf + "\n")
            self.put("etc/ssh/sshd_config.d/a.conf", extra)
            r = self.scan(Pretend("linux", self.tmp.name))
            self.assertEqual((r["password_logins"]["status"], r["root_login"]["status"]), (pw, root), conf)

    def test_server_trouble(self):
        self.put("etc/passwd", "root:x:0:0::/root:/bin/sh\nevil:x:0:0::/:/bin/sh\n", 0o666)
        self.put("etc/ld.so.preload", "/tmp/x.so")
        self.put("var/run/reboot-required", "")
        m = Pretend("linux", self.tmp.name, **{"apt-get": "Inst openssl [1] (2 Ubuntu:24.04/noble-security [amd64])\n0 upgraded, 0 newly installed"})
        m.ports = {22, 3306, 2375}
        r = self.scan(m)
        for id in ("admins", "permissions", "preload", "restart", "updates", "db_listening", "docker_listening", "services"):
            self.assertIn(r[id]["status"], ("problem", "look"), id)

    def test_login_keys_without_a_password(self):
        import base64
        def key(cipher):
            raw = b"openssh-key-v1\0" + len(cipher).to_bytes(4, "big") + cipher + b"x" * 40
            return "-----BEGIN OPENSSH PRIVATE " + "KEY-----\n%s\n-----END OPENSSH PRIVATE KEY-----\n" % base64.b64encode(raw).decode()
        self.put("home/.ssh/id_a", key(b"none"))
        self.put("home/.ssh/id_b", key(b"aes256-ctr"))
        f = self.scan(Pretend("linux", self.tmp.name))["ssh_keys"]
        self.assertEqual((f["status"], f["found"]), ("problem", "id_a."))

    def test_changes_raise_alerts(self):
        m = Pretend("mac", self.tmp.name, **self.MAC_GOOD)
        self.owl.check = lambda host, proven: computer.run(host, m)
        host = self.owl.add_computer()
        self.owl.scan(host)
        self.owl.scan(host)
        self.assertEqual(self.owl.q("SELECT * FROM alerts"), [])
        m.said.update(dscl="GroupMembership: root justin bob", ps="AnyDesk", socketfilterfw="Firewall is disabled. (State = 0)")
        self.put("home/Library/LaunchAgents/com.bad.plist", "")
        m.state = {}
        self.owl.scan(host)
        got = {a["text"] for a in self.owl.q("SELECT * FROM alerts")}
        self.assertEqual(got, {"A new admin account appeared", "A remote-control app appeared", "A new background job appeared", "The firewall is off"})

    def test_this_computer(self):
        r = computer.run("computer", computer.Machine())
        broken = [f for f in r["findings"] if "hit a problem" in f["found"]]
        self.assertEqual(broken, [])
        self.assertGreater(len(r["findings"]), 10)


class Addresses(unittest.TestCase):
    def test_cleaning(self):
        good = {"Example.com": "example.com", "https://www.example.co.uk/a?b": "www.example.co.uk",
                "http://example.com:8080": "example.com", "bücher.example": "xn--bcher-kva.example", " example.com. ": "example.com"}
        for a, b in good.items():
            self.assertEqual(clean_address(a), b)
        for bad in ("", "localhost", "127.0.0.1", "http://[::1]/", "192.168.0.1", "router.local", "a b.com", "http://", "-x.com",
                    "example", "javascript:alert(1)", "x.internal", "http://0x7f000001/"):
            with self.assertRaises(BadAddress, msg=bad):
                clean_address(bad)

    def test_main_domain(self):
        self.assertEqual(main_domain("shop.example.co.uk"), "example.co.uk")
        self.assertEqual(main_domain("a.b.example.com"), "example.com")

    def test_private_addresses_are_refused(self):
        real = socket.getaddrinfo
        try:
            for ip in ("::ffff:10.0.0.1", "64:ff9b::a00:1", "64:ff9b::a9fe:a9fe", "2002:a00:1::", "fec0::1", "224.0.0.1", "ff02::1", "::127.0.0.1", "127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1", "fd00::1", "100.64.0.1", "0.0.0.0"):
                socket.getaddrinfo = lambda *a, i=ip, **k: [(2, 1, 6, "", (i, 0))]
                with self.assertRaises(NetError, msg=ip):
                    Net().resolve("sneaky.example.com")
                self.assertFalse(Net().port_open("sneaky.example.com", 80))
            socket.getaddrinfo = lambda *a, **k: [(2, 1, 6, "", ("93.184.215.14", 0)), (2, 1, 6, "", ("10.0.0.1", 0))]
            with self.assertRaises(NetError):
                Net().resolve("mixed.example.com")
            for ip in ("93.184.215.14", "2606:4700:4700::1111"):
                socket.getaddrinfo = lambda *a, i=ip, **k: [(2, 1, 6, "", (i, 0))]
                self.assertEqual(Net().resolve("fine.example.com"), [ip])
        finally:
            socket.getaddrinfo = real

    def test_only_valid_certificates_count(self):
        n, asked = Net(), []
        full = [{"not_after": "2001-01-01T00:00:00", "issuer_name": "old"}, {"not_after": "2999-01-01T00:00:00", "issuer_name": "new"}]
        n._json = lambda url, **k: asked.append(url) or ([] if "exclude" in url else full)
        self.assertEqual([r["issuer_name"] for r in n.certificates("example.com")], ["new"])
        self.assertEqual(len(asked), 2)

    def test_lookalikes(self):
        names = checks.lookalike_names("paypoint.co.uk")
        self.assertIn("payponit.co.uk", names)
        self.assertIn("paypoint.com", names)
        self.assertNotIn("paypoint.co.uk", names)


class App(Base):
    def setUp(self):
        super().setUp()
        self.server = make_server(self.owl, 0)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.key = self.call("/", raw=True)[1].split('content="')[-1]
        import re
        self.key = re.search(r'name="key" content="([^"]+)"', self.call("/", raw=True)[1]).group(1)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        super().tearDown()

    def call(self, path, data=None, raw=False, **headers):
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (self.port, path), headers=headers,
                                     data=None if data is None else json.dumps(data).encode())
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=20) as r:
                body = r.read().decode()
                return r.status, body if raw else json.loads(body)
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def test_other_websites_cannot_control_it(self):
        self.assertEqual(self.call("/api/state")[0], 404)
        self.assertEqual(self.call("/api/practice/start", {})[0], 403)
        self.assertEqual(self.call("/api/practice/start", {}, **{"X-Sentowl": "wrong"})[0], 403)
        self.assertEqual(self.call("/", **{"Host": "evil.example"})[0], 403)

    def test_needs_permission_and_a_real_address(self):
        k = {"X-Sentowl": self.key}
        self.assertEqual(self.call("/api/add", {"address": "example.com"}, **k)[0], 400)
        code, body = self.call("/api/add", {"address": "127.0.0.1", "permission": True}, **k)
        self.assertEqual(code, 400)
        self.assertEqual(self.owl.q("SELECT * FROM sites"), [])

    def test_business_requests(self):
        k = {"X-Sentowl": self.key}
        self.assertEqual(self.call("/api/risks")[0], 404)
        self.assertEqual(len(self.call("/api/risks", **k)[1]), 510)
        self.assertEqual(self.call("/api/answer", {"flaw": "nope", "answer": "sorted"}, **k)[0], 400)
        self.assertEqual(self.call("/api/answer", {"flaw": "Ransomware", "answer": "not_sorted"}, **k)[0], 200)
        self.assertEqual(self.call("/api/patrol", {"name": "Cloud", "on": False}, **k)[0], 200)
        self.assertEqual(self.call("/api/add_code", {"folder": "/"}, **k)[0], 400)
        p = {x["name"]: x for x in self.call("/api/state", **k)[1]["patrols"]}
        self.assertEqual((p["Devices"]["problem"], p["Cloud"]["on"]), (1, False))

    def test_practice_flow(self):
        k = {"X-Sentowl": self.key}
        self.assertEqual(self.call("/api/practice/start", {}, **k)[0], 200)
        self.assertEqual(self.call("/api/practice/set", {"host": HOST, "name": "db_open", "on": True}, **k)[0], 200)
        self.assertEqual(self.call("/api/practice/set", {"host": HOST, "name": "nope", "on": True}, **k)[0], 400)
        s = self.call("/api/state", **k)[1]["sites"][0]
        self.assertEqual(s["alerts"][0]["text"], "Your database can be reached from the internet")
        self.assertEqual(self.call("/api/watch", {"host": HOST, "on": False, "every": 5}, **k)[0], 400)
        self.assertEqual(self.call("/api/remove", {"host": HOST}, **k)[0], 200)
        self.assertEqual(self.call("/api/state", **k)[1]["sites"], [])


if __name__ == "__main__":
    unittest.main()
