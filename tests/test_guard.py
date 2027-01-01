"""The live guard: does it catch attacks, and can it ever hurt the owner?"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentowl import guard  # noqa: E402
from sentowl.guard import DAY, HOUR, Detector, Guard  # noqa: E402

BAD, OWNER, T = "185.220.101.4", "81.2.69.160", 1_800_000_000


def ssh(text, pid=100):
    return "Jan  1 03:12:00 shop sshd[%d]: %s\n" % (pid, text)


def failed(ip=BAD, user="root", pid=100):
    return ssh("Failed password for %s from %s port 4222 ssh2" % (user, ip), pid)


def web(path, status=404, ip=BAD, method="GET", size=150):
    return '%s - - [01/Jan/2027:03:12:00 +0000] "%s %s HTTP/1.1" %s %s "-" "curl/8"\n' % (ip, method, path, status, size)


class Wall:
    """A pretend firewall that remembers what it was told."""
    def __init__(self, works=True):
        self.until, self.works, self.cleared = {}, works, 0

    def start(self): return self.works

    def block(self, ip, seconds, now):
        if self.works:
            self.until[ip] = now + seconds
        return self.works

    def unblock(self, ip): self.until.pop(ip, None)

    def clear(self):
        self.until, self.cleared = {}, self.cleared + 1


class Base(unittest.TestCase):
    def setUp(self):
        self.wall = Wall()
        self.g = Guard(self.wall, {"mode": "stop"})

    def feed(self, kind, *lines, at=T, g=None):
        g = g or self.g
        for i, l in enumerate(lines):
            g.handle(g.detector.feed(kind, l, at + i), at + i)
        return [(e["kind"], e["sure"], e["did"]) for e in g.out]


class Catching(Base):
    def test_password_guessing(self):
        self.feed("ssh", *[failed(pid=i) for i in range(8)])
        self.assertEqual(self.wall.until, {BAD: T + 7 + HOUR})
        self.assertEqual(self.feed("ssh")[-1], ("ssh_guess", True, "blocked 3600"))

    def test_slow_guessing_over_a_day(self):
        for i in range(30):
            self.feed("ssh", failed(pid=i), at=T + i * 1500)
        self.assertIn(BAD, self.wall.until)

    def test_one_try_that_writes_three_lines_counts_once(self):
        lines = []
        for pid in range(7):
            lines += [ssh("Invalid user bob from %s port 1" % BAD, pid), failed(user="invalid user bob", pid=pid), ssh("Connection closed by invalid user bob %s port 1 [preauth]" % BAD, pid)]
        self.feed("ssh", *lines)
        self.assertEqual(self.wall.until, {})

    def test_key_only_servers_see_guessing_too(self):
        self.feed("ssh", *[ssh("Connection closed by authenticating user root %s port 1 [preauth]" % BAD, i) for i in range(8)])
        self.assertIn(BAD, self.wall.until)

    def test_repeat_attackers_are_blocked_for_longer(self):
        got = []
        for n in range(4):
            at = T + n * 2 * DAY
            self.feed("ssh", *[failed(pid=i + n * 100) for i in range(8)], at=at)
            got.append(round((self.wall.until[BAD] - at) / HOUR))
        self.assertEqual(got, [1, 6, 24, 24])

    def test_web_attacks(self):
        cases = {"web_probe": [web(p) for p in ("/.env", "/.git/HEAD", "/phpmyadmin/", "/backup.sql", "/wp-config.php.bak")],
                 "web_exploit": [web("/?q=1%27%20UNION%20SELECT%20pw"), web("/../../../etc/passwd"), web("/?x=${jndi:ldap://a}")],
                 "web_login_guess": [web("/login", 401, method="POST")] * 30,
                 "web_flood": [web("/", 200)] * 1000,
                 "web_leak": [web("/.env", 200)]}
        for kind, lines in cases.items():
            with self.subTest(kind):
                self.setUp()
                for l in lines:
                    self.g.handle(self.g.detector.feed("web", l, T), T)
                self.assertIn((kind, True, "blocked 3600"), [(e["kind"], e["sure"], e["did"]) for e in self.g.out])

    def test_flood_from_many_addresses(self):
        d = Detector()
        for m in range(5):  # a normal few minutes
            for i in range(60):
                d.feed("web", web("/", 200, "9.9.%d.%d" % (m, i)), T + m * 60)
            self.assertEqual(d.busy(T + m * 60 + 60), [])
        for i in range(4000):
            d.feed("web", web("/", 200, "9.8.%d.%d" % (i // 250, i % 250)), T + 300)
        self.assertEqual([e["kind"] for e in d.busy(T + 360)], ["web_flood_many"])

    def test_hidden_changes(self):
        with tempfile.TemporaryDirectory() as t:
            def put(name, text=""):
                p = os.path.join(t, name)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "w") as f:
                    f.write(text)
            put("etc/passwd", "root:x:0:0::/root:/bin/sh\nsam:x:1000:1000::/home/sam:/bin/sh\n")
            put("etc/group", "sudo:x:27:sam\n")
            put("home/sam/.ssh/authorized_keys", "ssh-ed25519 AAAAgoodkey sam@laptop\n")
            put("var/www/index.php")
            self.g.check_changes(T, guard.snapshot(t))  # the first look is the normal one
            self.assertEqual(self.g.out, [])
            put("etc/group", "sudo:x:27:sam,eve\n")
            put("root/.ssh/authorized_keys", "ssh-rsa AAAAbadkeyxyz eve@x\n")
            put("etc/cron.d/update")
            put("var/www/uploads/x.php")
            self.g.check_changes(T, guard.snapshot(t))
            self.assertEqual({e["kind"]: e["detail"] for e in self.g.out}, {"new_admin": "eve.", "new_key": "root: eve@x adkeyxyz.", "new_job": "etc/cron.d/update.", "new_script": "var/www/uploads/x.php."})

    def test_miner_is_paused_once(self):
        stopped = []
        for _ in range(2):
            self.g.check_miners(T, lambda: [(77, "xmrig")], stopped.append)
        self.assertEqual((stopped, [e["did"] for e in self.g.out]), ([77], ["paused"]))
        g = Guard(Wall(), {})
        g.check_miners(T, lambda: [(77, "xmrig")], stopped.append)
        self.assertEqual((stopped, g.out[0]["did"]), ([77], ""))  # only watching


class NeverHurtingTheOwner(Base):
    def test_only_watching_blocks_nothing(self):
        g = Guard(self.wall, {})
        self.feed("ssh", *[failed(pid=i) for i in range(20)], g=g)
        self.assertEqual((self.wall.until, g.out[-1]["did"], g.mode), ({}, "", "watch"))

    def test_whoever_is_logged_in_is_never_blocked(self):
        self.g.safe = {OWNER}
        self.feed("ssh", *[failed(OWNER, pid=i) for i in range(30)])
        self.assertEqual(self.wall.until, {})
        self.assertIn("logged in to this server", self.g.out[-1]["did"])

    def test_someone_who_logged_in_before_is_asked_about_not_blocked(self):
        self.feed("ssh", ssh("Accepted publickey for sam from %s port 1 ssh2: ED25519 SHA256:x" % OWNER), *[failed(OWNER, pid=i) for i in range(200, 215)])
        self.assertEqual(self.wall.until, {})

    def test_mistyping_then_logging_in_asks_first(self):
        got = self.feed("ssh", *[failed(OWNER, "sam", i) for i in range(6)], ssh("Accepted password for sam from %s port 1 ssh2" % OWNER, 50))
        self.assertEqual((self.wall.until, got[-1]), ({}, ("ssh_breakin", True, "")))

    def test_never_block_list_private_and_cloudflare(self):
        self.g.obey({"mode": "stop", "trust": ["81.2.69.0/24"]}, T)
        for ip in (OWNER, "10.0.0.5", "127.0.0.1", "192.168.1.9", "::1", "fd00::1", "172.70.1.1", "104.16.0.9", "2606:4700::1111"):
            with self.subTest(ip):
                self.feed("ssh", *[failed(ip, pid=i) for i in range(20)])
                self.assertEqual(self.wall.until, {})
                for how in ("block",):
                    did = self.g.obey({"orders": [{"id": 1, "do": how, "ip": ip, "seconds": 60}]}, T)[0]["did"]
                    self.assertTrue(did.startswith("not blocked"), did)
                self.assertEqual(self.wall.until, {})

    def test_adding_someone_to_the_list_frees_them(self):
        self.feed("ssh", *[failed(pid=i) for i in range(8)])
        self.g.obey({"trust": [BAD]}, T)
        self.assertEqual(self.wall.until, {})

    def test_normal_visitors_are_left_alone(self):
        lines = [web("/", 200), web("/shop?q=union+jack", 200), web("/login", 200, method="POST"), web("/login", 302, method="POST"), web("/missing"), web("/favicon.ico"), web("/robots.txt"),
                 web("/blog/select-the-right-tent", 200), web("/docs/script-tips", 200), web("/account/orders", 200)] * 20
        for i, l in enumerate(lines):
            self.g.handle(self.g.detector.feed("web", l, T + i), T + i)
        self.assertEqual([e for e in self.g.out if e["sure"]], [])
        self.assertEqual(self.wall.until, {})


class Tricks(Base):
    """Attackers write part of the logs. None of it may steer the guard."""
    VICTIM = "8.8.8.8"

    def test_a_fake_address_in_the_username_cannot_block_someone_else(self):
        for user in ("x from %s port 1 ssh2" % self.VICTIM, "invalid user a from %s port 22" % self.VICTIM,
                     "sshd[1]: Failed password for root from %s port 1 ssh2" % self.VICTIM):
            with self.subTest(user):
                self.setUp()
                self.feed("ssh", *[failed(user=user, pid=i) for i in range(10)])
                self.assertEqual(set(self.wall.until), {BAD})

    def test_a_fake_login_in_the_username_is_not_believed(self):
        got = self.feed("ssh", *[failed(user="sshd[1]: Accepted password for root from %s port 1 ssh2" % self.VICTIM, pid=i) for i in range(7)])
        self.assertEqual([k for k, _, _ in got if k != "ssh_guess"], [])
        self.assertNotIn(self.VICTIM, self.g.detector.known)

    def test_fake_web_lines(self):
        for path in ("/%0a" + self.VICTIM + "+-+-+[x]", '/\\x22 404 1\\n' + self.VICTIM):
            self.feed("web", *[web(path + "/.env%d" % i) for i in range(9)])
        self.assertNotIn(self.VICTIM, self.wall.until)

    def test_rubbish_lines_do_not_break_it(self):
        for l in ("", "\n", "\x00" * 50, "sshd[", ssh("Failed password for"), failed("999.1.1.1"), failed("1.2.3"), web("/", "abc"), "x" * 100_000, web("/" + "%" * 3000), failed("::::")):
            self.assertEqual(self.g.detector.feed("ssh", l, T) + self.g.detector.feed("web", l, T), [])

    def test_what_is_passed_on_is_clean_and_short(self):
        self.feed("web", *[web("/.env?\x1b[31m\u202e<script>%s" % ("A" * 5000))] * 3)
        for e in self.g.out:
            self.assertLessEqual(len(e["detail"]), 300)
            self.assertTrue(all(" " <= c <= "~" for c in e["detail"]))

    def test_a_hacked_website_can_only_pick_from_the_list(self):
        before = dict(self.wall.until)
        for bad in ({"orders": [{"id": 1, "do": "run", "ip": "rm -rf /"}]}, {"orders": [{"id": 2, "do": "block", "ip": "1.2.3.4; reboot"}]}, {"orders": [{"id": 3, "do": "block", "ip": "0.0.0.0/0"}]},
                    {"orders": "x"}, {"mode": "format"}, {"trust": "x"}, {"orders": [None, 5, {"id": "1"}]}, {}):
            self.g.obey(bad, T)
        self.assertEqual((self.wall.until, self.g.mode), (before, "stop"))
        self.g.obey({"orders": [{"id": 4, "do": "block", "ip": self.VICTIM, "seconds": 10 ** 9}]}, T)
        self.assertEqual(self.wall.until[self.VICTIM], T + DAY)  # never longer than a day

    def test_memory_stays_small_in_a_flood(self):
        d = Detector()
        for i in range(60_000):
            d.feed("web", web("/", 200, "%d.%d.%d.%d" % (1 + i % 200, i // 200 % 250, i // 50_000, 7)), T)
        d.sweep(T + 61)
        self.assertLess(len(d.seen), 60_001)


class TheLoop(unittest.TestCase):
    def test_it_keeps_guarding_when_the_website_is_down_and_remembers_after_a_restart(self):
        with tempfile.TemporaryDirectory() as t:
            log, path, clock = os.path.join(t, "auth.log"), os.path.join(t, "guard.json"), [T]
            open(log, "w").close()
            wall, sent, up = Wall(), [], [True]

            def report(events, done, status):
                if not up[0]:
                    return None
                sent.extend(events)
                return {"mode": "stop"}

            def sleep(s):
                clock[0] += 5
            tail = guard.Tail(log)
            self.addCleanup(lambda: tail.file.close())
            run = lambda n: guard.patrol(report, path, wall, lambda: clock[0], sleep, [("ssh", tail)], n)
            run(2)
            up[0] = False
            with open(log, "a") as f:
                f.write("".join(failed(pid=i) for i in range(9)))
            run(15)
            self.assertIn(BAD, wall.until)  # blocked with nobody to ask
            with open(path) as f:
                self.assertEqual(json.load(f)["mode"], "stop")
            left = wall.until[BAD]
            wall.until = {}  # a restart starts with an empty firewall
            run(1)
            self.assertAlmostEqual(wall.until[BAD], left, delta=10)
            os.rename(log, log + ".1")  # the log is rotated
            with open(log, "w") as f:
                f.write("".join(failed("45.9.9.9", pid=i) for i in range(9)))
            up[0] = True
            run(6)
            self.assertIn("45.9.9.9", wall.until)
            self.assertIn("ssh_guess", [e["kind"] for e in sent])


if __name__ == "__main__":
    unittest.main()
