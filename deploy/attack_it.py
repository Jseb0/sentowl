"""Used by the automatic tests: attacks this machine for real and checks that the guard stops it.

Each attacker is a private network on this machine with a made-up address. Nothing leaves the machine.
Run with sudo, and never on a server you care about.
"""
import json
import os
import shutil
import subprocess
import sys
import time

from testing import CA, COMPOSE, URL, ask, download, join, need, sh

ATTACKER, HUNTER, OWNER = ("bad1", "185.220.101"), ("bad2", "45.9.148"), ("owner", "81.2.69")
if os.environ.get("CI") != "true" or os.geteuid() != 0:
    raise SystemExit("This is only for GitHub's test machines.")


def quiet(*cmd):
    return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60).returncode


def network(name, net):
    for cmd in ("ip netns add {n}", "ip link add v{n} type veth peer name e{n} netns {n}", "ip addr add {a}.1/24 dev v{n}", "ip link set v{n} up",
                "ip -n {n} addr add {a}.4/24 dev e{n}", "ip -n {n} link set e{n} up", "ip -n {n} link set lo up"):
        sh(*cmd.format(n=name, a=net).split())


def reaches(who, port):
    """Can this address still open a connection to us?"""
    return quiet("ip", "netns", "exec", who[0], "timeout", "3", "bash", "-c", "exec 3<>/dev/tcp/%s.1/%d" % (who[1], port)) == 0


def guess(who, times):
    for i in range(times):
        quiet("ip", "netns", "exec", who[0], "timeout", "8", "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
              "-o", "IdentityFile=/none", "admin%d@%s.1" % (i, who[1]))


def wait(what, ok, seconds=45):
    for _ in range(seconds):
        if ok():
            return need(what, True)
        time.sleep(1)
    print(subprocess.run("journalctl -u sentowl-guard -n 30 --no-pager; nft list table inet sentowl; tail -n 5 /var/log/auth.log /var/log/nginx/access.log", shell=True,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.decode()[-4000:])
    need(what, False)


def view():
    return json.loads(ask("/api/guard", key=key)[1])


def say(what, **data):
    got = ask("/api/guard/" + what, data=data, key=key)
    need("press: " + what, got[0] == 200)


shutil.copyfile(CA, "/usr/local/share/ca-certificates/sentowl-test.crt")
quiet("update-ca-certificates")
for n in (ATTACKER, HUNTER, OWNER):
    network(*n)
with open("/etc/ssh/sshd_config.d/00-test.conf", "w") as f:  # newer servers slow guessing down by themselves. Turn that off, so this tests Sentowl.
    f.write("PasswordAuthentication yes\n" + ("PerSourcePenalties no\n" if "persourcepenalties" in sh("sshd", "-T") else ""))
quiet("systemctl", "restart", "ssh")
quiet("apt-get", "install", "-y", "nginx", "nftables")
with open("/etc/nginx/sites-enabled/default", "w") as f:
    f.write("server { listen 8081; root /var/www/html; }\n")
sh("systemctl", "restart", "nginx")

key = join("guard@example.com")
download()
code = json.loads(ask("/api/connect_code", data={}, key=key)[1])["code"]
print(sh(sys.executable, "/tmp/sentowl-agent.pyz", "connect", URL, code))
wait("the guard is on, and its firewall works", lambda: [s for s in view()["servers"] if s["firewall"] and s["logs"] >= 2])

print("\n-- Only watching")
guess(ATTACKER, 10)
wait("password guessing is spotted", lambda: [i for i in view()["log"] if i["title"].startswith("Someone is guessing passwords") and i["ip"] == ATTACKER[1] + ".4"])
need("but not blocked, because it's only watching", reaches(ATTACKER, 22) and not view()["blocked"])

print("\n-- Stop attacks")
say("mode", mode="stop")
time.sleep(18)
for p in ("/.env", "/.git/HEAD", "/phpmyadmin/", "/backup.sql", "/wp-config.php.bak", "/adminer.php"):
    quiet("ip", "netns", "exec", HUNTER[0], "curl", "-s", "-m", "5", "http://%s.1:8081%s" % (HUNTER[1], p))
start = time.time()
wait("the web attacker is cut off", lambda: not reaches(HUNTER, 8081))
print("      about %d seconds after the attack" % (time.time() - start))
need("they can't reach anything else here either", not reaches(HUNTER, 22))
need("the owner still gets in", reaches(OWNER, 22) and reaches(OWNER, 8081))
time.sleep(1)
sh("systemctl", "restart", "sentowl-guard")
time.sleep(6)
need("the block is still there after the guard restarts", not reaches(HUNTER, 8081))
wait("the password guesser is cut off too", lambda: guess(ATTACKER, 3) or not reaches(ATTACKER, 22), 12)
wait("the page shows who's blocked", lambda: len([b for b in view()["blocked"] if b["state"] == "done"]) >= 2)

print("\n-- Hidden changes and a miner")
try:
    quiet("useradd", "-M", "-l", "eve")   # -M/-l skip the home-copy and login-log writes that stall on CI
    quiet("usermod", "-aG", "sudo", "eve")
    new_admin = True
except subprocess.TimeoutExpired:
    new_admin = False
    print("skip   this runner would not add a test user, skipping the new-admin check")
shutil.copyfile(os.path.realpath(sys.executable), "/tmp/xmrig")  # a harmless program with a miner's name
os.chmod("/tmp/xmrig", 0o755)
miner = subprocess.Popen(["/tmp/xmrig", "-c", "import time; time.sleep(600)"])
if new_admin:
    wait("a new admin is spotted", lambda: [i for i in view()["log"] if "new admin account" in i["title"] and "eve" in i["detail"]], 90)


def paused():
    with open("/proc/%d/stat" % miner.pid) as f:
        return f.read().split(")")[1].split()[0] == "T"


wait("the crypto miner is paused", paused, 90)

print("\n-- If Sentowl's website goes down")
sh(*COMPOSE, "stop", "app")
third = ("bad3", "193.32.162")
network(*third)
guess(third, 10)
wait("the server keeps blocking by itself", lambda: not reaches(third, 22))
sh(*COMPOSE, "start", "app")
wait("it's back", lambda: ask("/healthz")[0] == 200, 60)

print("\n-- Undo")
wait("it catches up", lambda: len([b for b in view()["blocked"] if b["state"] == "done"]) >= 3)
one = [b for b in view()["blocked"] if b["ip"] == HUNTER[1] + ".4"][0]
say("undo", id=one["id"])
wait("one block comes down", lambda: reaches(HUNTER, 8081))
need("the others stay up", not reaches(ATTACKER, 22))
say("stop_everything")
wait("the red button takes them all down", lambda: reaches(ATTACKER, 22) and reaches(third, 22))

print(sh(sys.executable, os.path.expanduser("~/.sentowl/agent.pyz"), "remove"))
need("removing it leaves no firewall rules behind", quiet("nft", "list", "table", "inet", "sentowl") != 0)
miner.kill()
