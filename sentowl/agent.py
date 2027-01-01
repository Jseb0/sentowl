"""The small program that connects a Mac or Linux server to an online Sentowl account.

  python3 sentowl-agent.pyz connect https://your-sentowl-address CODE
  python3 sentowl-agent.pyz run       check now and send the report
  python3 sentowl-agent.pyz remove    stop, and delete it from this computer
  sudo python3 sentowl-agent.pyz protect       turn on the live guard (Linux servers)
  sudo python3 sentowl-agent.pyz unblock-all   take down every block now

It sends the results of the checks: settings, app names and account names. It never sends your files or passwords.
"""
import json
import os
import platform
import plistlib
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

from . import VERSION, computer, guard
from .net import tls_context

HOME = os.path.expanduser("~/.sentowl")
SAVED, COPY = os.path.join(HOME, "agent.json"), os.path.join(HOME, "agent.pyz")
PLIST = os.path.expanduser("~/Library/LaunchAgents/com.sentowl.agent.plist")
HOURS = 1
UNIT = "/etc/systemd/system/sentowl-guard.service"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


def post(address, path, data, token):
    """Like send, but says None instead of stopping if something goes wrong."""
    try:
        return send(address, path, data, token)
    except SystemExit:
        return None


def send(address, path, data, token=""):
    req = urllib.request.Request(address + path, json.dumps(data).encode(), {
        "Content-Type": "application/json", "User-Agent": "Sentowl-agent/" + VERSION, **({"Authorization": "Bearer " + token} if token else {})})
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=tls_context()), NoRedirect())
    try:
        with opener.open(req, timeout=40) as r:
            return json.loads(r.read(100_000) or b"{}")
    except urllib.error.HTTPError as e:
        try:
            why = json.loads(e.read(10_000)).get("error", "")
        except ValueError:
            why = ""
        raise SystemExit(why or "Sentowl answered with an error (%d). Try again later." % e.code)
    except (OSError, ValueError):
        raise SystemExit("Sentowl couldn't be reached. Check the address and your internet connection.")


def load():
    try:
        with open(SAVED) as f:
            return json.load(f)
    except (OSError, ValueError):
        raise SystemExit("This computer isn't connected yet. Get a code from your Sentowl page first.")


def connect(address, code):
    part = urllib.parse.urlsplit(address if "://" in address else "https://" + address)
    local = part.hostname in ("127.0.0.1", "localhost")
    if part.scheme != "https" and not local:
        raise SystemExit("The address has to start with https://.")
    address = "%s://%s" % (part.scheme, part.netloc)
    name = re.sub(r"[^\w .-]", "", platform.node().split(".")[0])[:40] or "Computer"
    got = send(address, "/agent/connect", {"code": code.strip(), "name": name, "system": platform.system()})
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    fd = os.open(SAVED, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"address": address, "token": got["token"]}, f)
    me = os.path.abspath(sys.argv[0])
    if me.endswith(".pyz") and me != COPY:
        shutil.copyfile(me, COPY)
    where = schedule() if os.path.exists(COPY) else "It won't check by itself, because this isn't the downloaded program."
    run()
    print("Connected. " + where)
    if platform.system() == "Linux" and os.geteuid() == 0:
        protect()
    elif platform.system() == "Linux":
        print("To guard this server live as well, run: sudo HOME=%s python3 %s protect" % (os.path.expanduser("~"), COPY))


def schedule():
    """Sets up a check every few hours."""
    if platform.system() == "Darwin":
        os.makedirs(os.path.dirname(PLIST), exist_ok=True)
        with open(PLIST, "wb") as f:
            plistlib.dump({"Label": "com.sentowl.agent", "ProgramArguments": [sys.executable, COPY, "run"], "StartInterval": HOURS * 3600,
                           "StandardOutPath": "/dev/null", "StandardErrorPath": os.path.join(HOME, "agent.log")}, f)
        subprocess.run(["launchctl", "unload", PLIST], stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        ok = subprocess.run(["launchctl", "load", PLIST], stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL).returncode == 0
    else:
        ok = cron("17 * * * * %s %s run >/dev/null 2>&1" % (sys.executable, COPY))
    return "Sentowl will check this computer every hour." if ok else \
        "It couldn't set up the repeat checks. Run \"python3 %s run\" yourself, or add it to your scheduler." % COPY


def cron(line):
    """Adds our line to this account's scheduled jobs, or removes it if line is empty."""
    try:
        now = subprocess.run(["crontab", "-l"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.decode()
        keep = [l for l in now.splitlines() if COPY not in l] + ([line] if line else [])
        return subprocess.run(["crontab", "-"], input=("\n".join(keep) + "\n").encode(), stderr=subprocess.DEVNULL).returncode == 0
    except OSError:
        return False


def run():
    me = load()
    report = computer.run("computer", computer.Machine())
    send(me["address"], "/agent/report", {"findings": report["findings"], "state": report["state"], "version": VERSION}, me["token"])
    print("Checked. %d to fix. See the report on your Sentowl page." % sum(f["status"] == "problem" for f in report["findings"]))


def protect():
    """Starts the live guard now and at every restart. It may only use the firewall, read logs and pause a miner."""
    if platform.system() != "Linux" or os.geteuid() != 0:
        raise SystemExit("The live guard needs a Linux server, and sudo.")
    load()
    if not shutil.which("nft"):
        raise SystemExit("Install the firewall tool first: sudo apt install nftables   (or: sudo dnf install nftables)")
    if not os.path.isdir("/run/systemd/system"):
        raise SystemExit("This server doesn't use systemd. Keep this running instead: %s %s guard" % (sys.executable, COPY))
    with open(UNIT, "w") as f:
        f.write("""[Unit]
Description=Sentowl live guard
After=network-online.target nftables.service
Wants=network-online.target

[Service]
ExecStart=%s %s guard
Environment=HOME=%s
Restart=always
RestartSec=5
CapabilityBoundingSet=CAP_NET_ADMIN CAP_KILL CAP_DAC_READ_SEARCH
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=%s
PrivateTmp=yes
MemoryMax=300M

[Install]
WantedBy=multi-user.target
""" % (sys.executable, COPY, os.path.expanduser("~"), HOME))
    ok = all(subprocess.run(["systemctl"] + a, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
             for a in (["daemon-reload"], ["enable", "sentowl-guard"], ["restart", "sentowl-guard"]))
    print("The live guard is on. It only watches until you choose Stop attacks on your Sentowl page." if ok else "The live guard couldn't start. See: journalctl -u sentowl-guard")


def live():
    me = load()
    guard.patrol(lambda events, done, status: post(me["address"], "/agent/guard", {"events": events, "done": done, "status": status}, me["token"]),
                 os.path.join(HOME, "guard.json"))


def unblock_all():
    guard.Firewall().clear()
    print("Every block is down. To stop new ones, press Undo everything on your Sentowl page.")


def remove():
    if os.path.exists(UNIT):
        subprocess.run(["systemctl", "disable", "--now", "sentowl-guard"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.remove(UNIT)
        guard.Firewall().remove()
    if platform.system() == "Darwin" and os.path.exists(PLIST):
        subprocess.run(["launchctl", "unload", PLIST], stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        os.remove(PLIST)
    elif platform.system() != "Darwin":
        cron("")
    for p in (SAVED, COPY, os.path.join(HOME, "agent.log"), os.path.join(HOME, "guard.json")):
        if os.path.exists(p):
            os.remove(p)
    print("Sentowl is gone from this computer. Remove it on your Sentowl page too.")


def main():
    a = sys.argv[1:]
    if len(a) == 3 and a[0] == "connect":
        connect(a[1], a[2])
    elif a == ["run"]:
        run()
    elif a == ["protect"]:
        protect()
    elif a == ["guard"]:
        live()
    elif a == ["unblock-all"]:
        unblock_all()
    elif a == ["remove"]:
        remove()
    else:
        raise SystemExit(__doc__)
