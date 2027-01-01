"""The computer patrol. Checks the Mac or Linux server that Sentowl is running on.

It only reads settings. It never changes anything, and never reads your documents.
"""
import base64
import datetime as dt
import email.utils
import glob
import http.client
import json
import os
import platform
import re
import socket
import stat
import subprocess
from concurrent.futures import ThreadPoolExecutor

from .catalog import patrol, wanted
from .checks import RISKS, finding
from .net import NetError, tls_context

REMOTE = ["AnyDesk", "TeamViewer", "ScreenConnect", "ConnectWise", "RustDesk", "Splashtop", "LogMeIn", "UltraViewer", "Supremo",
          "Ammyy", "Atera", "NetSupport", "RemotePC", "Zoho Assist"]
MINERS = ["xmrig", "xmr-stak", "minerd", "cpuminer", "ethminer", "kdevtmpfsi", "kinsing", "nbminer", "lolminer"]
DATABASES = {3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch", 1433: "SQL Server", 11211: "Memcached"}
SERVICES = {21: "FTP", 22: "remote login (SSH)", 23: "Telnet", 139: "file sharing", 445: "file sharing", 548: "file sharing", 631: "printer sharing",
            2049: "file sharing (NFS)", 2375: "Docker controls", 3283: "Apple Remote Desktop", 3389: "Remote Desktop", 5900: "screen sharing"}


class Machine:
    """Everything the checks read goes through here, so the tests can pretend to be any computer."""

    def __init__(self, root="/", home=None):
        self.root, self.home = root, home or os.path.expanduser("~")
        self.system = {"Darwin": "mac", "Linux": "linux"}.get(platform.system(), "other")
        self.state = {}

    def run(self, *cmd, timeout=40):
        env = dict(os.environ, LC_ALL="C", PATH="/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/sbin:/usr/local/bin")
        try:
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=timeout, env=env)
        except (OSError, subprocess.SubprocessError):
            raise NetError("This computer wouldn't answer that question.")
        return p.stdout.decode("utf-8", "replace")

    def path(self, p):
        return os.path.join(self.home, p[2:]) if p.startswith("~/") else os.path.join(self.root, p.lstrip("/"))

    def read(self, p):
        try:
            with open(self.path(p), encoding="utf-8", errors="replace") as f:
                return f.read(2_000_000)
        except FileNotFoundError:
            return ""
        except OSError:
            raise NetError("Sentowl isn't allowed to read %s." % p)

    def list(self, p):
        try:
            return sorted(n for n in os.listdir(self.path(p)) if not n.startswith("."))
        except OSError:
            return []

    def disk(self):
        st = os.statvfs(self.root)
        return 100 * (1 - st.f_bavail / max(st.f_blocks, 1))

    def user(self):
        return self.run("id", "-un").strip()

    def clock(self):
        """Seconds between this computer's clock and the real time."""
        try:
            c = http.client.HTTPSConnection("www.cloudflare.com", timeout=8, context=tls_context())
            c.request("HEAD", "/")
            real = email.utils.parsedate_to_datetime(c.getresponse().getheader("Date"))
            c.close()
        except (OSError, TypeError, ValueError, http.client.HTTPException):
            raise NetError("The real time couldn't be looked up.")
        return abs((dt.datetime.now(dt.timezone.utc) - real).total_seconds())

    def router_opens_doors(self):
        """Asks the router the standard UPnP question and waits two seconds for a yes."""
        ask = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n"
               "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n").encode()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(2)
            s.sendto(ask, ("239.255.255.250", 1900))
            return b"200" in s.recv(2000)[:20]
        except socket.timeout:
            return False
        except OSError:
            raise NetError("The network wouldn't let Sentowl ask the router.")
        finally:
            s.close()

    def listening(self):
        """Port numbers that other computers could reach."""
        out = set()
        if self.system == "mac":
            for line in self.run("netstat", "-an", "-p", "tcp").splitlines():
                m = re.match(r"tcp\S*\s+\d+\s+\d+\s+(\S+)\.(\d+)\s.*LISTEN", line)
                if m and not m.group(1).startswith(("127.", "::1", "fe80::1")):
                    out.add(int(m.group(2)))
            return out
        for name in ("/proc/net/tcp", "/proc/net/tcp6"):
            for line in self.read(name).splitlines()[1:]:
                col = line.split()
                addr, port = col[1].split(":")
                if col[3] == "0A" and not addr.endswith("7F") and addr != "0100007F" and addr != "0" * 24 + "01000000":
                    out.add(int(port, 16))
        return out


CHECKS = []


def check(name, systems, *flaws):
    def wrap(fn):
        CHECKS.append(dict(fn=fn, name=name, flaws=list(flaws), systems=systems.split()))
        return fn
    return wrap


def make(id, flaw, status, title, found="", risk="", why="", fix="", after=""):
    return finding(id, patrol(flaw), status, title, found, risk, why, fix, after, [flaw])


# ---- Both ---------------------------------------------------------------
@check("Disk encryption", "mac linux", "Devices not encrypted")
def encryption(m):
    f = "Devices not encrypted"
    if m.system == "mac":
        out = m.run("fdesetup", "status")
        if "is On" not in out and "is Off" not in out:
            raise NetError("FileVault didn't say whether it's on.")
        on = "is On" in out
    else:
        out = m.run("lsblk", "-nro", "TYPE")
        if "disk" not in out.split() and "crypt" not in out.split():
            raise NetError("The disk isn't visible from here.")
        on = "crypt" in out.split()
        if not on:
            return make("encryption", f, "look", "This server's disk isn't encrypted", "", "Medium",
                        "If you rent the server, your host may already encrypt it underneath.", "Check with your host.")
    if on:
        return make("encryption", f, "ok", "The disk is encrypted")
    return make("encryption", f, "problem", "This Mac's disk isn't encrypted", "FileVault is off.", "High",
                "Anyone who steals it can read everything on it.", "Turn on FileVault in System Settings, under Privacy & Security.",
                "Keep the recovery key somewhere that isn't this Mac.")


@check("Free space", "mac linux", "Storage fills up")
def space(m):
    used = m.disk()
    if used < 80:
        return make("space", "Storage fills up", "ok", "There's plenty of free space", "%d%% used." % used)
    bad = used >= 95
    return make("space", "Storage fills up", "problem" if bad else "look", "The disk is nearly full" if bad else "The disk is filling up",
                "%d%% used." % used, "High" if bad else "Medium", "When it's full, apps crash and updates and backups fail.",
                "Delete or move big files you don't need.")


@check("Clock", "mac linux", "Clocks don't match")
def clock(m):
    off = m.clock()
    if off < 60:
        return make("clock", "Clocks don't match", "ok", "The clock is right")
    return make("clock", "Clocks don't match", "problem", "The clock is wrong", "It's out by %d seconds." % off, "Low",
                "Logins can fail, and you can't tell when things happened.", "Set the time automatically in the date and time settings.")


@check("Remote-control tools", "mac linux", "Fake IT support")
def remote(m):
    places = m.list("/Applications") + m.list("~/Applications") if m.system == "mac" else []
    text = "\n".join(places) + "\n" + m.run("ps", "-axo", "comm")
    got = sorted({r for r in REMOTE if r.lower() in text.lower()})
    m.state["remote_tools"] = got
    if not got:
        return make("remote", "Fake IT support", "ok", "No remote-control apps found")
    return make("remote", "Fake IT support", "look", "Remote-control apps are installed", ", ".join(got) + ".", "High",
                "Fake IT support asks people to install these, then takes over the computer.",
                "If you didn't install it yourself, remove it and change your passwords from another device.")


@check("Crypto mining", "mac linux", "Hidden crypto mining")
def mining(m):
    text = m.run("ps", "-axo", "comm").lower()
    got = sorted({x for x in MINERS if x in text})
    if got:
        return make("mining", "Hidden crypto mining", "problem", "A crypto miner is running here", ", ".join(got) + ".", "Critical",
                    "If you didn't start it, someone else is using this computer.", "Take it offline and find out how it got in.",
                    "Rebuild it from a clean copy. Change every password it held.")
    return make("mining", "Hidden crypto mining", "ok", "No well-known crypto miners are running")


@check("Open doors on this computer", "mac linux", "Services nobody needs", "Database open to the internet", "Container controls left open")
def doors(m):
    ports = m.listening()
    dbs = ["%s (port %d)" % (DATABASES[p], p) for p in sorted(ports) if p in DATABASES]
    other = ["%s (port %d)" % (SERVICES[p], p) for p in sorted(ports) if p in SERVICES and p != 2375]
    m.state["listening"] = sorted("%s (port %d)" % ({**DATABASES, **SERVICES}[p], p) for p in ports if p in DATABASES or p in SERVICES)
    out = []
    f = "Database open to the internet"
    out.append(make("db_listening", f, "problem", "A database here accepts connections from other computers", ", ".join(dbs) + ".", "High",
                    "Unless a firewall blocks it, anyone on the same network can try to get in.",
                    "Set it to listen on 127.0.0.1 only, or block the port in your firewall.") if dbs
               else make("db_listening", f, "ok", "No databases here accept outside connections"))
    f = "Container controls left open"
    out.append(make("docker_listening", f, "problem", "Docker's controls accept connections from other computers", "Port 2375.", "Critical",
                    "Anyone who reaches it controls the whole computer.", "Turn off Docker's network access, or allow only secure connections.")
               if 2375 in ports else make("docker_listening", f, "ok", "Docker's controls aren't open to other computers"))
    f = "Services nobody needs"
    out.append(make("services", f, "look", "Other computers can connect to this one", ", ".join(other) + ".", "Medium",
                    "Each one is another way in.", "Turn off any you don't use, in Sharing settings or your firewall.") if other
               else make("services", f, "ok", "No common sharing services are switched on"))
    return out


@check("Login keys", "mac linux", "Stolen server login keys")
def ssh_keys(m):
    bare = []
    for name in m.list("~/.ssh"):
        try:
            text = m.read("~/.ssh/" + name)
        except NetError:
            continue
        if "PRIVATE KEY-----" not in text:
            continue
        if "BEGIN OPENSSH" in text:
            try:
                raw = base64.b64decode("".join(l for l in text.splitlines() if "-----" not in l))
                locked = not raw[15:].startswith(b"\0\0\0\x04none")
            except ValueError:
                continue
        else:
            locked = "ENCRYPTED" in text
        if not locked:
            bare.append(name)
    if bare:
        return make("ssh_keys", "Stolen server login keys", "problem", "Some login keys have no password", ", ".join(bare) + ".", "Medium",
                    "Anyone who copies the file can log in to your servers and GitHub.",
                    "Add a password to each one with: ssh-keygen -p -f ~/.ssh/NAME", "Delete keys you no longer use.")
    return make("ssh_keys", "Stolen server login keys", "ok", "No unprotected login keys found")


@check("Private file settings", "mac linux", "Wrong file permissions")
def permissions(m):
    bad = []
    watch = ["/etc/passwd", "/etc/sudoers", "/etc/shadow"] + ["~/.ssh/" + n for n in m.list("~/.ssh") if not n.endswith(".pub")] + ["~/.aws/credentials", "~/.netrc"]
    for p in watch:
        try:
            mode = os.stat(m.path(p)).st_mode
        except OSError:
            continue
        private = p.startswith("~") and not p.endswith(("known_hosts", "config", "authorized_keys", "known_hosts.old"))
        if mode & stat.S_IWOTH or ((private or p.endswith("shadow")) and mode & stat.S_IROTH):
            bad.append(p)
    if bad:
        return make("permissions", "Wrong file permissions", "problem", "Private files can be opened by other accounts", ", ".join(bad) + ".", "High",
                    "Any program or person on this computer could read or change them.", "Run chmod 600 on each of your own files listed here.")
    return make("permissions", "Wrong file permissions", "ok", "Key private files are locked to their owner")


@check("Jobs that start by themselves", "mac linux", "Hidden scheduled jobs")
def jobs(m):
    places = ["~/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons"] if m.system == "mac" else \
        ["/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/systemd/system"]
    got = [n for p in places for n in m.list(p) if m.system == "mac" or p != "/etc/systemd/system" or n.endswith((".timer", ".service"))]
    try:
        got += ["your crontab: " + l.strip()[:80] for l in m.run("crontab", "-l").splitlines() if re.match(r"\s*[@\d*]", l)]
    except NetError:
        pass
    m.state["jobs"] = sorted(got)
    return make("jobs", "Hidden scheduled jobs", "ok", "Sentowl knows your %d background jobs" % len(got), "You'll get an alert if a new one appears.")


@check("Admin accounts", "mac linux", "Surprise admin account")
def admins(m):
    if m.system == "mac":
        out = m.run("dscl", ".", "-read", "/Groups/admin", "GroupMembership")
        if "GroupMembership:" not in out:
            raise NetError("The list of admins wasn't available.")
        names = set(out.split("GroupMembership:")[1].split())
    else:
        names = {l.split(":")[0] for l in m.read("/etc/passwd").splitlines() if l.count(":") >= 6 and l.split(":")[2] == "0"}
        for l in m.read("/etc/group").splitlines():
            if l.split(":")[0] in ("sudo", "wheel", "admin") and l.count(":") >= 3:
                names |= {x for x in l.split(":")[3].split(",") if x}
        if not names:
            raise NetError("The list of admins wasn't available.")
        fake = [l.split(":")[0] for l in m.read("/etc/passwd").splitlines() if l.count(":") >= 6 and l.split(":")[2] == "0" and l.split(":")[0] != "root"]
        if fake:
            m.state["admins"] = sorted(names)
            return make("admins", "Surprise admin account", "problem", "Another account has full control like root", ", ".join(fake) + ".", "Critical",
                        "This is a common way for hackers to keep their access.", "If you don't know why it's there, treat the server as hacked.")
    m.state["admins"] = sorted(names)
    return make("admins", "Surprise admin account", "ok", "Sentowl knows who the admins are", "%s. You'll get an alert if a new one appears." % ", ".join(sorted(names)))


@check("AI plug-ins", "mac linux", "Unsafe AI plug-ins and connectors")
def ai_plugins(m):
    names = set()
    for p in ("~/Library/Application Support/Claude/claude_desktop_config.json", "~/.claude.json", "~/.cursor/mcp.json", "~/.codeium/windsurf/mcp_config.json"):
        try:
            got = json.loads(m.read(p) or "{}").get("mcpServers", {})
            names |= set(got)
        except (ValueError, AttributeError, TypeError, NetError):
            continue
    m.state["ai_plugins"] = sorted(names)
    f = "Unsafe AI plug-ins and connectors"
    if names:
        return make("ai_plugins", f, "look", "Your AI tools have plug-ins that can act for you", ", ".join(sorted(names)[:8]) + ".", "High",
                    "A bad plug-in can read your files or use your accounts.", "Remove any you don't use or don't recognise.")
    return make("ai_plugins", f, "ok", "No extra AI plug-ins found", "This covers Claude, Cursor and Windsurf.")


@check("Code editor add-ons", "mac linux", "Bad code editor add-ons")
def editor(m):
    got = {re.sub(r"-\d+\.\d+.*$", "", n) for p in ("~/.vscode/extensions", "~/.vscode-insiders/extensions", "~/.cursor/extensions", "~/.vscode-server/extensions")
           for n in m.list(p) if not n.endswith(".json")}
    m.state["editor"] = sorted(got)
    return make("editor", "Bad code editor add-ons", "ok", "Sentowl knows your %d code editor add-ons" % len(got) if got else "No code editor add-ons found",
                "You'll get an alert if a new one appears." if got else "This covers VS Code and Cursor.")


@check("Router", "mac linux", "Router opens doors by itself (UPnP)")
def router(m):
    f = "Router opens doors by itself (UPnP)"
    if m.router_opens_doors():
        return make("router", f, "problem", "Your router lets devices open doors to the internet", "UPnP is switched on.", "Medium",
                    "Any infected device can quietly make itself reachable by strangers.", "Turn off UPnP in your router's settings.",
                    "If a game or camera stops working, open only the one port it needs.")
    return make("router", f, "ok", "The router didn't offer to open doors by itself")


# ---- Mac only -----------------------------------------------------------
@check("Mac protection", "mac", "No malware protection")
def protection(m):
    off, fix = [], []
    if "disabled" in m.run("spctl", "--status"):
        off.append("Gatekeeper, which blocks unknown apps")
        fix.append("Turn Gatekeeper back on with: sudo spctl --master-enable")
    if "disabled" in m.run("csrutil", "status"):
        off.append("System Integrity Protection, which guards macOS itself")
        fix.append("To turn System Integrity Protection back on, start the Mac in Recovery, open Terminal there and type: csrutil enable")
    if off:
        return make("protection", "No malware protection", "problem", "Some of your Mac's built-in protection is off", "; ".join(off) + ".", "High",
                    "Harmful apps can install more easily.", ". ".join(fix))
    return make("protection", "No malware protection", "ok", "Your Mac's built-in protection is on")


@check("Mac firewall", "mac", "Device settings quietly change")
def firewall(m):
    out = m.run("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate")
    if "enabled" in out or "State = 2" in out:
        return make("firewall", "Device settings quietly change", "ok", "The firewall is on", "You'll get an alert if it's switched off.")
    if "disabled" not in out:
        raise NetError("The firewall didn't say whether it's on.")
    return make("firewall", "Device settings quietly change", "problem", "The firewall is off", "", "Medium",
                "On shared Wi-Fi, other people can reach anything you've left open.", "Turn it on in System Settings, under Network, then Firewall.")


@check("Mac updates", "mac", "Missing updates")
def mac_updates(m):
    out = m.run("defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate", "LastUpdatesAvailable").strip()
    if not out.isdigit():
        raise NetError("Your Mac hasn't looked for updates yet.")
    n = int(out)
    if n:
        return make("updates", "Missing updates", "problem", "Your Mac has updates waiting", "%d waiting." % n, "High",
                    "Updates often close holes that are already being used.", "Install them in System Settings, under General, then Software Update.",
                    "Turn on automatic updates.")
    return make("updates", "Missing updates", "ok", "No Mac updates are waiting", "Based on the last time your Mac looked.")


@check("macOS version", "mac", "Unsupported software")
def version(m):
    v = m.run("sw_vers", "-productVersion").strip()
    if not re.match(r"\d+", v):
        raise NetError("The macOS version wasn't available.")
    major = int(v.split(".")[0])
    if major < 14:
        return make("version", "Unsupported software", "problem", "This version of macOS no longer gets security fixes", "You have macOS %s." % v, "High",
                    "New holes stay open for good.", "Update to a newer macOS. If this Mac can't, plan to replace it.")
    if major == 14:
        return make("version", "Unsupported software", "look", "This version of macOS is at the end of its life", "You have macOS %s." % v, "Medium",
                    "Apple usually fixes only its three newest versions.", "Update to a newer macOS.")
    return make("version", "Unsupported software", "ok", "Your macOS version is recent enough", "macOS %s." % v)


@check("Everyday account", "mac", "Everyone is an admin")
def everyday(m):
    if "admin" in m.run("id", "-Gn").split():
        return make("everyday", "Everyone is an admin", "look", "Your everyday account is an admin", "", "Medium",
                    "If you open something harmful, it gets more power.", "Make a separate admin account and turn yours into a standard one.")
    return make("everyday", "Everyone is an admin", "ok", "Your everyday account isn't an admin")


@check("Screen lock", "mac", "Unlocked screens")
def screen(m):
    out = m.run("sysadminctl", "-screenLock", "status")
    hit = re.search(r"delay is (\d+|immediate)", out)
    if "is off" in out or (hit and hit.group(1).isdigit() and int(hit.group(1)) > 300):
        return make("screen", "Unlocked screens", "problem", "The screen stays unlocked too long", "", "Medium",
                    "Anyone who walks past can use your Mac.", "In System Settings, under Lock Screen, ask for the password immediately.")
    if not hit:
        raise NetError("Your Mac didn't say when the screen locks.")
    return make("screen", "Unlocked screens", "ok", "The screen asks for a password when it wakes")


@check("Browser add-ons", "mac", "Bad browser extensions")
def extensions(m):
    names, strong = set(), set()
    base = "~/Library/Application Support/"
    for browser in ("Google/Chrome", "BraveSoftware/Brave-Browser", "Microsoft Edge"):
        for path in glob.glob(m.path(base + browser) + "/*/Extensions/*/*/manifest.json"):
            try:
                with open(path, encoding="utf-8") as f:
                    d = json.load(f)
                name = str(d.get("name", ""))
                if name.startswith("__MSG_"):
                    key = name[6:-2].lower()
                    with open(os.path.join(os.path.dirname(path), "_locales", d.get("default_locale", "en"), "messages.json"), encoding="utf-8") as f:
                        name = {k.lower(): v for k, v in json.load(f).items()}[key]["message"]
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                name, d = path.split("/Extensions/")[1].split("/")[0], {}
            names.add(name)
            asks = [str(x) for x in (d.get("permissions") or []) + (d.get("host_permissions") or [])]
            if any(x in ("<all_urls>", "*://*/*", "http://*/*", "https://*/*") for x in asks):
                strong.add(name)
    m.state["extensions"] = sorted(names)
    if strong:
        return make("extensions", "Bad browser extensions", "look", "Some browser add-ons can read every page you open", ", ".join(sorted(strong)[:8]) + ".", "High",
                    "That includes your bank and email. Add-ons are sometimes sold to criminals later.", "Remove any you don't really need.")
    return make("extensions", "Bad browser extensions", "ok", "No browser add-on can read every page you open", "This covers Chrome, Brave and Edge.")


@check("Who manages this Mac", "mac", "Device joined to unknown management")
def managed(m):
    out = m.run("profiles", "status", "-type", "enrollment")
    if "MDM enrollment:" not in out:
        raise NetError("Your Mac didn't say whether it's managed.")
    yes = bool(re.search(r"MDM enrollment:\s*Yes", out))
    m.state["managed"] = ["yes"] if yes else []
    if yes:
        return make("managed", "Device joined to unknown management", "look", "An organisation manages this Mac", "", "High",
                    "They can install apps and change settings. That's normal on a work Mac.", "If you don't know who it is, back up your files and erase the Mac.")
    return make("managed", "Device joined to unknown management", "ok", "Nobody else manages this Mac")


@check("Mac backup", "mac", "Backups quietly failing")
def time_machine(m):
    out = m.run("tmutil", "destinationinfo")
    if "No destinations" in out:
        return make("time_machine", "Backups quietly failing", "look", "Time Machine isn't set up", "", "High",
                    "If this Mac breaks or is stolen, anything kept only here is gone.",
                    "Plug in a drive and turn on Time Machine, unless you back up another way.")
    if "Name" not in out:
        raise NetError("Time Machine didn't answer.")
    try:
        last = m.run("tmutil", "latestbackup")
    except NetError:
        last = ""
    hit = re.search(r"(\d{4}-\d\d-\d\d)-\d{6}", last)
    if not hit:
        raise NetError("Time Machine is set up, but it wouldn't say when it last worked.")
    days = (dt.date.today() - dt.date.fromisoformat(hit.group(1))).days
    if days > 7:
        return make("time_machine", "Backups quietly failing", "problem", "Your last backup was %d days ago" % days, "", "High",
                    "Anything newer would be lost.", "Plug in the backup drive and run a backup now.", "Open a file from the backup to check it works.")
    return make("time_machine", "Backups quietly failing", "ok", "Your Mac backed up in the last week")


@check("Wi-Fi security", "mac", "Weak Wi-Fi", "Public Wi-Fi")
def wifi(m):
    out = m.run("system_profiler", "SPAirPortDataType", timeout=60)
    if "Current Network Information" not in out:
        return None
    hit = re.search(r"Security:\s*(.+)", out.split("Current Network Information")[1])
    if not hit:
        raise NetError("Your Mac didn't say how the Wi-Fi is protected.")
    kind = hit.group(1).strip()
    if kind.lower() in ("none", "open"):
        return [make("open_wifi", "Public Wi-Fi", "problem", "You're on Wi-Fi with no password", "", "Low", "Strangers share this network with you.",
                     "Use your phone's hotspot for anything important.")]
    bad = "WEP" in kind or kind.startswith("WPA ") or kind == "WPA Personal"
    return [make("weak_wifi", "Weak Wi-Fi", "problem", "Your Wi-Fi uses old protection", kind + ".", "High", "Someone nearby can break it in minutes.",
                 "Change it to WPA2 or WPA3 in your router's settings.") if bad else make("weak_wifi", "Weak Wi-Fi", "ok", "Your Wi-Fi uses modern protection", kind + "."),
            make("open_wifi", "Public Wi-Fi", "ok", "You're not on open Wi-Fi")]


# ---- Linux servers only -------------------------------------------------
def sshd(m):
    """The server's login settings, or None if nobody can log in over SSH."""
    main = m.read("/etc/ssh/sshd_config")
    if not main:
        return None
    text = ""
    for line in main.splitlines():
        if re.match(r"\s*Include\s", line, re.I):
            text += "".join(m.read("/etc/ssh/sshd_config.d/" + n) + "\n" for n in m.list("/etc/ssh/sshd_config.d") if n.endswith(".conf"))
        else:
            text += line + "\n"
    got = {}
    for line in text.splitlines():
        part = line.split("#")[0].replace("=", " ").split()
        if part and part[0].lower() == "match":
            break
        if len(part) > 1:
            got.setdefault(part[0].lower(), part[1].lower())  # the first one wins
    return got


@check("Password logins", "linux", "Server accepts password logins")
def password_logins(m):
    got = sshd(m)
    if got is None:
        return None
    f = "Server accepts password logins"
    if got.get("passwordauthentication", "yes") == "yes":
        return make("password_logins", f, "problem", "This server lets people log in with a password", "", "High",
                    "Bots guess passwords on every server, all day.", "Set up login keys first and test them. Then set PasswordAuthentication no.",
                    "Check the login history for names you don't know.")
    return make("password_logins", f, "ok", "This server only accepts login keys")


@check("Main admin login", "linux", "Main admin can log in directly")
def root_login(m):
    got = sshd(m)
    if got is None:
        return None
    f = "Main admin can log in directly"
    if got.get("permitrootlogin") == "yes":
        return make("root_login", f, "problem", "The main admin account can log in from outside", "", "High",
                    "Every attacker already knows its name.", "Log in as yourself, then set PermitRootLogin no.")
    return make("root_login", f, "ok", "The main admin can't log in with a password")


@check("Server updates", "linux", "Missing updates")
def linux_updates(m):
    out = m.run("apt-get", "-s", "-o", "Debug::NoLocking=true", "upgrade", timeout=90)
    if "newly installed" not in out:
        raise NetError("Sentowl can only check updates on Ubuntu and Debian so far.")
    got = [l.split()[1] for l in out.splitlines() if l.startswith("Inst ") and "-security" in l.lower()]
    if got:
        return make("updates", "Missing updates", "problem", "Security updates are waiting", "%d waiting, including %s." % (len(got), ", ".join(got[:4])), "Critical",
                    "Attackers use known holes within days.", "Run: sudo apt update && sudo apt upgrade", "Turn on unattended-upgrades so it happens by itself.")
    return make("updates", "Missing updates", "ok", "No security updates are waiting", "Based on the last time this server looked.")


@check("Waiting for a restart", "linux", "Updated but never restarted")
def restart(m):
    if os.path.exists(m.path("/var/run/reboot-required")):
        return make("restart", "Updated but never restarted", "problem", "This server needs a restart", "", "Medium",
                    "The fixes are installed, but the old version is still running.", "Restart it at a quiet time.")
    return make("restart", "Updated but never restarted", "ok", "No restart is waiting")


@check("Hidden malware hook", "linux", "Deeply hidden malware (rootkit)")
def preload(m):
    text = m.read("/etc/ld.so.preload").strip()
    f = "Deeply hidden malware (rootkit)"
    if text:
        return make("preload", f, "look", "Something loads itself into every program", text[:120] + ".", "Critical",
                    "A few real tools do this, but so does malware that hides itself.", "Find out what it is. If nobody knows, treat the server as hacked.")
    return make("preload", f, "ok", "Nothing loads itself into every program", "This is one common trick, not a full malware scan.")


def run(name, m, off=()):
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")

    def one(c):
        try:
            got = c["fn"](m)
        except NetError as e:
            got = finding(c["fn"].__name__, patrol(c["flaws"][0]), "unknown", c["name"], str(e), flaws=c["flaws"])
        except Exception as e:  # a broken check must never look like a pass
            got = finding(c["fn"].__name__, patrol(c["flaws"][0]), "unknown", c["name"],
                          "This check hit a problem (%s)." % e.__class__.__name__, flaws=c["flaws"])
        return got if isinstance(got, list) else [got] if got else []
    with ThreadPoolExecutor(6) as pool:
        out = [f for group in pool.map(one, [c for c in CHECKS if m.system in c["systems"] and wanted(c["flaws"], off)]) for f in group]
    out = [f for f in out if wanted(f["flaws"], off)]
    if m.system == "other":
        out = [finding("system", "Devices", "unknown", "This computer", "Sentowl can check Macs and Linux servers so far, not Windows.")]
    order = {"problem": 0, "look": 1, "unknown": 2, "ok": 3}
    out.sort(key=lambda r: (order[r["status"]], RISKS.index(r["risk"]) if r["risk"] else 9, r["title"]))
    return dict(host=name, domain=name, proven=True, off=sorted(off), findings=out, state=m.state, down=False, at=now, locked=[])
