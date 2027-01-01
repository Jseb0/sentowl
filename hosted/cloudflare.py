"""Stops attackers in front of a website, through the customer's own Cloudflare account.

It may do three things: block an address, undo that, and switch Cloudflare's attack mode on and back off.
"""
import datetime as dt
import ipaddress
import json
import re
import urllib.error
import urllib.parse
import urllib.request

from sentowl.guard import BAIT, EXPLOIT, LOGIN, tidy

API = "https://api.cloudflare.com/client/v4"
SHAPE = re.compile(r"^[A-Za-z0-9_-]{30,200}$")
LEVELS = ("off", "essentially_off", "low", "medium", "high", "under_attack")


class Trouble(ValueError):
    pass


class Cloudflare:
    def __init__(self, token):
        self.token = token

    def ask(self, method, path, data=None):
        req = urllib.request.Request(API + path, None if data is None else json.dumps(data).encode(), method=method,
                                     headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json", "User-Agent": "Sentowl"})
        try:
            with urllib.request.urlopen(req, timeout=25) as r:
                return json.loads(r.read(5_000_000))
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise Trouble("Cloudflare said no. The key may be missing a permission, or it may have run out.")
            if e.code == 404 and method == "DELETE":
                return {}
            try:
                why = json.loads(e.read(20_000))["errors"][0]["message"]
            except (ValueError, KeyError, IndexError, TypeError):
                why = ""
            raise Trouble("Cloudflare couldn't do that%s" % (": " + tidy(why, 120) if why else "."))
        except (OSError, ValueError):
            raise Trouble("Cloudflare couldn't be reached.")

    def sites(self):
        """[(id, name)] of the sites this key can use."""
        return [(z["id"], z["name"]) for z in self.ask("GET", "/zones?status=active&per_page=20").get("result") or [] if re.match(r"^[0-9a-f]{32}$", str(z.get("id")))]

    def block(self, zone, ip, note):
        a = ipaddress.ip_address(ip)
        got = self.ask("POST", "/zones/%s/firewall/access_rules/rules" % zone,
                       {"mode": "block", "configuration": {"target": "ip" if a.version == 4 else "ip6", "value": a.exploded if a.version == 6 else str(a)}, "notes": note[:200]})
        return str(got["result"]["id"])

    def unblock(self, zone, rule):
        self.ask("DELETE", "/zones/%s/firewall/access_rules/rules/%s" % (zone, urllib.parse.quote(rule, safe="")))

    def level(self, zone):
        got = str(self.ask("GET", "/zones/%s/settings/security_level" % zone)["result"]["value"])
        return got if got in LEVELS else "medium"

    def set_level(self, zone, value):
        if value not in LEVELS:
            raise Trouble("That isn't a Cloudflare security level.")
        self.ask("PATCH", "/zones/%s/settings/security_level" % zone, {"value": value})

    def visitors(self, zone, minutes=5):
        """What visitors did in the last few minutes, grouped by address."""
        now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0) - dt.timedelta(minutes=1)
        when = {"datetime_geq": (now - dt.timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z"), "datetime_lt": now.isoformat().replace("+00:00", "Z")}
        query = """query($zone: string!, $when: ZoneHttpRequestsAdaptiveGroupsFilter_InputObject!) { viewer { zones(filter: {zoneTag: $zone}) {
          top: httpRequestsAdaptiveGroups(limit: 100, filter: $when, orderBy: [count_DESC]) { count dimensions { clientIP } }
          pages: httpRequestsAdaptiveGroups(limit: 1000, filter: $when, orderBy: [count_DESC]) { count dimensions { clientIP clientRequestPath clientRequestHTTPMethodName edgeResponseStatus } }
        } } }"""
        got = self.ask("POST", "/graphql", {"query": query, "variables": {"zone": zone, "when": when}})
        zones = ((got.get("data") or {}).get("viewer") or {}).get("zones") or []
        if got.get("errors") or not zones:
            raise Trouble("Cloudflare wouldn't share who's visiting. This plan or key may not allow it.")
        return zones[0].get("top") or [], zones[0].get("pages") or []


def spot(top, pages, minutes, usual):
    """Turns Cloudflare's numbers into the same events the server guard makes. Returns (events, requests a minute)."""
    events, bait, bad, tries = [], {}, {}, {}

    def add(kind, ip, detail, sure=True):
        events.append(dict(kind=kind, ip=ip, detail=tidy(detail, 300), sure=sure))
    total = sum(int(r["count"]) for r in top) / minutes
    for r in top:
        ip, rate = r["dimensions"]["clientIP"], int(r["count"]) / minutes
        if rate >= 1000:
            add("web_flood", ip, "About %d requests a minute." % rate)
    for r in pages:
        d = r["dimensions"]
        ip, path, n = d["clientIP"], str(d["clientRequestPath"])[:1000], int(r["count"])
        plain = urllib.parse.unquote_plus(path)
        if BAIT.search(plain):
            bait.setdefault(ip, set()).add(plain[:100])
        if EXPLOIT.search(plain) or EXPLOIT.search(path):
            bad.setdefault(ip, []).append(plain)
        if d["clientRequestHTTPMethodName"] == "POST" and LOGIN.search(plain) and int(d["edgeResponseStatus"]) not in (302, 303):
            tries[ip] = tries.get(ip, 0) + n
    for ip, paths in bait.items():
        if len(paths) >= 3:
            add("web_probe", ip, "Asked for %d pages like %s." % (len(paths), ", ".join(tidy(p, 40) for p in sorted(paths)[:3])), len(paths) >= 5)
    for ip, paths in bad.items():
        add("web_exploit", ip, "%d harmful requests, like %s" % (len(paths), tidy(paths[0], 100)), len(paths) >= 3)
    for ip, n in tries.items():
        if n / minutes >= 2.5:
            add("web_login_guess", ip, "%d login tries in %d minutes." % (n, minutes), n / minutes >= 6)
    if usual is not None and total > 3000 and total > 10 * max(usual, 50) and len(top) > 50:
        add("web_flood_many", "", "About %d requests a minute from more than %d addresses. Normal is about %d." % (total, len(top), usual))
    return events, total
