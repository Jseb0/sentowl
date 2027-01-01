"""The list of 510 risks, and what Sentowl knows about each one."""
import csv
import datetime as dt
import io
import pkgutil

RISKS = {r["Flaw"]: r for r in csv.DictReader(io.StringIO(pkgutil.get_data(__package__, "risks.csv").decode("utf-8"), newline=""))}
PATROLS = ["Website", "Domain", "Email", "Logins", "Cloud", "Devices", "Network", "Servers", "Code", "AI tools", "Suppliers",
           "Backups", "General"]
ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
ANSWERS = {"sorted", "not_sorted", "unsure", "na"}
# How long an answer counts before Sentowl asks again. Things change, so no answer lasts forever.
LASTS = {"Critical": 90, "High": 90, "Medium": 180, "Low": 365}


# These only look for common signs. Finding nothing is good news, but it isn't proof, so the owner is still asked.
QUICK_LOOK = {"old_parts", "cookies", "outside_scripts", "debug", "injection", "xss", "templates", "loading", "tokens", "csrf", "debug_code",
              "setup", "mining", "preload", "remote", "router", "package_names", "autorun", "private_files",
              "admin_pages", "leaks", "cors", "trust", "oauth", "freeze", "posts", "warnings"}


def patrol(flaw):
    return RISKS[flaw]["Patrol"]


def wanted(flaws, off):
    return any(patrol(f) not in off for f in flaws)


def automatic():
    """{risk: [where Sentowl can check it by itself]}"""
    from . import checks, code, computer, github
    out = {}
    for c in checks.CHECKS:
        for f in c["flaws"]:
            out.setdefault(f, []).append("proven website" if c["deep"] else "website")
    for c in code.CHECKS:
        for f in c["flaws"]:
            out.setdefault(f, []).append("code")
    for c in github.CHECKS:
        for f in c["flaws"]:
            out.setdefault(f, []).append("GitHub")
    for c in computer.CHECKS:
        for f in c["flaws"]:
            out.setdefault(f, []).extend({"mac": "Mac", "linux": "Linux server"}[s] for s in c["systems"])
    out.setdefault("No regular scanning", []).append("website")
    return {k: sorted(set(v)) for k, v in out.items()}


def status(reports, answers, watching=(), hidden=None):
    """Joins what Sentowl saw with what the owner said.

    reports: [(name, report)]   answers: {risk: (answer, date)}
    A problem Sentowl can see always beats an answer, so nobody can tick it away.
    """
    seen = {}
    for name, report in reports:
        for f in report["findings"]:
            for flaw in f["flaws"]:
                kind = "quick" if f["status"] == "ok" and f["id"] in QUICK_LOOK else f["status"]
                seen.setdefault(flaw, []).append((kind, f["title"], name))
    if watching:
        seen.setdefault("No regular scanning", []).append(("ok", "Sentowl checks %s again and again" % watching[0], watching[0]))
    auto, now, out = automatic(), dt.datetime.now(dt.timezone.utc), []
    for flaw, r in RISKS.items():
        got = {s: (t, n) for s, t, n in reversed(seen.get(flaw, []))}
        answer, at = answers.get(flaw, ("", ""))
        old = bool(at) and (now - dt.datetime.fromisoformat(at)).days >= LASTS[r["Risk"]]
        by, note = "", ""
        if "problem" in got:
            state, by, note = "problem", "sentowl", "%s (%s)" % got["problem"]
        elif answer == "not_sorted":
            state, by = "problem", "you"
        elif "ok" in got and not {"look", "unknown", "quick"} & set(got):
            state, by, note = "fine", "sentowl", "%s (%s)" % got["ok"]
        elif answer == "sorted" and not old:
            state, by = "fine", "you"
        elif answer == "na" and not old:
            state, by = "na", "you"
        elif hidden and flaw in hidden and "look" not in got and not answer:
            state, by, note = "na", "setup", hidden[flaw]
        else:
            state = "unknown"
            if "look" in got:
                note = "Worth a look: %s (%s)" % got["look"]
            elif "quick" in got:
                note = "Quick look: %s (%s)" % got["quick"]
        out.append(dict(flaw=flaw, risk=r["Risk"], patrol=r["Patrol"], wrong=r["What goes wrong"], safe=r["General advice"],
                        next=r["Next step after that"], state=state, by=by, note=note, auto=auto.get(flaw, []), person=r["Why it needs a person"],
                        answer=answer, old=old))
    return out


def summary(rows, off):
    table = []
    for p in PATROLS:
        mine = [r for r in rows if r["patrol"] == p]
        table.append(dict(name=p, on=p not in off, total=len(mine), auto=sum(bool(r["auto"]) for r in mine),
                          **{s: sum(r["state"] == s for r in mine) for s in ("problem", "fine", "na", "unknown")},
                          seen=sum(r["state"] == "fine" and r["by"] == "sentowl" for r in mine)))
    return table
