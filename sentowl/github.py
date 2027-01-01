"""The GitHub patrol. Reads your account with a read-only key and runs the code patrol on every project.

It only asks GitHub questions. It never changes anything, and never comments or writes.
Projects are copied to a temporary folder to be read, then deleted.
"""
import base64
import datetime as dt
import json
import os
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from . import code
from .catalog import patrol, wanted
from .checks import RISKS, finding
from .net import AGENT, NetError, tls_context

MAX_REPOS, MAX_KB = 50, 300_000
KEY_PAGE = ("https://github.com/settings/personal-access-tokens/new?name=Sentowl&description=Read-only+security+checks&expires_in=90"
            "&contents=read&administration=read&issues=read&vulnerability_alerts=read&secret_scanning_alerts=read&security_events=read&keys=read")


class SameHostOnly(urllib.request.HTTPRedirectHandler):
    """Never lets a redirect carry the key to another website."""

    def redirect_request(self, req, fp, status, msg, headers, url):
        if urllib.parse.urlsplit(url)[:2] != ("https", "api.github.com"):
            raise NetError("GitHub sent Sentowl somewhere unexpected.")
        return super().redirect_request(req, fp, status, msg, headers, url)


class GitHub:
    def __init__(self, key):
        self.key = key

    def get(self, path, **ask):
        """Returns (status, answer). The answer is None if GitHub said no."""
        url = "https://api.github.com" + path + ("?" + urllib.parse.urlencode(ask) if ask else "")
        req = urllib.request.Request(url, headers={"Authorization": "Bearer " + self.key, "User-Agent": AGENT,
                                                   "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=tls_context()), SameHostOnly())
        try:
            with opener.open(req, timeout=25) as r:
                body = r.read(20_000_000)
                return r.status, json.loads(body) if body else None
        except urllib.error.HTTPError as e:
            if e.code == 401:
                raise NetError("GitHub didn't accept the key. It may have run out. Remove GitHub and connect it again.")
            if e.code >= 500 or e.code == 429 or e.headers.get("x-ratelimit-remaining") == "0":
                raise NetError("GitHub is busy. Try again later.")
            return e.code, None
        except (OSError, ValueError):
            raise NetError("GitHub couldn't be reached. Try again later.")

    def pages(self, path, most=3, **ask):
        out = []
        for n in range(1, most + 1):
            status, got = self.get(path, per_page=100, page=n, **ask)
            if status != 200 or not isinstance(got, list):
                return out if n > 1 else None
            out += got
            if len(got) < 100:
                break
        return out

    def copy(self, repo, folder):
        """Copies a project, with its history. The key is passed privately, and isn't saved in the copy."""
        login = base64.b64encode(("x-access-token:" + self.key).encode()).decode()
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1", GIT_CONFIG_COUNT="3",
                   GIT_CONFIG_KEY_0="http.https://github.com/.extraheader", GIT_CONFIG_VALUE_0="Authorization: Basic " + login,
                   GIT_CONFIG_KEY_1="credential.helper", GIT_CONFIG_VALUE_1="",
                   GIT_CONFIG_KEY_2="core.symlinks", GIT_CONFIG_VALUE_2="false")
        try:
            p = subprocess.run(["git", "clone", "-q", "--single-branch", "https://github.com/" + repo, folder], env=env, timeout=240,
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise NetError("it took too long to copy")
        except OSError:
            raise NetError("Git isn't installed on this computer")
        if p.returncode:
            raise NetError("it couldn't be copied")


class Account:
    def __init__(self, gh, only=None):
        self.gh, self.state, self.missed = gh, {}, []
        if only:
            self.me, self.repos = {}, [r for s, r in [gh.get("/repos/" + only)] if r]
        else:
            self.me = gh.get("/user")[1] or {}
            self.repos = gh.pages("/user/repos", affiliation="owner,organization_member", sort="pushed") or []
        self.repos = [r for r in self.repos if not r.get("archived") and not r.get("disabled")]
        if not self.repos:
            raise NetError("This key can't see any projects. Make a new one and choose All repositories.")
        if len(self.repos) > MAX_REPOS:
            self.missed = [r["name"] for r in self.repos[MAX_REPOS:]]
            self.repos = self.repos[:MAX_REPOS]
        self.own = [r for r in self.repos if not r.get("fork")]
        self.state["repos"] = [r["full_name"] for r in self.repos] if not self.missed else None
        self.state["public_repos"] = sorted(r["full_name"] for r in self.repos if not r.get("private"))

    def each(self, fn, repos=None):
        """Runs fn on every project at once. Returns [(repo, answer)]."""
        repos = self.own if repos is None else repos
        with ThreadPoolExecutor(6) as pool:
            return list(zip(repos, pool.map(fn, repos)))


CHECKS = []


def check(name, *flaws):
    def wrap(fn):
        CHECKS.append(dict(fn=fn, name=name, flaws=list(flaws)))
        return fn
    return wrap


def make(id, flaw, status, title, found="", risk="", why="", fix="", after=""):
    return finding(id, patrol(flaw), status, title, found, risk, why, fix, after, [flaw])


def names(repos, n=6):
    return code.some([r["name"] for r in repos], n)


@check("Public projects", "Code made public by mistake")
def public(a):
    f, pub = "Code made public by mistake", [r for r in a.repos if not r.get("private")]
    if not pub:
        return make("public", f, "ok", "All your projects are private", "You'll get an alert if one goes public.")
    return make("public", f, "look", "%d of your %d projects are public" % (len(pub), len(a.repos)), names(pub), "Medium",
                "Anyone can read and copy them. That's fine for a portfolio, but not for private work.",
                "Make any that shouldn't be public private: open the project on GitHub, then Settings, then Change visibility.",
                "You'll get an alert if another one goes public.")


@check("Your GitHub login", "Code storage taken over")
def login(a):
    f = "Code storage taken over"
    keys = a.gh.pages("/user/keys") if a.me else None
    if keys is not None:
        a.state["login_keys"] = sorted("%s (added %s)" % (k.get("title") or "no name", str(k.get("created_at", ""))[:10]) for k in keys)
    on = a.me.get("two_factor_authentication")
    if on is None:
        raise NetError("GitHub doesn't tell this kind of key whether your second login step is on. Check it at github.com/settings/security.")
    if on:
        return make("login", f, "ok", "Your GitHub login has a second step", "You'll get an alert if a new login key is added.")
    return make("login", f, "problem", "Your GitHub login has no second step", "", "Critical", "Someone with your password could take or delete all your code.",
                "Turn on two-factor authentication at github.com/settings/security.", "Save the recovery codes somewhere safe.")


@check("Who can change your code", "Old publishing rights")
def people(a):
    f, me = "Old publishing rights", a.me.get("login")

    def look(r):
        return a.gh.pages("/repos/%s/collaborators" % r["full_name"]), a.gh.pages("/repos/%s/keys" % r["full_name"])
    who, blind = [], []
    for r, (folk, keys) in a.each(look):
        if folk is None or keys is None:
            blind.append(r)
            continue
        owner = r["full_name"].split("/")[0]
        who += ["%s can change %s" % (p["login"], r["name"]) for p in folk
                if p["login"] not in (me, owner) and (p.get("permissions") or {}).get("push")]
        who += ["the key \"%s\" can change %s" % (k.get("title"), r["name"]) for k in keys if not k.get("read_only")]
    if not blind:
        a.state["code_people"] = sorted(who)
    if who:
        return make("people", f, "look", "Other people or keys can change your code", code.some(who), "Medium", "Old access is an easy way in, and nobody is watching it.",
                    "Remove anyone who no longer needs it, in each project's Settings.")
    if blind:
        raise NetError("This key can't see who has access to " + names(blind))
    return make("people", f, "ok", "Only you can change your code", "You'll get an alert if that changes.")


@check("Protection on your main code", "Code history rewritten", "Changes made without checks", "Security tests skipped in a rush")
def protection(a):
    def look(r):
        base, branch = "/repos/" + r["full_name"], urllib.parse.quote(r.get("default_branch") or "main", safe="")
        status, b = a.gh.get("%s/branches/%s" % (base, branch))
        if status == 404:
            return None  # nothing in it yet
        if not b:
            return "blind"
        rules = {x.get("type") for x in a.gh.pages("%s/rules/branches/%s" % (base, branch)) or []}
        got = dict(force="non_fast_forward" in rules, review="pull_request" in rules, tests="required_status_checks" in rules)
        if b.get("protected") and not all(got.values()):
            status, p = a.gh.get("%s/branches/%s/protection" % (base, branch))
            if p:
                got["force"] |= not (p.get("allow_force_pushes") or {}).get("enabled", False)
                got["review"] |= bool(p.get("required_pull_request_reviews"))
                got["tests"] |= bool(p.get("required_status_checks"))
            elif not rules:
                return "blind"
        return got
    seen = [(r, g) for r, g in a.each(look) if g]
    blind = [r for r, g in seen if g == "blind"]
    free = " Private projects need a paid GitHub plan for this."
    out = []
    for id, key, flaw, bad, good, risk, why, fix in (
            ("force", "force", "Code history rewritten", "Your main code's history can be rewritten or wiped", "Nobody can rewrite your main code's history", "Medium",
             "One mistake or a stolen login could erase your work and hide what changed.", "In each project, open Settings, then Rules, and block force pushes and deletions."),
            ("review", "review", "Changes made without checks", "Code can go live without a second person checking it", "Every change needs a check before it goes in", "Low",
             "Mistakes and harmful changes slip through. If you work alone, this is less urgent.", "Once more than one person works on the code, require pull requests in Settings, then Rules."),
            ("tests", "tests", "Security tests skipped in a rush", "Code can go in even when its tests fail", "Code can only go in when its tests pass", "Low",
             "In a rush, a broken or unsafe change gets released.", "Require status checks to pass, in Settings, then Rules.")):
        open_ = [r for r, g in seen if g != "blind" and not g[key]]
        if open_:
            out.append(make(id, flaw, "look", bad, names(open_), risk, why, fix + (free if any(r.get("private") for r in open_) else "")))
        elif blind or not seen:
            out.append(make(id, flaw, "unknown", "Protection on your main code", "This key can't see it" + (" for " + names(blind) if blind else ".")))
        else:
            out.append(make(id, flaw, "ok", good))
    return out


@check("GitHub's own warnings", "Security warnings ignored", "Leaked API keys")
def warnings(a):
    def look(r):
        base = "/repos/" + r["full_name"]
        return [a.gh.pages(base + p, most=1, state="open") for p in ("/dependabot/alerts", "/secret-scanning/alerts", "/code-scanning/alerts")]
    got = a.each(look)
    waiting = ["%d in %s" % (n, r["name"]) for r, x in got for n in [len(x[0] or []) + len(x[2] or [])] if n]
    leaked = ["%d in %s" % (len(x[1]), r["name"]) for r, x in got if x[1]]
    off = [r for r, x in got if x[0] is None]
    f, out = "Security warnings ignored", []
    if waiting:
        out.append(make("warnings", f, "problem", "GitHub has security warnings waiting for you", code.some(waiting), "High", "These holes are public, so anyone can look up how to use them.",
                        "Open each project's Security tab. Start with the critical ones."))
    elif off:
        out.append(make("warnings", f, "look", "GitHub's package warnings are off for some projects", names(off), "Medium", "You won't hear about new holes in the packages you use.",
                        "Turn on Dependabot alerts in each project's Settings. It's free."))
    else:
        out.append(make("warnings", f, "ok", "No security warnings are waiting on GitHub"))
    if leaked:
        out.append(make("github_keys", "Leaked API keys", "problem", "GitHub found secret keys in your code", code.some(leaked), "Critical", "Bots search public code for keys all day.",
                        "Cancel each key and make a new one. Then close the warning in the Security tab.", "Check those accounts for anything you didn't do."))
    return out


@check("How your software gets built", "Build system hijacked")
def build(a):
    f = "Build system hijacked"

    def look(r):
        base = "/repos/" + r["full_name"]
        return a.gh.get(base + "/contents/.github/workflows"), a.gh.get(base + "/actions/permissions/workflow")
    files, strong, blind = [], [], []
    for r, ((s1, listing), (s2, perm)) in a.each(look):
        if s1 not in (200, 404):
            blind.append(r)
        if s1 != 200 or not isinstance(listing, list):
            continue
        files += ["%s in %s (version %s)" % (x["name"], r["name"], str(x.get("sha"))[:7]) for x in listing if x.get("type") == "file"]
        if perm is None:
            blind.append(r)
        elif perm.get("default_workflow_permissions") == "write":
            strong.append(r)
    if not blind:
        a.state["build_files"] = sorted(files)
    if strong:
        return make("build", f, "look", "Your automatic builds can change your code", names(strong), "Medium", "If a build step is hacked, it can quietly edit your project.",
                    "In each project, open Settings, Actions, General and choose read-only permissions.")
    if blind:
        raise NetError("This key can't see the build settings for " + names(blind))
    return make("build", f, "ok", "Sentowl knows your %d build files" % len(files) if files else "You have no automatic builds to hijack", "You'll get an alert if one changes." if files else "")


@check("Released versions", "Trusted release swapped")
def releases(a):
    got = a.each(lambda r: a.gh.pages("/repos/%s/tags" % r["full_name"]))
    if any(t is None for _, t in got):
        raise NetError("This key can't see the releases of " + names([r for r, t in got if t is None]))
    a.state["releases"] = {"%s %s" % (r["name"], t["name"]): t["commit"]["sha"][:12] for r, tags in got for t in tags}
    return make("releases", "Trusted release swapped", "ok", "Sentowl knows your %d releases" % len(a.state["releases"]) if a.state["releases"] else "You have no releases to swap yet",
                "You'll get an alert if one is swapped for different code.")


@check("Keys in public posts", "Secrets in public bug reports")
def posts(a):
    pub = [r for r in a.own if not r.get("private") and r.get("has_issues")]

    def look(r):
        base = "/repos/%s/issues" % r["full_name"]
        return a.gh.pages(base, state="all"), a.gh.pages(base + "/comments")
    places, blind = [], []
    for r, lists in a.each(look, pub):
        if None in lists:
            blind.append(r)
        for x in (lists[0] or []) + (lists[1] or []):
            for kind, _ in code.find_keys("%s\n%s" % (x.get("title", ""), x.get("body") or "")):
                places.append("%s in %s" % (kind, str(x.get("html_url", r["name"])).replace("https://github.com/", "")))
    f = "Secrets in public bug reports"
    if places:
        return make("posts", f, "problem", "Secret keys are in your public bug reports", code.some(places), "High", "Anyone can read them, and deleted posts can still be copied.",
                    "Cancel each key and make a new one, then edit the post.")
    if blind:
        raise NetError("This key can't read the posts in " + names(blind))
    return make("posts", f, "ok", "No secret keys spotted in your public bug reports")


def read_code(a, net, off):
    """Runs the code patrol on every project and joins the answers."""
    missed = []

    def one(r):
        if r.get("size", 0) > MAX_KB:
            return "it's too big"
        folder = tempfile.mkdtemp(prefix="sentowl-")  # only you can open it
        try:
            a.gh.copy(r["full_name"], os.path.join(folder, "code"))
            return code.run(r["name"], os.path.join(folder, "code"), net, off)["findings"]
        except NetError as e:
            return str(e)
        finally:
            shutil.rmtree(folder, ignore_errors=True)
    with ThreadPoolExecutor(3) as pool:
        got = list(zip(a.own, pool.map(one, a.own)))
    groups = {}
    for r, found in got:
        if isinstance(found, str):
            missed.append("%s (%s)" % (r["name"], found))
            continue
        for f in found:
            if f["found"] == code.NO_CODE:
                continue  # a project with no code in it isn't a worry
            groups.setdefault(f["id"], []).append((r["name"], f))
    out, worst = [], {"problem": 0, "look": 1, "unknown": 2, "ok": 3}
    for id, rows in groups.items():
        top = min(rows, key=lambda x: worst[x[1]["status"]])[1]
        same = [(n, f) for n, f in rows if f["status"] == top["status"]]
        title = top["title"]
        if id == "holes" and top["status"] == "problem":
            title = "Packages with known holes in %d project%s" % (len(same), "" if len(same) == 1 else "s")
        elif id == "holes" and top["status"] == "ok":
            title = "None of your packages has a known hole"
        text = "" if top["status"] == "ok" else " ".join("%s: %s" % (n, f["found"]) for n, f in same[:4]) + (" And %d more projects." % (len(same) - 4) if len(same) > 4 else "")
        out.append(dict(top, title=title, found=text))
    return out, missed


def run(name, gh, net, off=(), only=None):
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    base = dict(host=name, domain=name, proven=True, off=sorted(off), down=False, at=now, locked=[])
    try:
        a = Account(gh, only)
    except NetError as e:
        return dict(base, state={}, findings=[finding("github", "Code", "unknown", "GitHub", str(e))])
    out = []
    for c in CHECKS:
        if not wanted(c["flaws"], off):
            continue
        try:
            got = c["fn"](a)
        except NetError as e:
            got = finding(c["fn"].__name__, patrol(c["flaws"][0]), "unknown", c["name"], str(e), flaws=c["flaws"])
        except Exception as e:  # a broken check must never look like a pass
            got = finding(c["fn"].__name__, patrol(c["flaws"][0]), "unknown", c["name"], "This check hit a problem (%s)." % e.__class__.__name__, flaws=c["flaws"])
        out += got if isinstance(got, list) else [got]
    found, missed = read_code(a, net, off)
    out = [f for f in out + found if wanted(f["flaws"], off) or not f["flaws"]]
    missed += ["%s (only your newest %d are read)" % (n, MAX_REPOS) for n in a.missed]
    if missed:
        out.append(finding("missed", "Code", "unknown", "Projects that weren't read", code.some(missed, 6)))
    order = {"problem": 0, "look": 1, "unknown": 2, "ok": 3}
    out.sort(key=lambda r: (order[r["status"]], RISKS.index(r["risk"]) if r["risk"] else 9, r["title"]))
    return dict(base, findings=out, state={k: v for k, v in a.state.items() if v is not None}, projects=len(a.repos))
