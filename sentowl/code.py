"""The code patrol. Reads a project folder and looks for mistakes that let people in.

It only reads. It never runs the project, and never shows or stores a key it finds, only the file and line.
To hide a false alarm, put "sentowl:ignore" on that line.
"""
import datetime as dt
import json
import os
import re
import subprocess
import threading

from .catalog import patrol, wanted
from .checks import RISKS, finding
from .net import NetError

MAX_FILES, MAX_SIZE, MAX_TOTAL = 20_000, 1_000_000, 200_000_000
SKIP = {".git", "node_modules", "vendor", "venv", ".venv", "__pycache__", "dist", "build", ".next", "target", "Pods", ".idea"}
NO_CODE = "There's no code in this folder that Sentowl can read."
KEYS = {
    "Amazon key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "GitHub key": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b",
    "Stripe live key": r"\b[sr]k_live_[A-Za-z0-9]{20,}\b",
    "Slack key": r"\bxox[abprs]-[A-Za-z0-9-]{20,}",
    "Google key": r"\bAIza[0-9A-Za-z_-]{35}\b",
    "OpenAI or Anthropic key": r"\bsk-(?:ant-|proj-)[A-Za-z0-9_-]{32,}",
    "SendGrid key": r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b",
    "private key": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----\s*(?:\\n)?[A-Za-z0-9+/=]{0,}$",
    "database password": r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:/@'\"<>{}$]+:(?!password|pass|secret|example|changeme|postgres|root|user)"
                         r"[^\s:/@'\"<>{}$]{6,}@(?!localhost|127\.0\.0\.1|db\b|example)[^\s'\"]+",
}
KEY = re.compile("|".join("(?P<k%d>%s)" % (i, p) for i, p in enumerate(KEYS.values())), re.M)
POPULAR = {
    "npm": "react react-dom lodash express axios typescript webpack eslint prettier chalk commander moment next vue jquery dotenv "
           "jest mongoose cors uuid bcrypt jsonwebtoken nodemon tailwindcss vite rxjs zod passport sequelize socket.io".split(),
    "PyPI": "requests numpy pandas django flask fastapi pytest boto3 urllib3 cryptography pillow scipy sqlalchemy pydantic "
            "beautifulsoup4 selenium matplotlib tensorflow torch openai anthropic scikit-learn paramiko jinja2 celery".split(),
}
SCRIPTS = (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".php", ".java", ".cs", ".rb", ".go", ".kt", ".html", ".vue", ".svelte")


class Project:
    def __init__(self, folder, net):
        self.folder, self.net, self.state, self.cut = folder, net, {}, False
        self.git = os.path.exists(os.path.join(folder, ".git"))
        self.files = self._list()
        self.text, total = {}, 0
        for name in self.files:
            if total > MAX_TOTAL:
                self.cut = True
                break
            path = os.path.join(folder, name)
            try:
                if os.path.islink(path) or os.path.getsize(path) > MAX_SIZE or not os.path.isfile(path):
                    continue
                with open(path, "rb") as f:
                    data = f.read()
            except OSError:
                continue
            if b"\0" not in data[:4000]:
                total += len(data)
                self.text[name] = data.decode("utf-8", "replace")

    def run_git(self, *args, limit=150_000_000):
        """Runs git without letting the project's own settings start other programs."""
        cmd = ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "--no-pager", "-C", self.folder] + list(args)
        try:
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                                 env=dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0"))
        except OSError:
            raise NetError("Git isn't installed on this computer.")
        slow = threading.Timer(90, p.kill)
        slow.start()
        try:
            out = p.stdout.read(limit + 1)
            if len(out) > limit:
                raise NetError("The project's history is too long to read in one go.")
            if p.wait():
                raise NetError("Git couldn't read this folder." if slow.is_alive() else "The project's history is too long to read in one go.")
            return out.decode("utf-8", "replace")
        finally:
            slow.cancel()
            p.kill()
            p.stdout.close()
            p.wait()

    def _list(self):
        if self.git:
            try:  # git knows which files are ignored on purpose
                names = [n for n in self.run_git("ls-files", "-co", "--exclude-standard", "-z").split("\0") if n]
                names = [n for n in names if not SKIP & set(n.split("/")[:-1])]
                self.cut = len(names) > MAX_FILES
                return names[:MAX_FILES]
            except NetError:
                self.git = False
        out = []
        for base, dirs, files in os.walk(self.folder):
            dirs[:] = sorted(d for d in dirs if d not in SKIP)
            for f in sorted(files):
                if len(out) >= MAX_FILES:
                    self.cut = True
                    return out
                out.append(os.path.relpath(os.path.join(base, f), self.folder).replace(os.sep, "/"))
        return out

    def find(self, pattern, names=None, flags=0):
        """Returns ["file line 12", ...] for every line that matches."""
        rx, out = re.compile(pattern, flags), []
        if names == SCRIPTS and not any(n.lower().endswith(SCRIPTS) for n in self.text):
            raise NetError(NO_CODE)
        for name, text in self.text.items():
            if names and not name.lower().endswith(names):
                continue
            if name.endswith(".min.js"):
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if len(line) < 3000 and rx.search(line) and "sentowl:ignore" not in line:
                    out.append("%s line %d" % (name, i))
        return out


CHECKS = []


def check(name, *flaws):
    def wrap(fn):
        CHECKS.append(dict(fn=fn, name=name, flaws=list(flaws)))
        return fn
    return wrap


def some(places, n=4):
    return ", ".join(places[:n]) + (" and %d more" % (len(places) - n) if len(places) > n else "") + "."


def result(id, flaw, places, bad, good, risk, why, fix, after="", status="problem"):
    if not places:
        return finding(id, patrol(flaw), "ok", good, flaws=[flaw])
    return finding(id, patrol(flaw), status, bad, some(places), risk, why, fix, after, [flaw])


def find_keys(text):
    for m in KEY.finditer(text):
        yield list(KEYS)[int(m.lastgroup[1:])], m.start()


@check("Keys in your code", "Leaked API keys")
def keys(p):
    places = []
    for name, text in p.text.items():
        for kind, at in find_keys(text):
            line = text[text.rfind("\n", 0, at) + 1:(text.find("\n", at) + 1 or len(text) + 1) - 1]
            if "sentowl:ignore" not in line:
                places.append("%s in %s line %d" % (kind, name, text.count("\n", 0, at) + 1))
    return result("keys", "Leaked API keys", places, "Secret keys are written in your code", "No secret keys spotted in your code",
                  "Critical", "Anyone who sees the code can use them, and bots search public code for keys all day.",
                  "Cancel each key and make a new one. Deleting the line isn't enough. Keep the new one out of the code, in a secrets store.",
                  "Check the account for anything you didn't do.")


@check("Keys in old versions", "Deleted secrets still in code history")
def history(p):
    if not p.git:
        raise NetError("This folder has no git history to read.")
    places, commit, name = [], "", ""
    for line in p.run_git("log", "--all", "-p", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv",
                          "--format=commit %h").splitlines():
        if line.startswith("commit "):
            commit = line[7:]
        elif line.startswith("+++ "):
            name = line[6:]
        elif line.startswith("+") and "sentowl:ignore" not in line and not SKIP & set(name.split("/")):
            for kind, _ in find_keys(line[1:]):
                place = "%s in %s (version %s)" % (kind, name, commit)
                if name not in p.text or line[1:].strip() not in p.text[name]:  # still there now: already reported above
                    places.append(place)
    return result("history", "Deleted secrets still in code history", places, "Old versions of your code still hold secret keys",
                  "No keys spotted in your code history", "High", "Deleting a key from the code doesn't remove it from the history.",
                  "Cancel each key and make a new one. That matters more than cleaning the history.",
                  "Then check the account for anything you didn't do.")


@check("Signing keys and certificates", "Signing keys poorly protected")
def signing(p):
    places = [n for n in p.files if re.search(r"(\.(p12|pfx|jks|keystore|mobileprovision|p8)|(^|/)id_(rsa|ed25519|ecdsa))$", n, re.I)
              and "debug.keystore" not in n]
    return result("signing", "Signing keys poorly protected", places, "Signing keys are kept with your code", "No signing keys kept with your code",
                  "High", "Someone with these could put out software or connect to servers as you.",
                  "Move them to a secrets store and replace any that other people could have copied.")


@check("Build add-ons", "Automation add-ons that change")
def actions(p):
    flows = [n for n in p.text if re.match(r"\.github/workflows/[^/]+\.ya?ml$", n)]
    if not flows:
        return None
    places = []
    for n in flows:
        for i, line in enumerate(p.text[n].splitlines(), 1):
            m = re.match(r"\s*-?\s*uses:\s*['\"]?([^\s'\"#]+)", line)
            if m and not m.group(1).startswith((".", "docker://")) and not re.search(r"@[0-9a-f]{40}$", m.group(1)):
                places.append("%s (%s line %d)" % (m.group(1), n.split("/")[-1], i))
    return result("actions", "Automation add-ons that change", places, "Your build uses add-ons that can change without you knowing",
                  "Every build add-on is locked to an exact version", "Medium",
                  "If someone takes over one of these add-ons, their code runs in your build.",
                  "Replace the version after @ with the full 40-character commit code.",
                  "Turn on Dependabot for GitHub Actions so they still get updates.")


@check("Outside code in your build", "Outside code can reach live secrets")
def outside(p):
    places = [n for n, t in p.text.items() if n.startswith(".github/workflows/") and "pull_request_target" in t
              and re.search(r"github\.event\.pull_request\.head|github\.head_ref", t)]
    if not any(n.startswith(".github/workflows/") for n in p.text):
        return None
    return result("outside", "Outside code can reach live secrets", places, "Strangers' code may run with your secrets",
                  "Strangers' code can't reach your build secrets this way", "High",
                  "Anyone can send a change that reads your keys.", "Use pull_request instead of pull_request_target.",
                  "If outsiders have sent changes, replace the secrets that build could read.")


@check("Scripts that run by themselves", "Hidden scripts in a project")
def autorun(p):
    places = []
    for n, t in p.text.items():
        if n.endswith("package.json"):
            try:
                scripts = json.loads(t).get("scripts", {})
            except (ValueError, AttributeError):
                continue
            places += ["%s in %s" % (k, n) for k in ("preinstall", "install", "postinstall") if k in scripts]
        if n.endswith(".vscode/tasks.json") and "folderOpen" in t:
            places.append(n)
    return result("autorun", "Hidden scripts in a project", places, "Some scripts run by themselves",
                  "No scripts run by themselves", "Medium", "They run as soon as someone installs or opens the project.",
                  "Open each one and check you know what it does.", status="look")


@check("Hidden characters", "Code that hides its meaning")
def invisible(p):
    places = p.find("[\u202a-\u202e\u2066-\u2069\u200b\u2060]", SCRIPTS)
    return result("invisible", "Code that hides its meaning", places, "Your code contains invisible characters",
                  "No invisible characters in your code", "Medium", "They can make harmful code look harmless to whoever checks it.",
                  "Open each line, remove the hidden characters and check what the code really does.")


@check("Unsafe data loading", "Unsafe data loading")
def loading(p):
    places = p.find(r"\bpickle\.loads?\(|\byaml\.load\((?!.*Safe)|\bunserialize\(\s*\$|new ObjectInputStream\(|new BinaryFormatter\(", SCRIPTS)
    return result("loading", "Unsafe data loading", places, "Some code loads data in an unsafe way", "No unsafe data loading spotted", "High",
                  "If a stranger can send that data, they can run their own code on your server.",
                  "Use a safe format such as JSON, or yaml.safe_load.", "Check whether outsiders can reach each place.", "look")


@check("Page templates", "Unsafe page templates")
def templates(p):
    places = p.find(r"render_template_string\((?!\s*['\"])|Template\(\s*request\.", SCRIPTS)
    return result("templates", "Unsafe page templates", places, "Some pages are built from text that may come from users",
                  "No unsafe page templates spotted", "High", "A visitor could run their own code on your server.",
                  "Keep templates in files and pass user text in as values.", status="look")


@check("Injection", "Injection (such as SQL)")
def injection(p):
    places = p.find(r"\.execute\(\s*(f['\"]|['\"].*['\"]\s*(%|\+|\.format))|(createQuery|executeQuery|executeUpdate|prepareStatement)\(\s*\".*\"\s*\+"
                    r"|\.query\(\s*`[^`]*\$\{|mysqli?_query\(.*\$_(GET|POST|REQUEST)|os\.system\(\s*(f['\"]|.*\+)|shell\s*=\s*True|\bexec\(\s*`[^`]*\$\{",
                    SCRIPTS)
    return result("injection", "Injection (such as SQL)", places, "Some commands are built by joining text together",
                  "No commands built by joining text spotted", "High",
                  "If any of that text comes from a visitor, they can read or wipe your data.",
                  "Pass values separately, with query parameters, instead of joining them into the command.",
                  "Check the ones that use text from forms, web addresses or uploads first.", "look")


@check("Code from visitors", "Cross-site scripting (XSS)")
def xss(p):
    places = p.find(r"dangerouslySetInnerHTML|\.innerHTML\s*\+?=(?!\s*['\"][^'\"]*['\"]\s*;?\s*$)|\|\s*safe\b|v-html=|document\.write\((?!\s*['\"])", SCRIPTS)  # sentowl:ignore
    return result("xss", "Cross-site scripting (XSS)", places, "Some pages may show visitors' text as code",
                  "No unsafe page output spotted", "Medium", "Someone could post a comment or name that steals other people's logins.",
                  "Show user text as plain text, or clean it first.", status="look")


@check("Login tokens", "Weak login tokens")
def tokens(p):
    places = p.find(r"verify_signature['\"]?\s*:\s*False|jwt\.decode\(.*verify\s*=\s*False|algorithms?['\"]?\s*[:=]\s*\[?\s*['\"]none['\"]", SCRIPTS, re.I)
    return result("tokens", "Weak login tokens", places, "Login tokens are accepted without being checked",
                  "No unchecked login tokens spotted", "High", "Anyone could make a token and log in as somebody else.",
                  "Always check the signature, and name the one algorithm you accept.", status="look")


@check("Forged requests", "Forged requests (CSRF)")
def csrf(p):
    places = p.find(r"@csrf_exempt|csrf\(\)\.disable\(\)|csrf\(.*disable|WTF_CSRF_ENABLED\s*=\s*False|IgnoreAntiforgeryToken", SCRIPTS)  # sentowl:ignore
    return result("csrf", "Forged requests (CSRF)", places, "Protection against forged requests is switched off in places",
                  "Forged request protection isn't switched off anywhere", "Medium",
                  "Another website could make a logged-in visitor change things without knowing.",
                  "Switch it back on, unless that address only accepts tokens and never cookies.", status="look")


@check("Debug mode in code", "Debug mode left on")
def debug(p):
    places = p.find(r"^\s*DEBUG\s*=\s*True\b|\.run\(.*debug\s*=\s*True|display_errors['\"]?\s*,\s*['\"]?(1|on)", SCRIPTS, re.I)
    return result("debug_code", "Debug mode left on", places, "Debug mode is switched on in the code", "Debug mode isn't switched on in the code",
                  "Medium", "On a live site it shows strangers how your app works, and sometimes lets them run code.",
                  "Read it from a setting that's off unless you turn it on.", status="look")


@check("Setup files", "Unsafe setup templates")
def setup(p):
    places = p.find(r"^\s*privileged:\s*true|docker\.sock|public-read|\"?acl\"?\s*[:=]\s*\"public", (".yml", ".yaml", ".tf", ".json"), re.I)
    places += p.find(r"cidr_blocks\s*=\s*\[\s*\"0\.0\.0\.0/0\"", (".tf",))
    return result("setup", "Unsafe setup templates", places, "Your setup files give more access than most things need",
                  "No unsafe settings spotted in setup files", "High", "Every system made from them starts out open.",
                  "Give each part only the access it needs.", status="look")


@check("Build machines", "Dirty build machines")
def machines(p):
    flows = tuple(n for n in p.text if n.startswith(".github/workflows/"))
    if not flows:
        return None
    places = [x for n in flows for x in p.find(r"runs-on:.*self-hosted") if x.startswith(n + " line")]
    return result("machines", "Dirty build machines", sorted(set(places)), "Some builds run on your own machine",
                  "Every build starts on a fresh machine", "Medium", "Anything nasty left behind by one build can get into the next.",
                  "Use GitHub's own machines, or wipe yours after every build.", status="look")


@check("Trust between services", "Services trust each other blindly")
def trust(p):
    places = p.find(r"verify\s*=\s*False\b|rejectUnauthorized['\"]?\s*:\s*false|InsecureSkipVerify:\s*true|NODE_TLS_REJECT_UNAUTHORIZED|CURLOPT_SSL_VERIFYPEER\s*,\s*(0|false)",  # sentowl:ignore
                    SCRIPTS, re.I)
    return result("trust", "Services trust each other blindly", places, "Some connections don't check who they're talking to",
                  "No connections with the checks switched off", "Medium", "Someone in the middle could read or change what's sent.",
                  "Turn certificate checks back on.", status="look")


@check("Sign-in method", "Login code stolen on the way (OAuth)")
def oauth(p):
    places = p.find(r"response_type['\"]?\s*[=:]\s*['\"]?(id_token )?token\b", SCRIPTS)  # sentowl:ignore
    return result("oauth", "Login code stolen on the way (OAuth)", places, "Your app uses an older, less safe way to sign in",
                  "No old sign-in methods spotted", "Medium", "The login can leak through the web address.",
                  "Switch to the authorization code method with PKCE.", status="look")


@check("Text checks that can freeze", "Text check that freezes the server (ReDoS)")
def freeze(p):
    places = p.find(r"\((\?:)?(\\\\?[wdsWDS.]|\[[^\]]+\]|\.)[+*]\)[+*]", SCRIPTS)
    return result("freeze", "Text check that freezes the server (ReDoS)", places, "Some text checks could freeze your app",
                  "No text checks spotted that could freeze", "Low", "A visitor could send one odd line of text that keeps the server busy for minutes.",
                  "Rewrite each one without a repeat inside a repeat.", status="look")


@check("Packages that don't exist", "AI invents software packages", "Private package swapped for a public one")
def invented(p):
    wanted_names = set()
    for n, t in p.text.items():
        base = n.split("/")[-1]
        try:
            if base == "package.json":
                d = json.loads(t)
                for part in ("dependencies", "devDependencies"):
                    wanted_names |= {("npm", k) for k, v in (d.get(part) or {}).items() if not re.match(r"(file|link|workspace|git|http|npm|portal)[:+]|[\w.-]+/[\w.-]+$", str(v))}
        except (ValueError, AttributeError):
            continue
    wanted_names |= {(e, n) for e, n, _ in packages(p) if e == "PyPI"}
    if not wanted_names:
        return None
    if len(wanted_names) > 400:
        raise NetError("There are too many packages to look up in one go.")
    missing = ["%s (%s)" % (n, e) for e, n in sorted(wanted_names) if not p.net.package_exists(e, n)]
    if missing:
        return finding("invented", "Code", "problem", "Your code asks for packages that aren't on the public list", some(missing), "High",
                       "If someone publishes a package with that name, your app could install theirs.",
                       "If it's a mistake or AI made it up, remove it. If it's your own private package, give it a scoped name like @yourcompany/name that you've registered.",
                       "Check that nothing was installed from a stranger.", ["AI invents software packages", "Private package swapped for a public one"])
    return finding("invented", "Code", "ok", "Every package your code asks for really exists", flaws=["AI invents software packages", "Private package swapped for a public one"])


def mobile(p):
    return any(n.endswith("AndroidManifest.xml") or ".xcodeproj/" in n or n.endswith("Info.plist") for n in p.files)


@check("Keys in your mobile app", "Secrets inside mobile apps")
def app_keys(p):
    if not mobile(p):
        return None
    places = ["%s in %s" % (kind, n) for n, t in p.text.items() for kind, _ in find_keys(t)]
    return result("app_keys", "Secrets inside mobile apps", places, "Secret keys are inside your mobile app", "No secret keys spotted in your mobile app",
                  "High", "Anyone can unpack an app and read them.", "Cancel each key. Keep the new one on your server and let the app ask the server.")


@check("Mobile app permissions", "App asks for too many permissions")
def app_asks(p):
    files = [n for n in p.text if n.endswith("AndroidManifest.xml")]
    if not files:
        return None
    strong = "READ_SMS|SEND_SMS|READ_CONTACTS|RECORD_AUDIO|CAMERA|ACCESS_FINE_LOCATION|ACCESS_BACKGROUND_LOCATION|READ_CALL_LOG|SYSTEM_ALERT_WINDOW|MANAGE_EXTERNAL_STORAGE"
    places = sorted({m for n in files for m in re.findall(r'android\.permission\.(%s)"' % strong, p.text[n])})
    return result("app_asks", "App asks for too many permissions", places, "Your Android app asks for powerful permissions", "Your Android app asks for no powerful permissions",
                  "Low", "People trust an app less, and a hacked one can do more.", "Remove any the app doesn't really use.", status="look")


@check("Mobile app links", "Fake app links")
def app_links(p):
    files = [n for n in p.text if n.endswith("AndroidManifest.xml")]
    if not files:
        return None
    places = [n for n in files for block in re.findall(r"<intent-filter\b.*?</intent-filter>", p.text[n], re.S) if 'scheme="https"' in block and 'autoVerify="true"' not in block]
    return result("app_links", "Fake app links", places, "Your Android app's links aren't verified", "Your Android app's links are verified", "Medium",
                  "Another app could open your links instead.", 'Add android:autoVerify="true" and publish the assetlinks.json file on your site.', status="look")


@check("Mobile app backups", "Private app data in phone backups")
def app_backup(p):
    files = [n for n in p.text if n.endswith("AndroidManifest.xml")]
    if not files:
        return None
    places = [n for n in files if "<application" in p.text[n] and not re.search(r'allowBackup="false"|dataExtractionRules=', p.text[n])]
    return result("app_backup", "Private app data in phone backups", places, "Your Android app's private data goes into phone backups",
                  "Your Android app controls what goes into backups", "Medium", "Someone with a backup could read logins or private details.",
                  'Set android:allowBackup="false", or list what to leave out.', status="look")


@check("Mobile app doors", "Other apps can control yours")
def app_doors(p):
    files = [n for n in p.text if n.endswith("AndroidManifest.xml")]
    if not files:
        return None
    places = []
    for n in files:
        for m in re.finditer(r"<(activity|service|receiver|provider)\b[^>]*>", p.text[n]):
            if 'exported="true"' in m.group(0) and "permission=" not in m.group(0):
                name = re.search(r'name="([^"]+)"', m.group(0))
                if name and not name.group(1).endswith("MainActivity"):
                    places.append(name.group(1))
    return result("app_doors", "Other apps can control yours", places, "Other apps can open parts of your Android app",
                  "Other apps can't open parts of your Android app", "Medium", "A harmful app could trigger actions inside yours.",
                  'Set android:exported="false" on anything other apps don\'t need.', status="look")


@check("Who wrote the code", "Fake author on code")
def authors(p):
    if not p.git:
        raise NetError("This folder has no git history to read.")
    commits = re.split(r"(?m)^commit ", p.run_git("log", "-n", "50", "--format=raw"))[1:]
    if not commits:
        raise NetError("There are no saved versions yet.")
    plain = sum("\ngpgsig" not in c for c in commits)
    return result("authors", "Fake author on code", ["%d of the last %d" % (plain, len(commits))] if plain else [],
                  "Some code changes aren't signed", "Your latest code changes are all signed", "Low",
                  "Anyone with access can put someone else's name on a change.", "Turn on commit signing in GitHub and on your computer.",
                  status="look")


def packages(p):
    """[(ecosystem, name, exact version or "")] from the files that list what a project uses."""
    out = set()
    for n, t in p.text.items():
        base = n.split("/")[-1]
        try:
            if base == "package-lock.json":
                d = json.loads(t)
                for path, v in d.get("packages", {}).items():
                    if "node_modules/" in path and isinstance(v, dict) and v.get("version") and not v.get("link"):
                        out.add(("npm", v.get("name") or path.split("node_modules/")[-1], v["version"]))
            elif base == "package.json":
                d = json.loads(t)
                for part in ("dependencies", "devDependencies"):
                    out |= {("npm", k, "") for k in (d.get(part) or {})}
            elif re.match(r"requirements.*\.txt$", base):
                for line in t.splitlines():
                    m = re.match(r"\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*(?:==\s*([\w.+!-]+))?", line.split("#")[0])
                    if m:
                        out.add(("PyPI", re.sub(r"[-_.]+", "-", m.group(1)).lower(), m.group(2) or ""))
        except (ValueError, AttributeError, TypeError):
            continue
    return sorted(out)


@check("List of parts", "Not knowing what's in your software")
def parts(p):
    used = packages(p)
    if not used:
        return None
    exact = {(e, n) for e, n, v in used if v}
    loose = sorted({n for e, n, v in used if not v and (e, n) not in exact})
    return result("parts", "Not knowing what's in your software", loose, "Some packages aren't fixed to an exact version",
                  "Every package is fixed to an exact version", "Medium", "You can't tell which version is running, or whether it has a known hole.",
                  "Save your lock file with the code, or write exact versions.", status="look")


@check("Packages with known holes", "Old plugins and libraries", "Package owner hacked")
def holes(p):
    used = [x for x in packages(p) if x[2]]
    if not used:
        return None
    got = p.net.known_holes(used)
    hacked = sorted("%s %s" % k[1:] for k, ids in got.items() if any(i.startswith("MAL-") for i in ids))
    old = sorted("%s %s" % k[1:] for k, ids in got.items() if not all(i.startswith("MAL-") for i in ids))
    return [result("holes", "Old plugins and libraries", old, "%d packages you use have known holes" % len(old) if len(old) != 1
                   else "A package you use has a known hole", "None of your %d packages has a known hole" % len(used), "High",
                   "Attackers look these up and try them on every site that uses them.",
                   "Update them. Start with any that handle logins, uploads or web requests.", "Run your tests, then check again."),
            result("hacked", "Package owner hacked", hacked, "You're using a package that was reported as harmful",
                   "None of your packages was reported as harmful", "Critical", "It may already have stolen keys from computers that installed it.",
                   "Remove it now, and replace every key on computers that installed it.")]


def near(a, b):
    """Is a one typing mistake away from b?"""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        d = [i for i in range(len(a)) if a[i] != b[i]]
        return len(d) == 1 or (len(d) == 2 and d[1] == d[0] + 1 and a[d[0]] == b[d[1]] and a[d[1]] == b[d[0]])
    a, b = sorted((a, b), key=len)
    return any(b[:i] + b[i + 1:] == a for i in range(len(b)))


@check("Lookalike packages", "Lookalike code packages")
def lookalikes(p):
    used = packages(p)
    if not used:
        return None
    places = sorted({"%s (did you mean %s?)" % (n, good) for e, n, _ in used for good in POPULAR[e]
                     if len(good) > 4 and n not in POPULAR[e] and near(n, good)})
    return result("package_names", "Lookalike code packages", places, "Some package names look like famous ones",
                  "No lookalike package names spotted", "High", "Criminals publish packages with almost the right name.",
                  "Check each name. If it's wrong, remove it and replace any keys on computers that installed it.", status="look")


def run(name, folder, net, off=()):
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    base = dict(host=name, domain=name, proven=True, off=sorted(off), state={}, down=False, at=now, locked=[])
    if not os.path.isdir(folder):
        return dict(base, findings=[finding("folder", "Code", "unknown", "The folder", "It isn't there any more, or Sentowl can't open it.")])
    p, out = Project(folder, net), []
    for c in CHECKS:
        if not wanted(c["flaws"], off):
            continue
        try:
            got = c["fn"](p)
        except NetError as e:
            got = finding(c["fn"].__name__, patrol(c["flaws"][0]), "unknown", c["name"], str(e), flaws=c["flaws"])
        except Exception as e:  # a broken check must never look like a pass
            got = finding(c["fn"].__name__, patrol(c["flaws"][0]), "unknown", c["name"],
                          "This check hit a problem (%s)." % e.__class__.__name__, flaws=c["flaws"])
        out += got if isinstance(got, list) else [got] if got else []
    out = [f for f in out if wanted(f["flaws"], off)]
    if p.cut:
        out.append(finding("cut", "Code", "unknown", "The rest of the files", "This folder is very big, so only the first %d files were read." % MAX_FILES))
    order = {"problem": 0, "look": 1, "unknown": 2, "ok": 3}
    out.sort(key=lambda r: (order[r["status"]], RISKS.index(r["risk"]) if r["risk"] else 9, r["title"]))
    return dict(base, findings=out, state=p.state)
