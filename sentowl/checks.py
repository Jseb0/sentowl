"""The checks. Each one looks for something a stranger could see from outside.

Every check returns one or more findings. A finding's status is one of:
  problem  something to fix
  look     not wrong by itself, but worth a look
  ok       checked, and it's fine
  unknown  couldn't be checked. This is never shown as fine.
"""
import datetime as dt
import html
import re
import secrets
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from .catalog import wanted
from .net import CertProblem, NetError, NotFound, main_domain

RISKS = ["Critical", "High", "Medium", "Low"]
# Browsers always use https for these endings, whatever the site says.
ALWAYS_HTTPS = {"app", "dev", "page", "new", "day", "foo", "zip", "mov", "bank", "insurance", "dad", "phd", "prof", "esq",
                "nexus", "ing", "meme", "boo"}


class Scan:
    def __init__(self, host, net, proven=False):
        self.host, self.net, self.proven = host, net, proven
        self.domain = main_domain(host)
        self.state = {}      # facts kept between visits, to spot changes
        self.home = None     # the home page, fetched once
        self.cert_error = ""
        self.down = ""
        self._mx = None
        self.always_https = host.rsplit(".", 1)[-1] in ALWAYS_HTTPS

    def url(self, path="/"):
        scheme, host = ("https", self.host)
        if self.home:
            part = urllib.parse.urlsplit(self.home.url)
            if main_domain(part.hostname or "") == self.domain:
                scheme, host = part.scheme, part.netloc
        return "%s://%s%s" % (scheme, host, path)

    def get(self, path, **kw):
        return self.net.fetch(self.url(path), verify=not self.cert_error, **kw)

    def mx(self):
        if self._mx is None:
            self._mx = [a for a in self.net.dns(self.domain, "MX")["answers"] if a.split()[-1].strip(".")]
        return self._mx


def finding(id, patrol, status, title, found="", risk="", why="", fix="", after="", flaws=()):
    return dict(id=id, patrol=patrol, status=status, title=title, found=found, risk=risk,
                why=why, fix=fix, after=after, flaws=list(flaws))


def ok(id, patrol, title, found="", flaws=()):
    return finding(id, patrol, "ok", title, found, flaws=flaws)


CHECKS = []


def check(name, patrol, flaws, deep=False, web=False):
    """deep: only runs once ownership is proven. web: needs the home page to load."""
    def wrap(fn):
        CHECKS.append(dict(fn=fn, name=name, patrol=patrol, flaws=flaws, deep=deep, web=web))
        return fn
    return wrap


# ======================================================================
# Website
# ======================================================================
@check("Secure connection (HTTPS)", "Website", ["No HTTPS"])
def https(s):
    f = ["No HTTPS"]
    if s.cert_error:
        return finding("https", "Website", "problem", "Your security certificate isn't trusted",
                       "Browsers refuse it because: %s." % s.cert_error.rstrip("."), "High",
                       "Visitors see a full-page warning, and many will leave.",
                       "Renew or replace the certificate. Most web hosts do this for free with Let's Encrypt.",
                       "Turn on automatic renewal so it can't happen again.", f)
    if s.home and not s.home.url.startswith("https://"):
        return finding("https", "Website", "problem", "Your site doesn't use a secure connection",
                       "The home page opens on plain http.", "High",
                       "Anyone on the same network can read or change what your visitors see and type.",
                       "Turn on HTTPS with your web host, then send all http visitors to https.",
                       "Change any password that was typed into the site over plain http.", f)
    if s.down:
        raise NetError(s.down)
    try:
        plain = s.net.fetch("http://%s/" % s.host, limit=2000, verify=not s.cert_error)
        if plain.url.startswith("http://") and s.always_https:
            return finding("https", "Website", "look", "The old insecure address still answers",
                           "Browsers always use the secure version for .%s addresses, so visitors aren't at risk." %
                           s.host.rsplit(".", 1)[-1], "Low",
                           "Only old tools and scripts would ever see the insecure version.",
                           "Send every http address to https when you have a minute.", "", f)
        if plain.url.startswith("http://"):
            return finding("https", "Website", "problem", "The old insecure address still works",
                           "http://%s opens without moving visitors to https." % s.host, "Medium",
                           "People who use an old link get an unprotected version of your site.",
                           "Send every http address to https. It's usually one switch in your host's settings.",
                           "Turn on HSTS too, so browsers never try the insecure address.", f)
    except NetError:
        pass  # nothing answers on plain http, which is fine
    return ok("https", "Website", "Your site uses a secure connection", flaws=f)


@check("Certificate end date", "Website", ["Security certificate runs out"])
def cert_end(s):
    f = ["Security certificate runs out"]
    if s.cert_error:
        raise NetError("The certificate isn't trusted, so fix that first.")
    days = s.net.cert_days_left(s.host)
    if days <= 14:
        when = "today" if days <= 0 else "in %d day%s" % (days, "" if days == 1 else "s")
        return finding("cert_end", "Website", "problem", "Your security certificate runs out " + when, "",
                       "High" if days <= 7 else "Medium",
                       "When it does, every visitor gets a warning instead of your site.",
                       "Renew it now with your web host.", "Turn on automatic renewal.", f)
    return ok("cert_end", "Website", "Your security certificate is up to date", "%d days left." % days, f)


@check("Old encryption", "Website", ["Old or home-made encryption"])
def old_tls(s):
    f = ["Old or home-made encryption"]
    if s.net.accepts_old_tls(s.host):
        return finding("old_tls", "Website", "problem", "Your site still allows outdated encryption",
                       "It accepts TLS 1.0 or 1.1.", "Medium",
                       "These old versions have known weaknesses, and card payment rules don't allow them.",
                       "Ask your web host to allow only TLS 1.2 and 1.3.", "Run this check again to confirm.", f)
    return ok("old_tls", "Website", "Only modern encryption is allowed", flaws=f)


@check("Browser protections", "Website", ["Missing security headers", "Hidden buttons (clickjacking)"], web=True)
def headers(s):
    out, csp = [], s.home.get("content-security-policy")
    missing = []
    if s.home.url.startswith("https://") and not s.always_https and not s.home.get("strict-transport-security"):
        missing.append("Strict-Transport-Security")
    if not csp:
        missing.append("Content-Security-Policy")
    if s.home.get("x-content-type-options").strip().lower() != "nosniff":
        missing.append("X-Content-Type-Options")
    f = ["Missing security headers"]
    if missing:
        out.append(finding("headers", "Website", "problem", "Some browser protections are switched off",
                           "Missing: %s." % ", ".join(missing), "Medium" if len(missing) > 1 else "Low",
                           "Browsers have built-in protection against stolen logins and injected code, "
                           "but your site has to ask for it.",
                           "Add the missing headers in your web host, framework or Cloudflare settings. "
                           "Test Content-Security-Policy in report-only mode first, as it can block things you need.",
                           "Run this check again after every big change to the site.", f))
    else:
        out.append(ok("headers", "Website", "Browser protections are switched on", flaws=f))
    f = ["Hidden buttons (clickjacking)"]
    if s.home.get("x-frame-options") or "frame-ancestors" in csp.lower():
        out.append(ok("frames", "Website", "Other sites can't hide yours inside theirs", flaws=f))
    else:
        out.append(finding("frames", "Website", "problem", "Another site could show yours inside its own page", "",
                           "Low", "Someone can trick visitors into clicking buttons on your site without knowing.",
                           "Add the header X-Frame-Options: SAMEORIGIN.",
                           "Check that any partner who embeds your site still works.", f))
    return out


@check("Login cookies", "Website", ["Weak cookie settings"], web=True)
def cookies(s):
    f, weak = ["Weak cookie settings"], []
    for raw in s.home.all("set-cookie"):
        name = raw.split("=", 1)[0].strip()
        if not re.search(r"sess|sid|auth|token|login|jwt", name, re.I) or re.search(r"csrf|xsrf", name, re.I):
            continue
        flags = [p.strip().lower().split("=")[0] for p in raw.split(";")[1:]]
        lacks = [n for n in ("Secure", "HttpOnly", "SameSite") if n.lower() not in flags]
        if lacks:
            weak.append("%s is missing %s" % (name[:40], ", ".join(lacks)))
    if weak:
        return finding("cookies", "Website", "problem", "Your login cookie isn't fully protected",
                       "; ".join(weak[:4]) + ".", "High",
                       "A login cookie is as good as a password. Without these settings it's easier to steal.",
                       "Set Secure, HttpOnly and SameSite on it.",
                       "Sign everyone out once it's fixed, so old cookies stop working.", f)
    return ok("cookies", "Website", "No weak login cookies on the home page", flaws=f)


@check("Details given away", "Website", ["Error pages that say too much"], web=True)
def leaks(s):
    f, seen = ["Error pages that say too much"], []
    for h in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        v = s.home.get(h)
        if re.search(r"\d+\.\d+", v):
            seen.append(v[:60])
    if seen:
        return finding("leaks", "Website", "problem", "Your site tells strangers which software it runs",
                       "It announces: %s." % ", ".join(seen), "Low",
                       "Hackers match exact versions to known holes.",
                       "Hide version numbers in your server settings.",
                       "Check that the software is up to date too. Hiding it isn't a fix.", f)
    return ok("leaks", "Website", "No software versions given away", flaws=f)


def _version(text):
    return tuple(int(n) for n in re.findall(r"\d+", text)[:3])


@check("Old plugins and libraries", "Website", ["Old plugins and libraries"], web=True)
def old_parts(s):
    f, old, page = ["Old plugins and libraries"], [], s.home.text
    for m in re.finditer(r"jquery[.-](\d+\.\d+(?:\.\d+)?)(?:\.slim)?(?:\.min)?\.js|/jquery/(\d+\.\d+\.\d+)/", page, re.I):
        v = m.group(1) or m.group(2)
        if _version(v) < (3, 5, 0):
            old.append("jQuery %s" % v)
    for m in re.finditer(r"bootstrap[@/.-](\d+\.\d+\.\d+)", page, re.I):
        if _version(m.group(1)) < (3, 4, 1) or (4,) <= _version(m.group(1)) < (4, 3, 1):
            old.append("Bootstrap %s" % m.group(1))
    if old:
        return finding("old_parts", "Website", "problem", "Your site uses old parts with known holes",
                       "Found %s." % ", ".join(sorted(set(old))), "Medium",
                       "Holes in old versions are public, so anyone can look up how to use them.",
                       "Update them, and remove any you no longer need.",
                       "Turn on automatic alerts for old packages, such as Dependabot on GitHub.", f)
    return finding("old_parts", "Website", "ok", "No old libraries spotted on the home page",
                   "This only covers what's visible from outside.", flaws=f)


PAY_PAGES = re.compile(r"checkout|cart|basket|payment|\bpay\b|log-?in|sign-?in|sign-?up|register|account", re.I)


@check("Outside scripts", "Website", ["Outside service on your site hacked", "Card-stealing code at checkout"], web=True)
def outside_scripts(s):
    """Looks at the home page, and up to 5 pages it links to where people type cards or passwords."""
    f, hosts, unlocked, pages = ["Outside service on your site hacked", "Card-stealing code at checkout"], set(), set(), [s.home]
    links = []
    for href in re.findall(r"""<a\b[^>]*\bhref\s*=\s*["']?([^"'\s>]+)""", s.home.text, re.I):
        part = urllib.parse.urlsplit(urllib.parse.urljoin(s.home.url, html.unescape(href)))
        url = urllib.parse.urlunsplit((part.scheme, part.netloc, part.path, "", ""))
        if part.scheme in ("http", "https") and main_domain(part.hostname or "") == s.domain and PAY_PAGES.search(part.path) \
                and "logout" not in part.path.lower() and url not in links:
            links.append(url)
    whole = True
    for url in links[:5]:
        try:
            pages.append(s.net.fetch(url, verify=not s.cert_error))
        except NetError:
            whole = False  # don't compare with last time, or a page that's slow today would look like a change tomorrow
    for page in pages:
        for tag in re.findall(r"<script\b[^>]*>", page.text, re.I):
            m = re.search(r"""\bsrc\s*=\s*["']?([^"'\s>]+)""", tag, re.I)
            h = urllib.parse.urlsplit(urllib.parse.urljoin(page.url, html.unescape(m.group(1)))).hostname if m else ""
            if h and main_domain(h) != s.domain:
                hosts.add(h)
                if "integrity" not in tag.lower():
                    unlocked.add(h)
    if whole:
        s.state["page_scripts"] = sorted(hosts)
    where = "the home page" if len(pages) == 1 else "the home page and %d login or payment page%s" % (len(pages) - 1, "" if len(pages) == 2 else "s")
    if unlocked:
        return finding("outside_scripts", "Website", "look", "%d outside compan%s can run code on your site" % (
                           len(unlocked), "y" if len(unlocked) == 1 else "ies"), "%s, on %s." % (", ".join(sorted(unlocked)[:8]), where),
                       "Low", "If one of them gets hacked, its code runs on your pages too.",
                       "Check you recognise each one, and remove any you don't use.",
                       "Sentowl will tell you if a new one appears.", f)
    return ok("outside_scripts", "Website", "No unlocked outside scripts on your pages", "Checked %s." % where, f)


@check("A way to report problems", "Website", ["No way to report a flaw"], web=True)
def security_txt(s):
    f = ["No way to report a flaw"]
    r = s.get("/.well-known/security.txt", limit=20_000)
    if r.status == 200 and re.search(r"^contact:", r.text, re.I | re.M):
        return ok("security_txt", "Website", "People can report a security problem to you", flaws=f)
    return finding("security_txt", "Website", "look", "There's no clear way to report a security problem",
                   "No security.txt file was found.", "Low",
                   "A helpful researcher might find a hole and have no way to tell you.",
                   "Add a file at /.well-known/security.txt with a Contact line and an Expires line.",
                   "Decide who reads and answers those messages.", f)


@check("Home page", "Website", ["Website defaced"])
def home_page(s):
    f = ["Website defaced"]
    if s.down:
        return finding("home_page", "Website", "problem", "Your site isn't loading", s.down, "High",
                       "Customers can't reach you.",
                       "Check your web host's status page, then contact them.",
                       "Find out what caused it. An attack and a full server can look the same from outside.", f)
    if s.home.status >= 500:
        return finding("home_page", "Website", "problem", "Your home page shows an error",
                       "The server answered with error %d." % s.home.status, "High", "Customers can't use your site.",
                       "Check your server's error log, or contact your web host.",
                       "Find out what changed just before it broke.", f)
    m = re.search(r"<title[^>]*>(.*?)</title>", s.home.text, re.I | re.S)
    title = re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()[:120] if m else ""
    s.state["title"] = title
    if re.search(r"\b(hacked by|pwned by|defaced by|0wned by)\b", s.home.text, re.I):
        return finding("home_page", "Website", "problem", "Your home page looks like it's been hacked",
                       'The page says something like "hacked by".', "Critical",
                       "Someone may have got in and changed your site.",
                       "Take the site offline, save a copy as evidence, and contact your host.",
                       "Find how they got in, restore a clean copy, then change every password.", f)
    return ok("home_page", "Website", "Your home page loads and looks normal",
              'Its title is "%s".' % title if title else "", f)


# ======================================================================
# Domain
# ======================================================================
def _date(text):
    return dt.datetime.fromisoformat(re.sub(r"\.\d+", "", text).replace("Z", "+00:00").replace(" ", "T"))


@check("Domain renewal and lock", "Domain", ["Domain renewal payment fails", "Domain name hijacked"])
def registration(s):
    try:
        data = s.net.registration(s.domain)
    except NotFound:
        raise NetError("This type of domain doesn't publish its end date. Check it with the company you bought it from.")
    out, end = [], None
    for e in data.get("events", []):
        if e.get("eventAction") == "expiration":
            end = _date(e["eventDate"])
    f = ["Domain renewal payment fails"]
    if end:
        if end.tzinfo is None:
            end = end.replace(tzinfo=dt.timezone.utc)
        days = (end - dt.datetime.now(dt.timezone.utc)).days
        if days <= 60:
            out.append(finding("renewal", "Domain", "problem", "Your domain runs out in %d days" % max(days, 0), "",
                               "Critical" if days <= 14 else "High" if days <= 30 else "Medium",
                               "If it lapses, your website and email stop, and someone else can buy the name.",
                               "Renew it today with the company you bought it from.",
                               "Turn on auto-renew and add a second payment card.", f))
        else:
            out.append(ok("renewal", "Domain", "Your domain is paid up", "%d days left." % days, f))
    else:
        out.append(finding("renewal", "Domain", "unknown", "Domain renewal", "The end date isn't published.", flaws=f))
    status = " ".join(data.get("status", [])).lower()
    f = ["Domain name hijacked"]
    if "transfer prohibited" in status:
        out.append(ok("lock", "Domain", "Your domain is locked against being moved", flaws=f))
    elif s.domain.endswith(".uk"):
        out.append(finding("lock", "Domain", "unknown", "Domain lock",
                           "UK domains don't publish this. Check your account has two-step login turned on.", flaws=f))
    else:
        out.append(finding("lock", "Domain", "problem", "Your domain isn't locked", "No transfer lock was found.",
                           "Medium", "It's easier for someone to move your domain to their own account.",
                           "Turn on transfer lock where you bought the domain, and two-step login on that account.",
                           "Check who else can sign in to that account.", f))
    return out


@check("Who can issue certificates", "Domain", ["Fake certificate for your web address"])
def caa(s):
    f = ["Fake certificate for your web address"]
    if s.net.dns(s.domain, "CAA")["answers"]:
        return ok("caa", "Domain", "Only companies you chose can issue your certificates", flaws=f)
    return finding("caa", "Domain", "look", "Any certificate company can issue one in your name",
                   "There's no CAA record.", "Low",
                   "A certificate helps a fake site look real, so it's worth limiting who can make one.",
                   "Add a CAA record naming the company you use, such as letsencrypt.org. Check which one you use first.",
                   "Sentowl also watches the public logs for new ones.", f)


@check("Certificates in your name", "Domain", ["Fake certificate for your web address"])
def cert_log(s):
    f, seen, names, recent = ["Fake certificate for your web address"], {}, set(), 0
    now = dt.datetime.now(dt.timezone.utc)
    for row in s.net.certificates(s.domain)[:3000]:
        m = re.search(r"O=\"?([^,\"]+)", str(row.get("issuer_name", "")))
        issuer = m.group(1).strip() if m else "Unknown company"
        seen[issuer] = seen.get(issuer, 0) + 1
        for n in str(row.get("name_value", "")).split("\n"):
            n = n.strip().lower().lstrip("*.")
            if n == s.domain or n.endswith("." + s.domain):
                names.add(n)
        try:
            start = _date(str(row.get("not_before", "")))
            start = start if start.tzinfo else start.replace(tzinfo=dt.timezone.utc)
            recent += (now - start).days <= 30
        except ValueError:
            pass
    if not seen and s.home and s.home.url.startswith("https://") and not s.cert_error:
        # The site has a certificate, so an empty answer means the logs are wrong, not that all is well.
        raise NetError("The public logs came back empty, although your site has a certificate. Try again later.")
    s.state["cert_issuers"] = sorted(seen)
    s.state["names"] = sorted(names)[:200]
    if not seen:
        return ok("cert_log", "Domain", "No certificates in the public logs yet", flaws=f)
    return ok("cert_log", "Domain", "Sentowl is watching the public certificate logs",
              "Issued by %s. %d new in the last 30 days." % (", ".join(sorted(seen)[:4]), recent), f)


@check("Forgotten web addresses", "Domain", ["Forgotten web addresses"])
def dangling(s):
    f = ["Forgotten web addresses"]
    if "names" not in s.state:
        try:
            cert_log(s)
        except NetError:
            raise NetError("The list of your web addresses wasn't available. Try again later.")
    names = [n for n in s.state["names"] if n != s.domain][:40]

    def dead(name):
        targets = s.net.dns(name, "CNAME")["answers"]
        if targets and s.net.dns(targets[0].rstrip("."), "A")["status"] == 3:
            return "%s points to %s, which no longer exists" % (name, targets[0].rstrip("."))
    with ThreadPoolExecutor(6) as pool:
        bad = [b for b in pool.map(dead, names) if b]
    if bad:
        return finding("dangling", "Domain", "problem", "An old web address of yours can be taken over",
                       "; ".join(bad[:5]) + ".", "High",
                       "Someone could claim that old service and run a scam on your real address.",
                       "Delete the old DNS record.", "Check whether anyone has used it already.", f)
    return ok("dangling", "Domain", "No dead web addresses found" if names else "You have no extra web addresses to check",
              "%d checked." % len(names) if names else "The public logs only list your main address.", f)


@check("Domain records", "Domain", ["Domain records changed"])
def records(s):
    f = ["Domain records changed"]
    ns = sorted(a.lower().rstrip(".") for a in s.net.dns(s.domain, "NS")["answers"])
    if not ns:
        raise NetError("The domain's name servers couldn't be read.")
    s.state["ns"] = ns
    s.state["mx"] = sorted(a.lower().split()[-1].rstrip(".") for a in s.mx())
    return ok("records", "Domain", "Sentowl knows your normal domain records",
              "You'll get an alert if they change. Run by %s." % ", ".join(sorted({main_domain(n) for n in ns})), f)


@check("Domain signing (DNSSEC)", "Domain", ["DNS security set up wrong"])
def dnssec(s):
    f = ["DNS security set up wrong"]
    normal = s.net.dns(s.domain, "NS")
    if normal["status"] == 2 and s.net.dns(s.domain, "NS", skip_checks=True)["answers"]:
        return finding("dnssec", "Domain", "problem", "Your domain's security signature is broken", "", "Critical",
                       "Many people can't reach your site or email at all.",
                       "Fix or remove the DS record where you bought the domain.",
                       "Turn on automatic key changes before using it again.", f)
    if normal["signed"]:
        return ok("dnssec", "Domain", "Your domain's answers are signed (DNSSEC)", flaws=f)
    return finding("dnssec", "Domain", "look", "Your domain's answers aren't signed (DNSSEC)", "", "Low",
                   "Signing makes it harder to send your visitors to a fake site.",
                   "If your DNS company offers DNSSEC as a simple switch, turn it on.",
                   "Run this check again, as a wrong setup can take your site offline.", f)


def lookalike_names(domain):
    name, _, ending = domain.partition(".")
    out = set()
    for i in range(len(name)):
        out.add(name[:i] + name[i + 1:])                                # missing letter
        out.add(name[:i] + name[i] + name[i:])                          # doubled letter
        if i + 1 < len(name):
            out.add(name[:i] + name[i + 1] + name[i] + name[i + 2:])    # swapped letters
    for a, b in (("o", "0"), ("l", "1"), ("i", "1"), ("i", "l"), ("m", "rn"), ("w", "vv"), ("e", "3"), ("a", "4")):
        if a in name:
            out.add(name.replace(a, b, 1))
    out |= {name + "-login", name + "-support", name + "-secure", "my" + name, "get" + name}
    valid = {n + "." + ending for n in out if len(n) > 2 and re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?", n)}
    for other in ("com", "co.uk", "net", "org", "co", "app"):
        if other != ending:
            valid.add(name + "." + other)
    valid.discard(domain)
    return sorted(valid)


@check("Lookalike addresses", "Domain", ["Lookalike web addresses"])
def lookalikes(s):
    f = ["Lookalike web addresses"]
    names = lookalike_names(s.domain)[:60]

    def taken(n):
        try:
            return n if s.net.dns(n, "NS")["answers"] else None
        except NetError:
            return "?"
    with ThreadPoolExecutor(8) as pool:
        got = list(pool.map(taken, names))
    if got.count("?") > len(names) // 2:
        raise NetError("The lookups kept failing. Try again later.")
    found = [g for g in got if g and g != "?"]
    s.state["lookalikes"] = found
    if found:
        return finding("lookalikes", "Domain", "look", "%d web address%s similar to yours %s taken" % (
                           len(found), "" if len(found) == 1 else "es", "is" if len(found) == 1 else "are"),
                       ", ".join(found[:12]) + (" and more." if len(found) > 12 else "."), "Low",
                       "Most will be harmless, or even yours. Some could be used to fool your customers.",
                       "Open your registrar's list and check which ones you own. Don't log in on any you don't recognise.",
                       "Report a fake one to its web host, and warn customers if it's copying you.", f)
    return ok("lookalikes", "Domain", "No similar web addresses found", "%d checked." % len(names), f)


# ======================================================================
# Email, seen from outside
# ======================================================================
@check("Fake emails in your name", "Email", ["Email address is easy to fake", "Unused domains can send email"])
def email_fakes(s):
    sends = bool(s.mx())
    f = ["Email address is easy to fake"] if sends else ["Unused domains can send email"]
    txt = s.net.dns(s.domain, "TXT")["answers"]
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    dmarc = [t for t in s.net.dns("_dmarc." + s.domain, "TXT")["answers"] if t.lower().startswith("v=dmarc1")]
    policy = ""
    if len(dmarc) == 1:
        m = re.search(r";\s*p\s*=\s*(\w+)", dmarc[0], re.I)
        policy = m.group(1).lower() if m else ""
    faults = []
    if not spf:
        faults.append("there's no SPF record")
    elif len(spf) > 1:
        faults.append("there are %d SPF records, so mail servers ignore them" % len(spf))
    elif re.search(r"(^|\s)\+?all\b", spf[0], re.I):
        faults.append("your SPF record lets anyone send as you")
    elif not re.search(r"[-~]all\b|redirect=", spf[0], re.I):
        faults.append("your SPF record doesn't say what to do with fakes")
    if not dmarc:
        faults.append("there's no DMARC record")
    elif len(dmarc) > 1:
        faults.append("there are %d DMARC records, so mail servers ignore them" % len(dmarc))
    elif policy not in ("quarantine", "reject"):
        faults.append("DMARC is only watching, so fakes still arrive")
    if not faults:
        return ok("email_fakes", "Email", "Fake emails in your name should get blocked",
                  "SPF and DMARC are set. Sentowl can't check DKIM from outside.", f)
    found = "; ".join(faults)
    found = found[0].upper() + found[1:] + "."
    if not sends:
        return finding("email_fakes", "Email", "problem", "Criminals could send email from this domain", found, "Medium",
                       "You don't receive email here, so nobody would notice.",
                       'Set SPF to "v=spf1 -all" and DMARC to "v=DMARC1; p=reject". '
                       "Only do this if nothing sends email from this domain.",
                       "Do the same for any other domain you own but don't use.", f)
    only_dmarc = len(faults) == 1 and not dmarc
    weak_only = bool(spf) and len(dmarc) == 1 and policy == "none" and len(faults) == 1
    return finding("email_fakes", "Email", "problem", "Someone could send emails that look like they're from you", found,
                   "Medium" if weak_only else "High",
                   "Scammers use this to send fake invoices to your customers.",
                   "Move DMARC from watching to quarantine, then reject, once the reports look right." if weak_only else
                   'You already have SPF. Add a DNS TXT record named _dmarc with the value "v=DMARC1; p=none". '
                   'If you never send email from this domain, use "v=DMARC1; p=reject" instead, which is stronger.'
                   if only_dmarc else
                   "Follow your email company's guide to set up SPF and DKIM. Then add DMARC, starting with p=none.",
                   "Read the DMARC reports for a few weeks before you get stricter, so real emails aren't lost.", f)


@check("Email encryption", "Email", ["Email sent without encryption"])
def mta_sts(s):
    f = ["Email sent without encryption"]
    if not s.mx():
        return ok("mta_sts", "Email", "This domain doesn't receive email, so there's nothing to protect", flaws=f)
    if any(t.lower().startswith("v=stsv1") for t in s.net.dns("_mta-sts." + s.domain, "TXT")["answers"]):
        return ok("mta_sts", "Email", "Email to you has to be encrypted (MTA-STS)", flaws=f)
    return finding("mta_sts", "Email", "look", "Email to you can be forced onto an insecure connection",
                   "MTA-STS isn't set up.", "Low", "Someone in the middle could read or redirect it.",
                   "Set up MTA-STS in testing mode first. Your email company should have a guide.",
                   "Turn on TLS reporting to see any failures.", f)


# ======================================================================
# Deeper checks. These only run once the owner proves the site is theirs.
# ======================================================================
PRIVATE = [
    ("/.env", "settings and passwords", lambda b: re.search(rb"(?m)^[A-Z][A-Z0-9_]{2,}\s*=", b) and b"<html" not in b.lower()),
    ("/.git/HEAD", "your source code", lambda b: re.match(rb"ref: refs/|[0-9a-f]{40}\s*$", b)),
    ("/backup.sql", "a database backup", lambda b: re.search(rb"CREATE TABLE|INSERT INTO|SQL dump", b, re.I)),
    ("/dump.sql", "a database backup", lambda b: re.search(rb"CREATE TABLE|INSERT INTO|SQL dump", b, re.I)),
    ("/database.sql", "a database backup", lambda b: re.search(rb"CREATE TABLE|INSERT INTO|SQL dump", b, re.I)),
    ("/backup.zip", "a backup file", lambda b: b.startswith(b"PK\x03\x04")),
    ("/site.zip", "a backup file", lambda b: b.startswith(b"PK\x03\x04")),
    ("/www.zip", "a backup file", lambda b: b.startswith(b"PK\x03\x04")),
    ("/wp-config.php.bak", "database passwords", lambda b: b"DB_PASSWORD" in b),
    ("/wp-config.php~", "database passwords", lambda b: b"DB_PASSWORD" in b),
    ("/config.php.bak", "settings", lambda b: b.lstrip().startswith(b"<?php")),
    ("/.htpasswd", "login details", lambda b: re.match(rb"[\w.-]+:(\$|\{SHA\}|[./0-9A-Za-z]{13}\s)", b)),
]


@check("Private files", "Website", ["Private files left on the website"], deep=True, web=True)
def private_files(s):
    f, hits = ["Private files left on the website"], []

    def look(item):
        path, what, test = item
        r = s.get(path, limit=2048, follow=False)
        # Only the file's type is checked. What's inside is never kept or shown.
        return (path, what) if r.status in (200, 206) and test(r.body) else None
    with ThreadPoolExecutor(4) as pool:
        hits = [h for h in pool.map(look, PRIVATE) if h]
    if hits:
        return finding("private_files", "Website", "problem", "Private files can be downloaded by anyone",
                       "Found %s." % ", ".join("%s (%s)" % h for h in hits), "Critical",
                       "They can contain passwords, code or customer details.",
                       "Delete them from the website now.",
                       "Change every password and key inside them, and check your logs for who downloaded them.", f)
    return ok("private_files", "Website", "No private files found", "%d common places checked." % len(PRIVATE), f)


@check("Admin pages", "Website", ["Admin page open to everyone"], deep=True, web=True)
def admin_pages(s):
    f = ["Admin page open to everyone"]
    paths = ["/admin", "/admin/login", "/administrator", "/wp-login.php", "/phpmyadmin/", "/adminer.php", "/manager/html"]

    def look(p):
        r = s.get(p, limit=100_000)
        same_site = main_domain(urllib.parse.urlsplit(r.url).hostname or "") == s.domain
        if same_site and ((r.status == 200 and re.search(r"type\s*=\s*[\"']?password", r.text, re.I))
                          or (r.status == 401 and r.get("www-authenticate"))):
            return p
    with ThreadPoolExecutor(4) as pool:
        found = [p for p in pool.map(look, paths) if p]
    if found:
        tools = any(x in p for p in found for x in ("phpmyadmin", "adminer", "manager"))
        return finding("admin_pages", "Website", "problem", "Anyone can reach your admin login",
                       "Found %s." % ", ".join(found), "Critical" if tools else "High",
                       "Hackers can guess passwords there all day.",
                       "Limit it to your own addresses or put it behind a VPN, and turn on two-step login.",
                       "Check the login history for anyone you don't recognise.", f)
    return ok("admin_pages", "Website", "No admin login found in the usual places", flaws=f)


@check("Debug pages", "Website", ["Debug mode left on"], deep=True, web=True)
def debug(s):
    f = ["Debug mode left on"]
    bad = r"Traceback \(most recent call last\)|Werkzeug Debugger|DEBUG = True|Stack trace:|Whoops, looks like something"
    pages = [s.get("/sentowl-check-" + secrets.token_hex(6), limit=200_000), s.get("/phpinfo.php", limit=200_000)]
    if re.search(bad, pages[0].text) or ("PHP Version" in pages[1].text and "phpinfo" in pages[1].text.lower()):
        return finding("debug", "Website", "problem", "Your live site is in debug mode",
                       "An error page shows the code behind your site.", "High",
                       "It can reveal settings, file names and sometimes passwords.",
                       "Turn debug mode off on the live site.", "Change any secret that was shown.", f)
    return ok("debug", "Website", "Debug mode is off", flaws=f)


@check("Other sites reading your data", "Website", ["Too open to other sites (CORS)"], deep=True, web=True)
def cors(s):
    f, origin = ["Too open to other sites (CORS)"], "https://sentowl-check.example"
    r = s.get("/", headers={"Origin": origin}, limit=1000)
    if r.get("access-control-allow-origin") == origin and r.get("access-control-allow-credentials").lower() == "true":
        return finding("cors", "Website", "problem", "Any website can read your users' data",
                       "The home page accepts requests from any site, with logins included.", "High",
                       "A harmful page could read what your logged-in users can see.",
                       "Allow only the exact sites you trust.", "Check your API pages for the same setting.", f)
    return ok("cors", "Website", "Other websites can't read your pages", flaws=f)


PORTS = {
    3306: ("MySQL database", "db"), 5432: ("PostgreSQL database", "db"), 1433: ("SQL Server database", "db"),
    27017: ("MongoDB database", "db"), 6379: ("Redis database", "db"), 9200: ("Elasticsearch", "db"),
    3389: ("Windows remote desktop", "remote"), 5900: ("VNC remote control", "remote"),
    2375: ("Docker controls", "docker"), 23: ("Telnet", "old"), 21: ("FTP", "old"), 445: ("Windows file sharing", "old"),
}


@check("Open doors", "Servers", ["Database open to the internet", "Remote access open to the internet",
                                 "Container controls left open", "Services nobody needs"], deep=True)
def ports(s):
    s.net.resolve(s.host)  # gives a clear message if the site can't be found
    with ThreadPoolExecutor(6) as pool:
        opened = [p for p, up in zip(PORTS, pool.map(lambda p: s.net.port_open(s.host, p), PORTS)) if up]
    s.state["ports"] = sorted(opened)
    groups = [
        ("db", "db_open", "Database open to the internet", "Your database can be reached from the internet", "Critical",
         "Anyone can try to get in, and open databases are often wiped for ransom.",
         "Block it in your firewall so only your own server can reach it.",
         "Change its password, then check for missing data or users you don't know."),
        ("remote", "remote_open", "Remote access open to the internet", "Remote control is open to the internet", "Critical",
         "It's one of the most common ways ransomware gets in.",
         "Close it, and use a VPN with two-step login instead.", "Check the login history for anyone you don't recognise."),
        ("docker", "docker_open", "Container controls left open", "Docker's controls are open to the internet", "Critical",
         "Whoever finds it can take over the whole server.", "Block port 2375 straight away.",
         "Look for containers you didn't start."),
        ("old", "old_open", "Services nobody needs", "Old or risky services are open to the internet", "High",
         "They give hackers more ways to try.", "Turn them off, or block them in your firewall. Use SFTP in place of FTP.",
         "Change any password that was used over Telnet or FTP."),
    ]
    out = []
    for kind, id, flaw, title, risk, why, fix, after in groups:
        hit = ["%s (port %d)" % (PORTS[p][0], p) for p in opened if PORTS[p][1] == kind]
        if hit:
            out.append(finding(id, "Servers", "problem", title, "Found %s." % ", ".join(hit), risk, why, fix, after, [flaw]))
    return out or ok("ports", "Servers", "No risky doors open", "%d common ones checked." % len(PORTS), [g[2] for g in groups])


# ======================================================================
def run(host, net, proven=False, off=()):
    """Runs every check, apart from patrols the owner switched off, and returns a report."""
    s = Scan(host, net, proven)
    try:
        try:
            s.home = net.fetch("https://%s/" % host)
        except CertProblem as e:
            s.cert_error = str(e)
            s.home = net.fetch("https://%s/" % host, verify=False)  # sentowl:ignore (only to read a site whose certificate is already reported as broken)
        except NetError:
            s.home = net.fetch("http://%s/" % host)
    except NetError as e:
        s.down = str(e)

    def one(c):
        if (c["deep"] and not proven) or not wanted(c["flaws"], off):
            return []
        try:
            if c["web"] and not s.home:
                raise NetError("The site didn't load.")
            got = c["fn"](s)
            return got if isinstance(got, list) else [got]
        except NetError as e:
            return [finding(c["fn"].__name__, c["patrol"], "unknown", c["name"], str(e), flaws=c["flaws"])]
        except Exception as e:  # a broken check must never look like a pass
            return [finding(c["fn"].__name__, c["patrol"], "unknown", c["name"],
                            "This check hit a problem (%s)." % e.__class__.__name__, flaws=c["flaws"])]
    quick = [c for c in CHECKS if c["fn"] is not dangling]
    with ThreadPoolExecutor(6) as pool:
        results = [x for group in pool.map(one, quick) for x in group]
    results += one(next(c for c in CHECKS if c["fn"] is dangling))  # needs the certificate list first
    results = [f for f in results if not f["flaws"] or wanted(f["flaws"], off)]
    order = {"problem": 0, "look": 1, "unknown": 2, "ok": 3}
    results.sort(key=lambda r: (order[r["status"]], RISKS.index(r["risk"]) if r["risk"] else 9, r["title"]))
    return dict(host=host, domain=s.domain, proven=proven, off=sorted(off), findings=results, state=s.state, down=bool(s.down),
                at=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                locked=[] if proven else [c["name"] for c in CHECKS if c["deep"] and wanted(c["flaws"], off)])
