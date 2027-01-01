"""A pretend business with a weak website, so you can see Sentowl work safely.

It only exists inside Sentowl. Nothing here touches the internet.
"""
import datetime as dt
import urllib.parse

from .net import Net, NetError, Reply

HOST = "practice-shop.example"

# name: (button label, does it start switched on?)
WEAK = {
    "no_dmarc": ("DMARC is only watching", True),
    "no_headers": ("Browser protections missing", True),
    "weak_cookie": ("Weak login cookie", True),
    "old_jquery": ("Old jQuery", True),
    "version_leak": ("Server gives away its version", True),
    "cert_soon": ("Certificate about to run out", True),
}
ATTACKS = {
    "defaced": "Hack the home page",
    "backup_left": "Leave a backup online",
    "db_open": "Open the database",
    "admin_open": "Expose the admin page",
    "debug_on": "Turn on debug mode",
    "fake_cert": "Issue a fake certificate",
    "ns_changed": "Hijack the domain records",
    "new_script": "Plant a card-stealing script",
    "email_open": "Remove the email protection",
    "offline": "Knock the site offline",
}


class Shop:
    """The pretend website and the switches that break it."""

    def __init__(self):
        self.on = {k: v[1] for k, v in WEAK.items()}
        self.on.update({k: False for k in ATTACKS})

    def set(self, name, value):
        if name not in self.on:
            raise KeyError(name)
        self.on[name] = bool(value)

    def set_all(self, value):
        for k in self.on:
            self.on[k] = bool(value)

    def page(self, path, asked):
        on, path = self.on, urllib.parse.urlsplit(path).path
        h = [("Content-Type", "text/html; charset=utf-8")]
        h.append(("Server", "Apache/2.4.41 (Ubuntu)" if on["version_leak"] else "Apache"))
        h.append(("X-Frame-Options", "SAMEORIGIN"))
        if not on["no_headers"]:
            h += [("Strict-Transport-Security", "max-age=31536000"), ("X-Content-Type-Options", "nosniff"),
                  ("Content-Security-Policy", "default-src 'self'")]
        if path == "/":
            cookie = "session=abc123; Path=/"
            h.append(("Set-Cookie", cookie if on["weak_cookie"] else cookie + "; Secure; HttpOnly; SameSite=Lax"))
            if on["defaced"]:
                return 200, h, b"<title>Oops</title><h1>Hacked by nobody</h1>"
            html = "<title>Practice Shop</title><h1>Practice Shop</h1><script src='/js/jquery-%s.min.js'></script>" % (
                "1.12.4" if on["old_jquery"] else "3.7.1")
            if on["new_script"]:
                html += "<script src='https://cdn.checkout-stats.example/pay.js'></script>"
            return 200, h, html.encode()
        if path == "/.well-known/security.txt":
            return 200, h, b"Contact: mailto:security@practice-shop.example\nExpires: 2030-01-01T00:00:00Z\n"
        if path == "/backup.sql" and on["backup_left"]:
            return 200, h, b"-- SQL dump of a pretend shop\nCREATE TABLE customers (id INT);\n"
        if path == "/admin" and on["admin_open"]:
            return 200, h, b"<form><input name=user><input type='password' name=pass></form>"
        if on["debug_on"]:
            return 404, h, b"<pre>Traceback (most recent call last):\n  File \"shop.py\"</pre>"
        return 404, h, b"<h1>Page not found</h1>"


class PracticeNet(Net):
    """Answers for the pretend shop. Never contacts the internet."""

    practice = True

    def __init__(self, shop):
        super().__init__()
        self.shop = shop

    def online(self):
        return True

    def resolve(self, host):
        return ["127.0.0.1"]

    def _one(self, url, headers, limit, verify):
        part = urllib.parse.urlsplit(url)
        if part.hostname != HOST or self.shop.on["offline"]:
            raise NetError("%s didn't answer on port 443 (TimeoutError)." % part.hostname)
        if part.scheme == "http":  # the pretend shop sends everyone to the secure address
            return Reply(url, 301, [("Location", "https://%s%s" % (HOST, part.path or "/"))], b"")
        status, got, body = self.shop.page(part.path or "/", headers)
        return Reply(url, status, got, body[:limit])

    def cert_days_left(self, host):
        if self.shop.on["offline"]:
            raise NetError("%s didn't answer." % host)
        return 5 if self.shop.on["cert_soon"] else 74

    def accepts_old_tls(self, host):
        return False

    def port_open(self, host, port):
        return port == 3306 and self.shop.on["db_open"]

    def dns(self, name, kind, skip_checks=False):
        on, a = self.shop.on, []
        if name == HOST:
            a = {
                "NS": ["ns1.unknown-host.example.", "ns2.unknown-host.example."] if on["ns_changed"]
                else ["ns1.good-dns.example.", "ns2.good-dns.example."],
                "MX": ["10 mail.good-mail.example."],
                "TXT": [] if on["email_open"] else ["v=spf1 include:good-mail.example -all"],
                "CAA": ['0 issue "letsencrypt.org"'],
                "A": ["127.0.0.1"],
            }.get(kind, [])
        elif name == "_dmarc." + HOST and kind == "TXT" and not on["email_open"]:
            a = ["v=DMARC1; p=%s; rua=mailto:dmarc@%s" % ("none" if on["no_dmarc"] else "reject", HOST)]
        elif name == "_mta-sts." + HOST and kind == "TXT":
            a = ["v=STSv1; id=1"]
        return {"status": 0 if a else 3, "signed": True, "answers": a}

    def registration(self, domain):
        end = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=300)
        return {"events": [{"eventAction": "expiration", "eventDate": end.isoformat()}],
                "status": ["client transfer prohibited"]}

    def certificates(self, domain):
        start = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=16)).strftime("%Y-%m-%dT%H:%M:%S")
        rows = [{"issuer_name": "C=US, O=Let's Encrypt, CN=R3", "name_value": HOST, "not_before": start}]
        if self.shop.on["fake_cert"]:
            rows.append({"issuer_name": "C=XX, O=Unknown Certs Ltd, CN=X1", "name_value": HOST, "not_before": start})
        return rows
