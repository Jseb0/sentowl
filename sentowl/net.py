"""Everything that touches the internet lives here.

Safety rules:
- Only public addresses are contacted, so a web address can't be used to poke
  around your own home or office network.
- The address is looked up once and that exact address is used, so it can't be
  swapped between the check and the connection.
- Pages are read up to a size limit. Nothing is ever sent, changed or logged in to.
"""
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

AGENT = "Sentowl/1.0 (security check run by the site owner)"
TIMEOUT = 8
TWO_PART = {
    "co.uk", "org.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "ac.uk", "gov.uk", "nhs.uk", "sch.uk",
    "com.au", "net.au", "org.au", "co.nz", "org.nz", "co.za", "co.in", "net.in", "org.in", "com.br",
    "com.mx", "co.jp", "or.jp", "com.sg", "com.hk", "com.tr", "com.ng", "co.ke", "com.pk", "com.my",
    "co.il", "com.ar", "com.co", "com.cn", "co.kr", "com.tw", "com.ph", "com.ua", "com.pl", "com.es",
}


class NetError(Exception):
    """Something couldn't be reached or read. The text is shown to the user."""


class BadAddress(ValueError):
    """The user typed something that isn't a public web address."""


def clean_address(text):
    """Turn whatever was typed into a plain host name, or raise BadAddress."""
    text = (text or "").strip().lower()
    if "://" not in text:
        text = "https://" + text
    try:
        host = urllib.parse.urlsplit(text).hostname or ""
    except ValueError:
        host = ""
    host = host.rstrip(".")
    try:
        ipaddress.ip_address(host)
        raise BadAddress("Type a web address like example.com, not a number address.")
    except BadAddress:
        raise
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise BadAddress("That doesn't look like a web address. Try something like example.com.")
    label = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
    if len(host) > 253 or not re.fullmatch(r"(%s\.)+[a-z][a-z0-9-]*[a-z0-9]" % label, host):
        raise BadAddress("That doesn't look like a web address. Try something like example.com.")
    if host.endswith((".local", ".localhost", ".internal", ".lan", ".home.arpa", ".test")):
        raise BadAddress("That address only works inside a private network. Use a public one.")
    return host


def public_ip(text):
    """Is this an address out on the internet? Sees through IPv6 addresses that hide a private one inside."""
    ip = ipaddress.ip_address(text)
    if ip.version == 6:
        inside = ip.ipv4_mapped or ip.sixtofour
        if ip in ipaddress.ip_network("64:ff9b::/96") or ip in ipaddress.ip_network("::/96"):
            inside = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
        if ip.teredo or ip.is_site_local or ip in ipaddress.ip_network("64:ff9b:1::/48"):
            return False
        if inside is not None:
            return public_ip(str(inside))
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def main_domain(host):
    """shop.example.co.uk -> example.co.uk"""
    parts = host.split(".")
    keep = 3 if ".".join(parts[-2:]) in TWO_PART else 2
    return ".".join(parts[-keep:])


def tls_context(verify=True):
    ctx = ssl.create_default_context()
    # Some Mac installs of Python come without a list of trusted certificate companies.
    if not ctx.cert_store_stats().get("x509_ca") and os.path.exists("/etc/ssl/cert.pem"):
        ctx.load_verify_locations("/etc/ssl/cert.pem")
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


class Reply:
    def __init__(self, url, status, headers, body, hops=()):
        self.url, self.status, self.headers, self.body = url, status, headers, body
        self.hops = list(hops)

    def get(self, name, default=""):
        for k, v in self.headers:
            if k.lower() == name.lower():
                return v
        return default

    def all(self, name):
        return [v for k, v in self.headers if k.lower() == name.lower()]

    @property
    def text(self):
        return self.body.decode("utf-8", "replace")


class Net:
    """The real internet."""

    practice = False

    def __init__(self):
        self._ips = {}

    # ---- addresses -------------------------------------------------------
    def resolve(self, host):
        if host in self._ips:
            return self._ips[host]
        try:
            found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError):
            raise NetError("%s can't be found. Check the spelling, or the site may be down." % host)
        ips = []
        for item in found:
            ip = item[4][0].split("%")[0]
            if ip not in ips:
                ips.append(ip)
        if not ips or not all(public_ip(ip) for ip in ips):
            raise NetError("%s points to a private address, so Sentowl won't connect to it." % host)
        ips.sort(key=lambda ip: ":" in ip)  # older-style addresses first, they work everywhere
        self._ips[host] = ips
        return ips

    def _connect(self, host, port, timeout=TIMEOUT):
        last = None
        for ip in self.resolve(host)[:3]:
            try:
                return socket.create_connection((ip, port), timeout=timeout)
            except OSError as e:
                last = e
        raise NetError("%s didn't answer on port %d (%s)." % (host, port, last.__class__.__name__))

    def port_open(self, host, port):
        try:
            self._connect_first(host, port).close()
            return True
        except (OSError, NetError):
            return False

    def _connect_first(self, host, port):
        return socket.create_connection((self.resolve(host)[0], port), timeout=2.5)

    # ---- web pages -------------------------------------------------------
    def fetch(self, url, headers=None, limit=600_000, follow=True, verify=True):
        hops = []
        for _ in range(6):
            reply = self._one(url, headers or {}, limit, verify)
            reply.hops = list(hops)
            target = reply.get("location")
            if not (follow and reply.status in (301, 302, 303, 307, 308) and target):
                return reply
            hops.append(url)
            url = urllib.parse.urljoin(url, target)
        raise NetError("The site keeps sending visitors round in circles.")

    def _one(self, url, headers, limit, verify):
        part = urllib.parse.urlsplit(url)
        if part.scheme not in ("http", "https") or not part.hostname:
            raise NetError("The site sent visitors to an address that isn't a web page.")
        secure = part.scheme == "https"
        try:
            port = part.port or (443 if secure else 80)
        except ValueError:
            raise NetError("The site sent visitors to a broken address.")
        host = part.hostname
        sock = self._connect(host, port)
        try:
            if secure:
                sock = tls_context(verify).wrap_socket(sock, server_hostname=host)
            conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT)
            conn.sock = sock
            path = urllib.parse.quote(part.path or "/", safe="/%:@!$&'()*+,;=~-._")
            if part.query:
                path += "?" + urllib.parse.quote(part.query, safe="/%:@!$&'()*+,;=~-._?")
            hdrs = {"User-Agent": AGENT, "Accept": "*/*", "Accept-Encoding": "identity", "Connection": "close"}
            hdrs["Host"] = host if port in (80, 443) else "%s:%d" % (host, port)
            hdrs.update(headers)
            conn.request("GET", path, headers=hdrs)
            res = conn.getresponse()
            return Reply(url, res.status, res.getheaders(), res.read(limit))
        except ssl.SSLCertVerificationError as e:
            raise CertProblem(e.verify_message or "the certificate isn't valid")
        except ssl.SSLError:
            raise NetError("%s couldn't set up a secure connection." % host)
        except (OSError, http.client.HTTPException) as e:
            raise NetError("%s stopped answering (%s)." % (host, e.__class__.__name__))
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def cert_days_left(self, host):
        sock = self._connect(host, 443)
        try:
            with tls_context().wrap_socket(sock, server_hostname=host) as s:
                cert = s.getpeercert()
        except ssl.SSLCertVerificationError as e:
            raise CertProblem(e.verify_message or "the certificate isn't valid")
        except (ssl.SSLError, OSError):
            raise NetError("%s couldn't set up a secure connection." % host)
        return int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)

    def accepts_old_tls(self, host):
        """True or False, or NetError if this computer can't test it."""
        ctx = tls_context(verify=False)  # sentowl:ignore (only used to ask which old versions a server accepts, never to send anything)
        try:
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = ssl.TLSVersion.TLSv1
                ctx.maximum_version = ssl.TLSVersion.TLSv1_1
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            raise NetError("This computer can't test old encryption.")
        sock = self._connect(host, 443)
        try:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                return s.version() in ("TLSv1", "TLSv1.1")
        except ssl.SSLError as e:
            if "NO_PROTOCOLS" in str(e) or "no protocols" in str(e).lower():
                raise NetError("This computer can't test old encryption.")
            return False
        except OSError:
            return False
        finally:
            sock.close()

    # ---- public records --------------------------------------------------
    def _json(self, url, headers=None, timeout=12, limit=12_000_000, send=None):
        data = None if send is None else json.dumps(send).encode()
        req = urllib.request.Request(url, data, headers=dict({"User-Agent": AGENT, "Accept": "application/json"}, **(headers or {})))
        name = urllib.parse.urlsplit(url).hostname
        try:
            opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=tls_context()))
            with opener.open(req, timeout=timeout) as r:
                return json.loads(r.read(limit).decode("utf-8", "replace"))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise NotFound("%s has no record of it." % name)
            raise NetError("%s is busy or unavailable. Try again later." % name)
        except (OSError, ValueError, http.client.HTTPException):
            raise NetError("%s is busy or unavailable. Try again later." % name)

    def dns(self, name, kind, skip_checks=False):
        """Returns {"status": int, "signed": bool, "answers": [text, ...]}"""
        query = urllib.parse.urlencode({"name": name, "type": kind, "cd": "1" if skip_checks else "0"})
        try:
            data = self._json("https://cloudflare-dns.com/dns-query?" + query, {"Accept": "application/dns-json"}, 8)
        except NetError:
            data = self._json("https://dns.google/resolve?" + query, timeout=8)
        number = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257, "DS": 43}[kind]
        answers = [str(a.get("data", "")) for a in data.get("Answer", []) if a.get("type") == number]
        if kind == "TXT":
            answers = ["".join(re.findall(r'"((?:[^"\\]|\\.)*)"', a)) or a for a in answers]
        return {"status": data.get("Status", 2), "signed": bool(data.get("AD")), "answers": answers}

    def package_exists(self, kind, name):
        """Is there a public package with this name?"""
        url = ("https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@")) if kind == "npm" else "https://pypi.org/simple/%s/" % urllib.parse.quote(name)
        req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": AGENT})
        try:
            opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=tls_context()))
            with opener.open(req, timeout=12):
                return True
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return False
        except (OSError, http.client.HTTPException):
            pass
        raise NetError("The public package list is busy. Try again later.")

    def known_holes(self, packages):
        """packages: [(ecosystem, name, version)]. Asks osv.dev and returns {(ecosystem, name, version): [ids]}."""
        out = {}
        for i in range(0, len(packages), 500):
            part = packages[i:i + 500]
            got = self._json("https://api.osv.dev/v1/querybatch", {"Content-Type": "application/json"}, 30, send={
                "queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in part]})
            results = got.get("results", [])
            if len(results) != len(part):
                raise NetError("osv.dev gave an incomplete answer. Try again later.")
            for p, r in zip(part, results):
                ids = [v["id"] for v in (r or {}).get("vulns", [])]
                if ids:
                    out[p] = ids
        return out

    def online(self):
        """Is this computer itself connected? Otherwise every site would look like it's down."""
        for name in ("cloudflare.com", "google.com"):
            try:
                if self.dns(name, "A")["answers"]:
                    return True
            except NetError:
                pass
        return False

    def registration(self, domain):
        return self._json("https://rdap.org/domain/" + urllib.parse.quote(domain))

    def certificates(self, domain):
        """Certificates that are still valid, from the public logs."""
        def ask(**extra):
            url = "https://crt.sh/?" + urllib.parse.urlencode(dict(q=domain, output="json", **extra))
            try:
                return self._json(url, timeout=40)
            except NotFound:
                raise
            except NetError:  # crt.sh is often busy for a moment
                time.sleep(3)
                return self._json(url, timeout=40)
        rows = ask(exclude="expired") or ask()  # its "valid only" answer is sometimes blank when the full one isn't
        now = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())
        return [r for r in rows if str(r.get("not_after", "9999")) >= now] if isinstance(rows, list) else []


class CertProblem(NetError):
    """The site's security certificate can't be trusted."""


class NotFound(NetError):
    """A public record doesn't exist."""
