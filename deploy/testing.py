"""Shared by the automatic tests that use the real server. Only works in TEST_MODE."""
import http.cookiejar
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

URL, HERE = "https://localhost", os.path.dirname(os.path.abspath(__file__))
COMPOSE = ["docker", "compose", "--env-file", os.path.join(HERE, ".env"), "-f", os.path.join(HERE, "compose.yaml")]


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, stdout=subprocess.PIPE, **kw).stdout.decode()


def inside(code):
    return sh(*COMPOSE, "exec", "-T", "app", "python", "-c", code)


CA = "/tmp/caddy-root.crt"
sh(*COMPOSE, "cp", "web:/data/caddy/pki/authorities/local/root.crt", CA)
jar = http.cookiejar.CookieJar()
web = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar), urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=CA)))


def ask(path, form=None, data=None, key=""):
    body = urllib.parse.urlencode(form).encode() if form is not None else json.dumps(data).encode() if data is not None else None
    h = {"Origin": URL} if body is not None else {}
    if key:
        h["X-Sentowl"] = key
    if data is not None:
        h["Content-Type"] = "application/json"
    try:
        with web.open(urllib.request.Request(URL + path, body, h), timeout=60) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def need(what, ok):
    print(("ok    " if ok else "FAIL  ") + what, flush=True)
    if not ok:
        sys.exit(1)


PW = "three-purple-kettles-91"


def join(email):
    """Signs up, confirms and logs in. Returns the key that the page's requests need."""
    need("sign up", "Check your email" in ask("/signup", dict(email=email, password=PW, agree="yes"))[1])
    body = inside("import sqlite3; print(sqlite3.connect('/data/accounts.db').execute('select body from outbox where address=?', ('%s',)).fetchone()[0])" % email)
    need("confirm email", "ready" in ask(re.search(r"/verify/[\w-]+", body).group(0), {})[1])
    need("log in", "Your sites" in ask("/login", dict(email=email, password=PW))[1])
    return re.search(r'name="key" content="([^"]+)"', ask("/app")[1]).group(1)


def download():
    with web.open(URL + "/sentowl-agent.pyz") as r, open("/tmp/sentowl-agent.pyz", "wb") as f:
        f.write(r.read())
