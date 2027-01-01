"""The app you see in your browser. It only listens on this computer."""
import json
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import catalog, github, setup
from .net import BadAddress, clean_address
from .practice import ATTACKS, HOST as PRACTICE, WEAK
from .watch import Owl, kind, label

HERE = os.path.dirname(os.path.abspath(__file__))
TIMES = {3600, 21600, 86400}


def make_server(owl, port):
    key = secrets.token_urlsafe(24)  # only the page we served knows this, so other websites can't send orders

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "Sentowl", ""

        def log_message(self, *a):
            pass

        def reply(self, code, body, kind="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            for k, v in (("Content-Type", kind + "; charset=utf-8"), ("Content-Length", str(len(data))),
                         ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                         ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer"),
                         ("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; "
                                                     "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'")):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def trusted(self):
            """Stops other websites reaching Sentowl through your browser."""
            port = self.server.server_address[1]
            return self.headers.get("Host") in ("127.0.0.1:%d" % port, "localhost:%d" % port)

        def do_GET(self):
            if not self.trusted():
                return self.reply(403, {"error": "Open Sentowl at its own address."})
            path = self.path.split("?")[0]
            files = {"/app.js": "text/javascript", "/app.css": "text/css"}
            if path == "/":
                with open(os.path.join(HERE, "static", "index.html"), "rb") as f:
                    return self.reply(200, f.read().replace(b"__KEY__", key.encode()), "text/html")
            if path in files:
                with open(os.path.join(HERE, "static", path[1:]), "rb") as f:
                    return self.reply(200, f.read(), files[path])
            if path == "/api/state" and secrets.compare_digest(self.headers.get("X-Sentowl", ""), key):
                return self.reply(200, state(owl))
            if path == "/api/risks" and secrets.compare_digest(self.headers.get("X-Sentowl", ""), key):
                return self.reply(200, owl.risks())
            self.reply(404, {"error": "Not found."})

        def do_POST(self):
            if not self.trusted() or not secrets.compare_digest(self.headers.get("X-Sentowl", ""), key):
                return self.reply(403, {"error": "Reload the page and try again."})
            try:
                size = int(self.headers.get("Content-Length", 0))
                if size > 10_000:
                    raise ValueError
                data = json.loads(self.rfile.read(size) or b"{}")
                if not isinstance(data, dict):
                    raise ValueError
            except ValueError:
                return self.reply(400, {"error": "That request couldn't be read."})
            try:
                code, body = act(owl, self.path, data)
            except (BadAddress, ValueError) as e:
                code, body = 400, {"error": str(e)}
            self.reply(code, body)

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def state(owl):
    sites = []
    for row in owl.q("SELECT * FROM sites ORDER BY added"):
        s = dict(row)
        s["busy"] = s["host"] in owl.busy
        s["practice"], s["kind"], s["label"] = s["host"] == PRACTICE, kind(s["host"]), label(s["host"])
        s["report"] = owl.latest(s["host"])
        s["alerts"] = [dict(a) for a in owl.q("SELECT * FROM alerts WHERE host=? ORDER BY id DESC LIMIT 60", s["host"])]
        sites.append(s)
    rows = owl.risks()
    return {"sites": sites, "hosted": owl.hosted, "patrols": catalog.summary(rows, owl.off()),
            "version": str(hash(json.dumps([(r["state"], r["note"], r["answer"], r["old"]) for r in rows]))), "offline": sorted(owl.offline),
            "key_page": github.KEY_PAGE, "setup": [dict(name=n, question=q, hides=len(f), answer=owl.setup().get(n, "")) for n, q, f in setup.QUESTIONS], "practice": {
        "host": PRACTICE,
        "attacks": [dict(id=k, label=v, on=owl.shop.on[k]) for k, v in ATTACKS.items()],
        "weak": sum(owl.shop.on[k] for k in WEAK)}}


def act(owl, path, data):
    if path == "/api/practice/start":
        owl.add(PRACTICE)
        owl.watch(PRACTICE, not owl.hosted)
        owl.scan(PRACTICE)
        return 200, {"host": PRACTICE}
    if path == "/api/add":
        if data.get("permission") is not True:
            return 400, {"error": "Tick the box to confirm you own this site or have permission to check it."}
        host = clean_address(str(data.get("address", "")))
        owl.add(host)
        owl.start_scan(host)
        return 200, {"host": host}

    if path in ("/api/add_computer", "/api/add_code", "/api/add_github"):
        host = owl.add_computer() if path == "/api/add_computer" else owl.add_code(str(data.get("folder", ""))) \
            if path == "/api/add_code" else owl.add_github(str(data.get("key", "")))
        owl.start_scan(host)
        return 200, {"host": host}
    if path == "/api/answer":
        if data.get("flaw") not in catalog.RISKS or data.get("answer") not in catalog.ANSWERS | {""}:
            return 400, {"error": "Pick one of the listed answers."}
        owl.answer(data["flaw"], data["answer"])
        return 200, {}
    if path == "/api/setup":
        if data.get("name") not in {n for n, _, _ in setup.QUESTIONS} or data.get("answer") not in ("yes", "no", ""):
            return 400, {"error": "Pick yes or no."}
        owl.set_up(data["name"], data["answer"])
        return 200, {}
    if path == "/api/patrol":
        if data.get("name") not in catalog.PATROLS:
            return 400, {"error": "Pick one of the listed patrols."}
        owl.set_patrol(data["name"], data.get("on") is True)
        return 200, {}

    host = str(data.get("host", ""))
    if not owl.site(host):
        return 404, {"error": "That site isn't on your list."}
    if path == "/api/scan":
        owl.start_scan(host)
        return 200, {}
    if path == "/api/prove" and kind(host) == "site":
        result = owl.prove(host)
        if result is not True:
            return 400, {"error": result}
        owl.start_scan(host)
        return 200, {}
    if path == "/api/watch":
        every = data.get("every")
        if owl.hosted and data.get("on") and kind(host) == "site" and host != PRACTICE and not owl.site(host)["proven"]:
            return 400, {"error": "Prove this site is yours first. Then Sentowl can keep watch on it."}
        if every is not None and every not in TIMES:
            return 400, {"error": "Pick one of the listed times."}
        owl.watch(host, bool(data.get("on")), None if host == PRACTICE else every)
        return 200, {}
    if path == "/api/remove":
        owl.remove(host)
        return 200, {}
    if path == "/api/practice/set" and host == PRACTICE:
        if data.get("fix_all"):
            owl.shop.set_all(False)
        elif data.get("name") in ATTACKS:
            owl.shop.set(data["name"], bool(data.get("on")))
        else:
            return 400, {"error": "Pick one of the listed attacks."}
        owl.scan(host)
        return 200, {}
    return 404, {"error": "Not found."}


def main(port=8420, open_browser=True):
    owl = Owl()
    server = None
    for p in range(port, port + 20):
        try:
            server = make_server(owl, p)
            break
        except OSError:
            continue
    if not server:
        raise SystemExit("Sentowl couldn't start. Close other copies of it and try again.")
    threading.Thread(target=owl.patrol, daemon=True).start()
    url = "http://127.0.0.1:%d/" % server.server_address[1]
    print("\nSentowl is awake. Open %s\nKeep this window open. Press Control-C to stop.\n" % url)
    if open_browser:
        import webbrowser
        threading.Timer(0.6, webbrowser.open, (url,)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nSentowl has stopped watching.")
