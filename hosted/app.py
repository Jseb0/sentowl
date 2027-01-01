"""The website: sign-up, login, settings and the Sentowl app itself."""
import datetime as dt
import hashlib
import io
import json
import os
import re
import secrets
import tempfile
import threading
import zipapp

import segno
from flask import Flask, Response, abort, g, jsonify, redirect, render_template, request
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

import sentowl
from sentowl import app as core, catalog
from sentowl.checks import RISKS
from sentowl.net import BadAddress
from sentowl.watch import kind, stamp

from .accounts import DAY, Accounts, weak
from .billing import Billing
from .config import Config
from .fleet import Fleet

STATIC = os.path.join(os.path.dirname(sentowl.__file__), "static")
HOUR = 3600
STATE_KEYS = {"remote_tools", "listening", "jobs", "admins", "ai_plugins", "extensions", "managed", "editor"}
AGENT_FILES = {"__init__.py", "agent.py", "guard.py", "catalog.py", "checks.py", "computer.py", "net.py", "risks.csv"}
MOST_SITES, MOST_COMPUTERS = 10, 25



def draw_eye():
    """The picture on the home page: one line per risk, grouped by patrol. The ones Sentowl checks itself are lit."""
    gap, auto, lines, turn = 2.6, catalog.automatic(), [], 1.3
    step = (360 - gap * len(catalog.PATROLS)) / len(catalog.RISKS)
    for p in catalog.PATROLS:
        mine = [r for r in catalog.RISKS.values() if r["Patrol"] == p]
        for r in sorted(mine, key=lambda r: (r["Flaw"] not in auto, catalog.ORDER[r["Risk"]])):
            lines.append((round(turn + step / 2, 2), 212 - 14 * catalog.ORDER[r["Risk"]], r["Flaw"] in auto))
            turn += step
        turn += gap
    return lines


EYE = draw_eye()

def build_agent():
    """Packs the connect program into one file that Python can run."""
    folder = os.path.dirname(sentowl.__file__)
    with tempfile.TemporaryDirectory() as t:
        os.mkdir(os.path.join(t, "sentowl"))
        for name in sorted(AGENT_FILES):
            with open(os.path.join(folder, name), "rb") as a, open(os.path.join(t, "sentowl", name), "wb") as b:
                b.write(a.read())
        out = io.BytesIO()
        zipapp.create_archive(t, out, interpreter="/usr/bin/env python3", main="sentowl.agent:main")
        return out.getvalue()


def clean_report(data, host):
    """Keeps only what a real report can contain. A computer we don't control sent this, so nothing in it is trusted."""
    def text(x, most=400):
        return re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]", " ", str(x))[:most]
    def rows(x, most):
        return x[:most] if isinstance(x, list) else []
    out = []
    for f in rows(data.get("findings"), 80):
        if not isinstance(f, dict) or f.get("status") not in ("problem", "look", "ok", "unknown") or not re.match(r"^\w{1,30}$", str(f.get("id"))):
            continue
        out.append(dict(id=f["id"], patrol="Devices", status=f["status"], title=text(f.get("title"), 160), found=text(f.get("found")),
                        risk=f.get("risk") if f.get("risk") in RISKS else "", why=text(f.get("why")), fix=text(f.get("fix")), after=text(f.get("after")),
                        flaws=[x for x in rows(f.get("flaws"), 5) if isinstance(x, str) and x in catalog.RISKS]))
    state = data.get("state") if isinstance(data.get("state"), dict) else {}
    state = {k: sorted({text(x, 160) for x in v[:400]}) for k, v in state.items() if k in STATE_KEYS and isinstance(v, list)}
    return dict(host=host, domain=host, proven=True, off=[], findings=out, state=state, down=False, at=stamp(), locked=[])


def create_app(config=None, start=True):
    config = config or Config()
    accounts = Accounts(config)
    fleet, billing = Fleet(config, accounts), Billing(config, accounts)
    agent = build_agent()
    app = Flask(__name__, template_folder="pages", static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = 400_000
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=0)
    app.sentowl = dict(config=config, accounts=accounts, fleet=fleet, billing=billing)
    secure = config.url.startswith("https://")
    COOKIE = "__Host-sentowl" if secure else "sentowl"
    if start:
        threading.Thread(target=fleet.forever, daemon=True).start()

    # ---- every request -----------------------------------------------------
    @app.before_request
    def guard():
        if request.path == "/healthz":
            return None
        if request.host != config.host:
            abort(400)
        if request.method not in ("GET", "HEAD") and request.path not in ("/agent/connect", "/agent/report", "/agent/guard", "/stripe"):
            if request.headers.get("Origin") != config.url:  # only our own pages may send orders
                abort(403)
        g.token = request.cookies.get(COOKIE, "")
        g.session = accounts.session(g.token)
        g.user = accounts.user(g.session["user"]) if g.session else None
        if g.session and not g.user:
            g.session = None

    @app.after_request
    def headers(r):
        r.headers["Content-Security-Policy"] = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
                                                "base-uri 'none'; frame-ancestors 'none'; form-action 'self' https://checkout.stripe.com https://billing.stripe.com")
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["X-Frame-Options"] = "DENY"
        r.headers["Referrer-Policy"] = "same-origin"  # reset links never leak elsewhere. "no-referrer" would hide Origin, which guard() needs.
        r.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        r.headers.setdefault("Cache-Control", "no-store")
        if secure:
            r.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return r

    @app.errorhandler(HTTPException)
    def trouble(e):
        words = {400: "That request wasn't right.", 403: "That didn't come from a Sentowl page. Go back, reload and try again.", 404: "There's nothing at this address.",
                 413: "That's too big.", 429: "Too many tries. Wait a while, then try again."}.get(e.code, "Something went wrong. Try again in a minute.")
        if request.path.startswith(("/api/", "/agent/")):
            return jsonify(error=words), e.code
        return page("message.html", title="Sorry", text=words), e.code

    @app.errorhandler(Exception)
    def broken(e):
        app.logger.exception("A page failed")
        return trouble(type("E", (HTTPException,), {"code": 500})())

    def page(name, **kw):
        return render_template(name, c=config, user=g.get("user") if g.get("session") and g.session["full"] else None, **kw)

    def signed_in():
        return g.user if g.session and g.session["full"] and g.user["verified"] else None

    def need_user():
        return signed_in() or abort(redirect("/login"))

    def ip():
        return request.remote_addr or "?"

    def with_cookie(r, token, age=14 * DAY):
        r.set_cookie(COOKIE, token, max_age=age, secure=secure, httponly=True, samesite="Lax", path="/")
        return r

    def field(name, most=300):
        return request.form.get(name, "")[:most]

    def notice(user, subject, text):
        fleet.mail(user["email"], subject, text + "\n\nIf this wasn't you, reset your password now: %s/forgot" % config.url, user["id"])

    # ---- open pages ----------------------------------------------------------
    @app.get("/")
    def home():
        return redirect("/app") if signed_in() else page("home.html", auto=len(catalog.automatic()), total=len(catalog.RISKS), eye=EYE)

    @app.get("/privacy")
    def privacy():
        return page("privacy.html")

    @app.get("/terms")
    def terms():
        return page("terms.html")

    @app.get("/healthz")
    def health():
        ok = fleet.healthy() or not start
        return ("ok" if ok else "the watch has stopped"), 200 if ok else 503

    @app.get("/.well-known/security.txt")
    def security_txt():
        end = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=180)).strftime("%Y-%m-%dT00:00:00Z")
        return Response("Contact: mailto:%s\nExpires: %s\n" % (config.contact, end), mimetype="text/plain")

    @app.get("/<any('app.js','app.css','site.css'):name>")
    def static_file(name):
        folder = STATIC if name.startswith("app.") else os.path.join(os.path.dirname(os.path.abspath(__file__)), "pages")
        with open(os.path.join(folder, name), "rb") as f:
            return Response(f.read(), mimetype="text/javascript" if name.endswith("js") else "text/css")

    @app.get("/sentowl-agent.pyz")
    def agent_file():
        return Response(agent, mimetype="application/octet-stream", headers={"Content-Disposition": "attachment; filename=sentowl-agent.pyz"})

    # ---- signing up and in -----------------------------------------------------
    @app.route("/signup", methods=["GET", "POST"])
    def signup():
        if signed_in():
            return redirect("/app")
        if config.signups == "closed":
            return page("message.html", title="Sign-ups are closed", text="Sentowl isn't taking new customers right now.")
        if request.method == "GET":
            return page("signup.html")
        email, pw = accounts.clean_email(field("email")), field("password")
        if not accounts.allow("signup " + ip(), 10, HOUR):
            abort(429)
        why = ""
        if config.signups == "invite" and not secrets.compare_digest(field("invite").strip().encode(), config.invite.encode()):
            why = "That invite code isn't right."
        elif not email:
            why = "That email address doesn't look right."
        elif request.form.get("agree") != "yes":
            why = "Tick the box to agree to the terms."
        why = why or weak(pw, email)
        if why:
            return page("signup.html", error=why, email=field("email")), 400
        if accounts.allow("mail " + email.lower(), 5, HOUR):
            id = accounts.sign_up(email, pw)
            if id:
                fleet.mail(email, "Confirm your email", "Open this link to finish setting up Sentowl. It works for 24 hours.\n\n%s/verify/%s\n\nIf you didn't sign up, ignore this email." %
                           (config.url, accounts.link(id, "verify", DAY)))
            else:
                fleet.mail(email, "You already have an account", "Someone tried to sign up to Sentowl with this email, but you already have an account.\n\nLog in: %s/login\nForgotten your password? %s/forgot" % (config.url, config.url))
        return page("message.html", title="Check your email", text="If that address can be used, a link is on its way to it. It works for 24 hours. Look in your junk folder too.")

    @app.route("/verify/<token>", methods=["GET", "POST"])
    def verify(token):
        if request.method == "GET":  # a button, so that email scanners that open links don't use it up
            return page("confirm.html", title="Confirm your email", text="Press the button to finish.", button="Confirm my email")
        id = accounts.use_link(token, "verify")
        if not id:
            return page("message.html", title="That link doesn't work", text="It may have run out or been used already. Sign up again to get a new one."), 400
        accounts.q("UPDATE users SET verified=1 WHERE id=?", id)
        return page("message.html", title="You're ready", text="Your email is confirmed.", link="/login", button="Log in")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if signed_in():
            return redirect("/app")
        if request.method == "GET":
            return page("login.html")
        email = field("email").strip().lower()
        if not (accounts.allow("login ip " + ip(), 40, 900) and accounts.allow("login %s %s" % (email, ip()), 8, 900) and accounts.allow("login " + email, 60, 900)):
            abort(429)
        user = accounts.log_in(email, field("password"))
        if not user:
            return page("login.html", error="That email and password don't match.", email=field("email")), 401
        accounts.close_session(g.token)
        if user["totp_on"]:
            return with_cookie(redirect("/login/code", 303), accounts.open_session(user["id"], full=False), 600)
        return with_cookie(redirect("/app", 303), accounts.open_session(user["id"]))

    @app.route("/login/code", methods=["GET", "POST"])
    def login_code():
        if not g.session or g.session["full"]:
            return redirect("/login")
        if request.method == "GET":
            return page("code.html")
        if not accounts.allow("code " + g.user["id"], 8, 900):
            abort(429)
        if not accounts.check_code(g.user["id"], field("code", 40)):
            return page("code.html", error="That code isn't right. Wait for the next one and try again."), 401
        accounts.close_session(g.token)
        return with_cookie(redirect("/app", 303), accounts.open_session(g.user["id"]))

    @app.post("/logout")
    def logout():
        accounts.close_session(g.token)
        return with_cookie(redirect("/", 303), "", 0)

    @app.route("/forgot", methods=["GET", "POST"])
    def forgot():
        if request.method == "GET":
            return page("forgot.html")
        email = accounts.clean_email(field("email"))
        if not accounts.allow("forgot " + ip(), 10, HOUR):
            abort(429)
        user = accounts.by_email(email) if email else None
        if user and user["verified"] and accounts.allow("mail " + email.lower(), 5, HOUR):
            fleet.mail(email, "Reset your password", "Open this link to pick a new password. It works for 1 hour.\n\n%s/reset/%s\n\nIf you didn't ask for this, ignore this email." %
                       (config.url, accounts.link(user["id"], "reset", HOUR)), user["id"])
        return page("message.html", title="Check your email", text="If there's an account with that address, a link is on its way. It works for 1 hour.")

    @app.route("/reset/<token>", methods=["GET", "POST"])
    def reset(token):
        id = accounts.use_link(token, "reset", keep=True)
        if not id:
            return page("message.html", title="That link doesn't work", text="It may have run out or been used already.", link="/forgot", button="Get a new link"), 400
        if request.method == "GET":
            return page("reset.html")
        user, pw = accounts.user(id), field("password")
        why = weak(pw, user["email"])
        if why:
            return page("reset.html", error=why), 400
        accounts.set_password(id, pw)  # also signs out everywhere. The second login step stays on.
        fleet.mail(user["email"], "Your password was changed", "Your Sentowl password was just changed, and every device was signed out.\n\nIf this wasn't you, reset it again now: %s/forgot" % config.url, id)
        return page("message.html", title="Password changed", text="Every device has been signed out.", link="/login", button="Log in")

    # ---- settings ------------------------------------------------------------
    @app.get("/settings")
    def settings(**kw):
        me = need_user()
        return page("settings.html", me=accounts.user(me["id"]), csrf=g.session["csrf"], paid=config.paid, can=accounts.can_use(accounts.user(me["id"])), **kw)

    def sure(me):
        """Big changes need the password again, and the code if it's on, in case someone else is at the keyboard."""
        if not secrets.compare_digest(field("csrf"), g.session["csrf"]):
            abort(403)
        if not accounts.allow("sure " + me["id"], 10, 900):
            abort(429)
        if not accounts.log_in(me["email"], field("password")):
            return "That password isn't right."
        if me["totp_on"] and not accounts.check_code(me["id"], field("code", 40)):
            return "That code isn't right. Each code works once, so wait for the next one."
        return ""

    @app.post("/settings/<what>")
    def change(what):
        me = need_user()
        if what == "emails":
            if not secrets.compare_digest(field("csrf"), g.session["csrf"]):
                abort(403)
            accounts.q("UPDATE users SET mail_urgent=?, mail_weekly=? WHERE id=?", int(field("urgent") == "yes"), int(field("weekly") == "yes"), me["id"])
            return settings(done="Saved.")
        if what not in ("password", "totp-start", "totp-on", "totp-off", "delete"):
            abort(404)
        if what == "totp-on":
            if not secrets.compare_digest(field("csrf"), g.session["csrf"]):
                abort(403)
            if me["totp_on"] or not me["totp"]:
                return settings()
            if not accounts.allow("code " + me["id"], 8, 900):
                abort(429)
            if not accounts.check_code(me["id"], field("code", 40)):
                return totp_page(me, "That code isn't right. Check your phone's clock is set automatically."), 400
            codes = accounts.turn_on_totp(me["id"])
            notice(me, "Second login step turned on", "You'll now need a code from your phone to log in to Sentowl.")
            return page("recovery.html", codes=codes)
        why = sure(me)
        if why:
            return settings(error=why), 400
        if what == "password":
            new = field("new")
            why = weak(new, me["email"])
            if why:
                return settings(error=why), 400
            accounts.set_password(me["id"], new)
            notice(me, "Your password was changed", "Your Sentowl password was just changed, and every device was signed out.")
            return with_cookie(redirect("/settings", 303), accounts.open_session(me["id"]))
        if what == "totp-start":
            if not me["totp_on"]:
                accounts.start_totp(me["id"])
            return totp_page(accounts.user(me["id"]))
        if what == "totp-off":
            accounts.turn_off_totp(me["id"])
            notice(me, "Second login step turned off", "Your Sentowl account now only needs a password.")
            return settings(done="The second login step is off.")
        try:
            billing.cancel(me) if config.paid else None
        except ValueError:
            return settings(error="Your payment couldn't be cancelled just now, so nothing was deleted. Try again in a few minutes."), 502
        accounts.delete(me["id"])
        fleet.drop(me["id"])
        fleet.mail(me["email"], "Your account was deleted", "Your Sentowl account and everything in it has been deleted. Connected computers can be tidied up with: python3 ~/.sentowl/agent.pyz remove")
        return with_cookie(app.make_response(page("message.html", title="Your account is gone", text="Everything in it has been deleted.")), "", 0)

    def totp_page(me, error=""):
        secret = accounts.unseal(me["totp"])
        uri = "otpauth://totp/Sentowl:%s?secret=%s&issuer=Sentowl" % (me["email"], secret)
        return page("totp.html", csrf=g.session["csrf"], secret=" ".join(re.findall("....", secret)), qr=segno.make(uri, error="m").svg_data_uri(scale=5, border=3, light="#fff"), error=error)

    @app.get("/settings/export")
    def export():
        me = need_user()
        owl = fleet.owl(me["id"])
        keep = {k: me[k] for k in ("email", "created", "plan", "mail_urgent", "mail_weekly")}
        sites = [dict(name=s["host"], added=s["added"], watching=bool(s["watching"]), report=owl.latest(s["host"])) for s in owl.q("SELECT * FROM sites")]
        rows = lambda t: [dict(r) for r in owl.q("SELECT * FROM " + t)]  # sentowl:ignore (fixed names below)
        return Response(json.dumps(dict(account=keep, sites=sites, alerts=rows("alerts"), answers=rows("answers"), setup=rows("setup")), indent=1),
                        mimetype="application/json", headers={"Content-Disposition": "attachment; filename=sentowl-data.json"})

    @app.post("/billing/<what>")
    def pay(what):
        me = need_user()
        if not config.paid or what not in ("start", "manage"):
            abort(404)
        if not secrets.compare_digest(field("csrf"), g.session["csrf"]):
            abort(403)
        try:
            return redirect(billing.checkout(me) if what == "start" else billing.portal(me), 303)
        except ValueError as e:
            return settings(error=str(e)), 502

    @app.post("/stripe")
    def stripe():
        body = request.get_data()
        if not config.paid or not billing.genuine(body, request.headers.get("Stripe-Signature", "")):
            abort(400)
        billing.hook(json.loads(body))
        return "ok"

    # ---- the app itself ----------------------------------------------------------
    @app.get("/app")
    def sentowl_app():
        need_user()
        with open(os.path.join(STATIC, "index.html"), encoding="utf-8") as f:
            return f.read().replace("__KEY__", g.session["csrf"])

    def api_user():
        me = signed_in()
        if not me or not secrets.compare_digest(request.headers.get("X-Sentowl", ""), g.session["csrf"]):
            abort(403)
        return me

    @app.get("/api/<any('state','risks'):what>")
    def api_get(what):
        me = api_user()
        owl = fleet.owl(me["id"])
        if what == "risks":
            return jsonify(owl.risks())
        got = core.state(owl)
        got["guard"] = dict(mode=fleet.desk(me["id"]).mode, places=len(fleet.desk(me["id"]).get("live", {})) + len(fleet.desk(me["id"]).zones()), ask=len(fleet.desk(me["id"]).q("SELECT id FROM incidents WHERE state='asked' AND host!='drill'")))
        got["paused"] = not accounts.can_use(me)
        seen = {a["host"]: a["seen"] for a in accounts.q("SELECT host,seen FROM agents WHERE user=?", me["id"])}
        for s in got["sites"]:
            s["busy"] = s["busy"] or (me["id"], s["host"]) in fleet.waiting
            s["seen"] = seen.get(s["host"])
        return jsonify(got)

    @app.get("/api/guard")
    def guard_view():
        me = api_user()
        desk = fleet.desk(me["id"])
        got = desk.view()
        got["servers"] = [dict(name=h[9:], at=s["at"], firewall=s.get("firewall"), logs=s.get("logs")) for h, s in sorted(desk.get("live", {}).items())]
        got["ai_ready"], got["now"] = bool(fleet.brain), accounts.now()
        return jsonify(got)

    @app.post("/api/guard/<what>")
    def guard_act(what):
        me, data = api_user(), request.get_json(silent=True)
        if not isinstance(data, dict):
            abort(400)
        desk = fleet.desk(me["id"])
        if not accounts.can_use(me) and what not in ("undo", "stop_everything", "ignore"):
            return jsonify(error="Your trial has ended. Start a plan in Settings to use the guard again."), 402
        if not accounts.allow("guard " + me["id"], 300, HOUR):
            abort(429)
        try:
            if what == "cloudflare":
                fleet.connect_cloudflare(me["id"], str(data.get("key", "")).strip())
                notice(me, "Cloudflare was connected", "A Cloudflare key was just added to your Sentowl account. Sentowl can use it to block attackers.")
            elif what == "cloudflare_off":
                for m in desk.q("SELECT * FROM moves WHERE host LIKE 'cf:%' AND state IN ('wanted','done')"):
                    desk.undo(m)
                fleet.cloud_vault(me["id"]).forget()
                desk.set("zones", [])
            else:
                why = desk.act(what, data)
                if why:
                    return jsonify(error=why), 400
                if what == "mode" and data["mode"] == "stop":
                    notice(me, "Sentowl can now stop attacks", "The guard was switched from watching to stopping attacks by itself.")
        except ValueError as e:
            return jsonify(error=str(e)), 400
        return jsonify({})

    @app.post("/api/<path:what>")
    def api_post(what):
        me = api_user()
        owl, data = fleet.owl(me["id"]), request.get_json(silent=True)
        if not isinstance(data, dict):
            abort(400)
        if not accounts.can_use(me) and what not in ("remove", "answer", "patrol", "setup"):
            return jsonify(error="Your trial has ended. Start a plan in Settings to run checks again."), 402
        sites = [s["host"] for s in owl.q("SELECT host FROM sites")]
        if what == "connect_code":
            if sum(kind(h) == "computer" for h in sites) >= MOST_COMPUTERS:
                return jsonify(error="You can connect up to %d computers." % MOST_COMPUTERS), 400
            return jsonify(code=accounts.link(me["id"], "agent", 900), address=config.url, fingerprint=hashlib.sha256(agent).hexdigest())
        if what in ("add_computer", "add_code"):
            abort(404)
        if what in ("add", "scan", "prove", "add_github", "practice/set", "practice/start") and not accounts.allow("scan " + me["id"], 60, HOUR):
            return jsonify(error="That's a lot of checks. Try again in a little while."), 429
        if what == "add" and sum(kind(h) == "site" for h in sites) >= MOST_SITES:
            return jsonify(error="You can check up to %d websites." % MOST_SITES), 400
        if what in ("scan", "watch") and kind(str(data.get("host"))) == "computer":
            return jsonify(error="This computer checks itself every hour."), 400
        try:
            code, body = core.act(owl, "/api/" + what, data)
        except (BadAddress, ValueError) as e:
            return jsonify(error=str(e)), 400
        if code == 200 and what == "add_github":
            owl.watch("github", True, 21600)
            notice(me, "GitHub was connected", "A read-only GitHub key was just added to your Sentowl account.")
        if code == 200 and what == "remove":
            accounts.q("DELETE FROM agents WHERE user=? AND host=?", me["id"], str(data.get("host")))
            desk = fleet.desk(me["id"])
            desk.set("live", {h: s for h, s in desk.get("live", {}).items() if h != str(data.get("host"))})
        return jsonify(body), code

    # ---- connected computers ---------------------------------------------------
    @app.post("/agent/connect")
    def agent_connect():
        if not accounts.allow("agent " + ip(), 20, HOUR):
            abort(429)
        data = request.get_json(silent=True)
        id = accounts.use_link(str(data.get("code")), "agent") if isinstance(data, dict) else None
        if not id:
            return jsonify(error="That code doesn't work. Get a new one from your Sentowl page. Codes last 15 minutes."), 400
        owl, base = fleet.owl(id), re.sub(r"[^\w .-]", "", str(data.get("name", ""))).strip()[:40] or "Computer"
        host, n = "computer:" + base, 1
        while owl.site(host):
            n += 1
            host = "computer:%s %d" % (base, n)
        owl.add(host)
        token = accounts.connect_agent(id, host)
        notice(accounts.user(id), "A computer was connected", "%s was just connected to your Sentowl account." % host[9:])
        return jsonify(token=token)

    @app.post("/agent/guard")
    def agent_guard():
        """Live news from a server's guard. The answer is only a mode, a never-block list and blocks to add or remove. Never a command."""
        row = accounts.agent(request.headers.get("Authorization", "").replace("Bearer ", "", 1))
        me = accounts.user(row["user"]) if row else None
        if not me:
            return jsonify(error="This computer isn't connected any more."), 401
        if not accounts.allow("live " + row["hash"][:20], 1200, HOUR):
            abort(429)
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            abort(400)
        desk = fleet.desk(me["id"])
        if not accounts.can_use(me):
            return jsonify(mode="watch", trust=desk.get("trust", []), orders=[])
        status, live = data.get("status") if isinstance(data.get("status"), dict) else {}, desk.get("live", {})
        live[row["host"]] = dict(at=accounts.now(), firewall=status.get("firewall") is True, logs=status.get("logs") if isinstance(status.get("logs"), int) else 0)
        desk.set("live", live)
        desk.take(row["host"], data.get("events"))
        return jsonify(desk.answer(row["host"], data.get("done")))

    @app.post("/agent/report")
    def agent_report():
        row = accounts.agent(request.headers.get("Authorization", "").replace("Bearer ", "", 1))
        me = accounts.user(row["user"]) if row else None
        if not me:
            return jsonify(error="This computer isn't connected any more. Run: python3 ~/.sentowl/agent.pyz remove"), 401
        if not accounts.can_use(me):
            return jsonify(error="This Sentowl account is paused."), 402
        if not accounts.allow("report " + row["hash"][:20], 12, HOUR):
            abort(429)
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            abort(400)
        fleet.owl(row["user"]).receive(row["host"], clean_report(data, row["host"]))
        return jsonify(ok=True)

    return app
