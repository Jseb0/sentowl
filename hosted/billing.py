"""Payments through Stripe. Card details only ever go to Stripe, never to Sentowl."""
import hashlib
import hmac
import json
import time
import urllib.error
import urllib.parse
import urllib.request


class Billing:
    def __init__(self, config, accounts):
        self.config, self.accounts = config, accounts

    def ask(self, method, path, **data):
        req = urllib.request.Request("https://api.stripe.com/v1/" + path, urllib.parse.urlencode(data).encode() if data else None, method=method,
                                     headers={"Authorization": "Bearer " + self.config.stripe["key"]})
        try:
            with urllib.request.urlopen(req, timeout=25) as r:
                return json.loads(r.read(1_000_000))
        except (OSError, ValueError):
            raise ValueError("Payments aren't working right now. Try again in a few minutes.")

    def checkout(self, user):
        """Returns the address of Stripe's payment page."""
        who = {"customer": user["customer"]} if user["customer"] else {"customer_email": user["email"]}
        return self.ask("POST", "checkout/sessions", mode="subscription", client_reference_id=user["id"], success_url=self.config.url + "/settings?paid=1",
                        cancel_url=self.config.url + "/settings", **{"line_items[0][price]": self.config.stripe["price"], "line_items[0][quantity]": "1"}, **who)["url"]

    def portal(self, user):
        return self.ask("POST", "billing_portal/sessions", customer=user["customer"], return_url=self.config.url + "/settings")["url"]

    def cancel(self, user):
        if user["subscription"] and user["plan"] == "active":
            self.ask("DELETE", "subscriptions/" + urllib.parse.quote(user["subscription"], safe=""))

    def genuine(self, body, header):
        """Checks the message really came from Stripe, and recently."""
        part = [p.split("=", 1) for p in header.split(",") if "=" in p]
        when = next((v for k, v in part if k == "t"), "")
        if not when.isdigit() or abs(time.time() - int(when)) > 300:
            return False
        good = hmac.new(self.config.stripe["hook"].encode(), when.encode() + b"." + body, hashlib.sha256).hexdigest()
        return any(hmac.compare_digest(good, v) for k, v in part if k == "v1")

    def hook(self, event):
        q, thing = self.accounts.q, event.get("data", {}).get("object", {})
        if self.accounts.one("SELECT id FROM hooks WHERE id=?", str(event.get("id"))):
            return
        kind = event.get("type")
        if kind == "checkout.session.completed" and thing.get("mode") == "subscription":
            q("UPDATE users SET plan='active', customer=?, subscription=? WHERE id=?", thing.get("customer"), thing.get("subscription"), thing.get("client_reference_id"))
        elif kind in ("customer.subscription.updated", "customer.subscription.deleted"):
            plan = "active" if kind.endswith("updated") and thing.get("status") in ("active", "trialing", "past_due") else "ended"
            q("UPDATE users SET plan=? WHERE customer=? AND subscription=?", plan, thing.get("customer"), thing.get("id"))
        q("INSERT INTO hooks VALUES(?,?)", str(event.get("id")), self.accounts.now())
