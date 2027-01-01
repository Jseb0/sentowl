"""Settings, read from the environment. The service refuses to start if something important is missing."""
import os
import urllib.parse


class Config:
    def __init__(self, env=None):
        e = os.environ if env is None else env
        get = lambda k, d="": (e.get(k) or d).strip()
        self.test = get("TEST_MODE") == "yes"  # emails are kept in the database and never sent
        self.url = get("PUBLIC_URL").rstrip("/")
        self.secret = get("SECRET_KEY")
        self.data = get("DATA_DIR", "/data")
        self.smtp = dict(host=get("SMTP_HOST"), port=int(get("SMTP_PORT", "587")), user=get("SMTP_USER"), password=get("SMTP_PASSWORD"))
        self.mail_from, self.contact = get("MAIL_FROM"), get("CONTACT_EMAIL")
        self.signups, self.invite = get("SIGNUPS", "invite"), get("INVITE_CODE")
        self.stripe = dict(key=get("STRIPE_KEY"), price=get("STRIPE_PRICE"), hook=get("STRIPE_WEBHOOK_SECRET"))
        self.price_text, self.trial = get("PRICE_TEXT"), int(get("TRIAL_DAYS", "14"))
        self.ai = dict(key=get("ANTHROPIC_API_KEY"), model=get("AI_MODEL", "claude-haiku-5-5"), daily=int(get("AI_DAILY_LIMIT", "300")))
        self.business, self.address = get("BUSINESS_NAME", "Sentowl"), get("BUSINESS_ADDRESS")
        self.legal_ok = get("LEGAL_REVIEWED") == "yes"
        self.host = urllib.parse.urlsplit(self.url).netloc
        wrong = []
        if not self.url.startswith("https://") and not self.test:
            wrong.append("PUBLIC_URL must start with https://")
        if len(self.secret) < 32 or "change" in self.secret.lower():
            wrong.append("SECRET_KEY must be a long random value")
        if self.signups not in ("open", "invite", "closed"):
            wrong.append("SIGNUPS must be open, invite or closed")
        if self.signups == "invite" and len(self.invite) < 8:
            wrong.append("INVITE_CODE must be at least 8 characters, or set SIGNUPS to open or closed")
        if not self.test and not (self.smtp["host"] and self.mail_from and self.contact):
            wrong.append("SMTP_HOST, MAIL_FROM and CONTACT_EMAIL are needed to send emails")
        if any(self.stripe.values()) and not all(self.stripe.values()):
            wrong.append("Set all three STRIPE values, or none")
        if self.stripe["key"] and not self.price_text:
            wrong.append("PRICE_TEXT must say what you charge, such as: £29 a month")
        if self.signups == "open" and not self.legal_ok and not self.test:
            wrong.append("Open sign-ups need LEGAL_REVIEWED=yes, once someone qualified has checked the terms and privacy pages")
        if wrong:
            raise SystemExit("Sentowl can't start yet:\n- " + "\n- ".join(wrong))

    @property
    def paid(self):
        return bool(self.stripe["key"])
