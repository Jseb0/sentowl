"""Asks a few questions and writes deploy/.env, with a fresh secret key."""
import getpass
import os
import re
import secrets

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")


def ask(question, default="", rule=".+", hide=False):
    while True:
        got = (getpass.getpass if hide else input)("%s%s: " % (question, " [%s]" % default if default else "")).strip() or default
        if re.fullmatch(rule, got) and "'" not in got:
            return got
        print("  That doesn't look right. Try again.")


def main():
    if os.path.exists(PATH):
        raise SystemExit("deploy/.env already exists, so nothing was changed.")
    print("Press Return to accept an answer in [brackets].\n")
    domain = ask("The web address, like app.yourdomain.com", rule=r"([a-z0-9-]+\.)+[a-z]{2,}").lower()
    contact = ask("Your contact email", rule=r"\S+@\S+\.\S+")
    v = dict(DOMAIN=domain, PUBLIC_URL="https://" + domain, SECRET_KEY=secrets.token_hex(32), CONTACT_EMAIL=contact,
             BUSINESS_NAME=ask("Business name", "Sentowl"), SIGNUPS="invite", INVITE_CODE=secrets.token_hex(6),
             MAIL_FROM=ask("Send emails from", "Sentowl <alerts@%s>" % ".".join(domain.split(".")[-2:])),
             SMTP_HOST=ask("Your email company's SMTP server"), SMTP_PORT=ask("SMTP port", "587", r"\d+"),
             SMTP_USER=ask("SMTP username"), SMTP_PASSWORD=ask("SMTP password (it won't show)", hide=True))
    fd = os.open(PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("# Keep this file private. Without SECRET_KEY, saved GitHub keys and phone codes can't be read.\n")
        f.write("".join("%s='%s'\n" % x for x in v.items()))
    print("\nSaved. People need this invite code to sign up: %s" % v["INVITE_CODE"])


if __name__ == "__main__":
    main()
