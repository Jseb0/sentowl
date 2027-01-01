"""For whoever runs the service.

  python -m hosted.admin list             everyone, without their data
  python -m hosted.admin free EMAIL       give someone free access
  python -m hosted.admin delete EMAIL     delete someone and everything they have
"""
import sys

from .accounts import Accounts
from .config import Config
from .fleet import Fleet


def main():
    config = Config()
    accounts, a = Accounts(config), sys.argv[1:]
    if a == ["list"]:
        for u in accounts.q("SELECT * FROM users ORDER BY created"):
            print(u["created"][:10], u["email"], u["plan"], "confirmed" if u["verified"] else "not confirmed", "second step on" if u["totp_on"] else "")
        return
    user = accounts.by_email(a[1]) if len(a) == 2 else None
    if not user or a[0] not in ("free", "delete"):
        raise SystemExit(__doc__ if len(a) != 2 else "Nobody has that email.")
    if a[0] == "free":
        accounts.q("UPDATE users SET plan='free' WHERE id=?", user["id"])
    else:
        if user["plan"] == "active":
            raise SystemExit("They're paying. Cancel the payment in Stripe first.")
        accounts.delete(user["id"])
        Fleet(config, accounts).drop(user["id"])
    print("Done.")


if __name__ == "__main__":
    main()
