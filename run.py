#!/usr/bin/env python3
"""Start the app:          python3 run.py
Check one site and stop:   python3 run.py --check yourbusiness.com
Check a code project:      python3 run.py --check-code /path/to/project
Check this computer:       python3 run.py --check-computer
Check GitHub:              python3 run.py --check-github   (reads the key from SENTOWL_GITHUB_KEY)
"""
import argparse
import sys

if sys.version_info < (3, 9):
    raise SystemExit("Sentowl needs Python 3.9 or newer. You have %d.%d." % sys.version_info[:2])


def check_once(address):
    """Prints a report. Only the checks that don't need proof of ownership are run."""
    from sentowl import checks
    from sentowl.net import BadAddress, Net, clean_address
    try:
        host = clean_address(address)
    except BadAddress as e:
        raise SystemExit(str(e))
    net = Net()
    report = checks.run(host, net)
    if report["down"] and not net.online():
        raise SystemExit("Sentowl couldn't get online. Check your own internet connection.")
    show(report, host)


def show(report, name):
    groups = (("problem", "To fix"), ("look", "Worth a look"), ("unknown", "Couldn't check"), ("ok", "Passed"))
    print("Sentowl report for %s" % name)
    for status, title in groups:
        rows = [f for f in report["findings"] if f["status"] == status]
        if rows:
            print("\n%s (%d)" % (title, len(rows)))
        for f in rows:
            print("  %s%s" % ("[%s] " % f["risk"] if f["risk"] else "", f["title"]))
            if f["found"]:
                print("      " + f["found"])
            if status == "problem":
                print("      Fix: " + f["fix"])


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Sentowl checks your website, code and computer, and asks about the rest.")
    p.add_argument("--check", metavar="ADDRESS", help="check one site you own or have permission to check, then stop")
    p.add_argument("--check-code", metavar="FOLDER", help="check a code project's folder, then stop")
    p.add_argument("--check-computer", action="store_true", help="check this Mac or Linux server, then stop")
    p.add_argument("--check-github", metavar="OWNER/PROJECT", nargs="?", const="all", help="check your GitHub, or one project in it, then stop")
    p.add_argument("--no-browser", action="store_true", help="start without opening the browser")
    a = p.parse_args()
    if a.check:
        check_once(a.check)
    elif a.check_code:
        import os
        from sentowl import code
        from sentowl.net import Net
        if not os.path.isdir(a.check_code):
            raise SystemExit("That folder can't be found.")
        show(code.run("code", os.path.realpath(a.check_code), Net()), a.check_code)
    elif a.check_github:
        import os
        from sentowl import github
        from sentowl.net import Net
        key = os.environ.pop("SENTOWL_GITHUB_KEY", "")
        if not key:
            raise SystemExit("Put your read-only key in SENTOWL_GITHUB_KEY first.")
        show(github.run("github", github.GitHub(key), Net(), only=None if a.check_github == "all" else a.check_github), "GitHub")
    elif a.check_computer:
        from sentowl import computer
        show(computer.run("computer", computer.Machine()), "this computer")
    else:
        from sentowl.app import main
        main(open_browser=not a.no_browser)
