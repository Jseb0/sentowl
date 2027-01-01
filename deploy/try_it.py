"""Used by the automatic tests: goes through the real server like a new customer."""
import json
import os
import sys
import time

from testing import CA, COMPOSE, URL, ask, download, inside, jar, join, need, sh

who = inside("import os; print(os.getuid(), end=' ')\ntry: open('/srv/x','w'); print('can write')\nexcept OSError: print('read only')")
need("runs without admin rights, and can't change its own code: " + who.strip(), who.split() == ["10001", "read", "only"])
key = join("ann@example.com")
need("the cookie is locked down", all(c.name == "__Host-sentowl" and c.secure for c in jar))

code = json.loads(ask("/api/connect_code", data={}, key=key)[1])["code"]
download()
print(sh(sys.executable, "/tmp/sentowl-agent.pyz", "connect", URL, code, env=dict(os.environ, SSL_CERT_FILE=CA)))

need("add a website", ask("/api/add", data={"address": "synite.app", "permission": True}, key=key)[0] == 200)  # owned by the maker of Sentowl
for _ in range(50):
    sites = {s["label"]: s for s in json.loads(ask("/api/state", key=key)[1])["sites"]}
    if (sites.get("synite.app") or {}).get("report"):
        break
    time.sleep(3)
need("the computer reported in", len(sites) == 2 and all(s["report"] for s in sites.values()))
found = sites["synite.app"]["report"]["findings"]
for f in found:
    print("   ", f["status"], "|", f["title"], "|", f["found"][:90])
need("the website was really checked", any(f["id"] == "https" and f["status"] in ("ok", "look") for f in found))
need("watching needs proof first", ask("/api/watch", data={"host": "synite.app", "on": True}, key=key)[0] == 400)
need("private addresses are refused", ask("/api/add", data={"address": "127.0.0.1", "permission": True}, key=key)[0] == 400)

sh(*COMPOSE, "restart", "app")
for _ in range(40):
    if ask("/healthz")[0] == 200:
        break
    time.sleep(2)
need("everything is still there after a restart", "synite.app" in ask("/api/state", key=key)[1])
print(sh(sys.executable, os.path.expanduser("~/.sentowl/agent.pyz"), "remove"))
