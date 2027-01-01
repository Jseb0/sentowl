"use strict";
const key = document.querySelector('meta[name=key]').content;
const $ = id => document.getElementById(id);
const HOME = "home:", GUARD = "guard:", open = new Set(), times = {3600: "Every hour", 21600: "Every 6 hours", 86400: "Once a day"};
let data = {sites: [], practice: {}, offline: [], patrols: [], setup: []}, risks = [], version = "", showing = "", filter = "all", current = HOME, last = "", problem = "";

/* Builds page elements from plain text, so nothing found on a website can run here. */
function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k === "class") e.className = v;
    else if (k === "checked" || k === "value") e[k] = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v === true) e.setAttribute(k, "");
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  e.append(...kids.flat().filter(k => k != null && k !== false && k !== 0));
  return e;
}
const SVG = "http://www.w3.org/2000/svg";
function draws(tag, props, ...kids) {
  const e = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(props || {})) k.startsWith("on") ? e.addEventListener(k.slice(2), v) : e.setAttribute(k, v);
  e.append(...kids.flat().filter(k => k != null && k !== false));
  return e;
}
const ICONS = {home: "M4 20V10l8-6 8 6v10h-5v-6H9v6z", guard: "M12 3l8 3v6c0 5-3.4 8-8 9-4.6-1-8-4-8-9V6z", site: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18",
  computer: "M4 5h16v11H4zM2 20h20", code: "M8 7l-5 5 5 5M16 7l5 5-5 5", github: "M7 4v12M7 16a2 2 0 1 0 0 4 2 2 0 0 0 0-4M17 4a2 2 0 1 0 0 4 2 2 0 0 0 0-4M17 8c0 5-10 3-10 8"};
const icon = name => draws("svg", {viewBox: "0 0 24 24", "aria-hidden": "true"}, draws("path", {d: ICONS[name] || ICONS.site}));
const say = t => { $("say").textContent = t; };

async function call(path, body) {
  const r = await fetch(path, {method: body ? "POST" : "GET", headers: body ? {"X-Sentowl": key, "Content-Type": "application/json"} : {"X-Sentowl": key}, body: body && JSON.stringify(body)});
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || "Sentowl couldn't do that. Try again.");
  return d;
}
async function refresh(force) {
  try { data = await call("/api/state"); problem = ""; }
  catch (e) { problem = data.hosted ? "Sentowl can't be reached, or you've been logged out. Reload this page." : "Sentowl has stopped. Start it again in Terminal, then reload this page."; }
  if (!problem && data.version !== version) {
    try { risks = await call("/api/risks"); version = data.version; } catch (e) { /* tried again in two seconds */ }
  }
  const now = JSON.stringify([data, version, current, problem, current === GUARD && desk && {...desk, now: Math.floor(desk.now / 60)}]);
  if (!force && now === last) return;
  last = now;
  if (current === GUARD && data.hosted) { try { desk = await call("/api/guard"); } catch (e) { /* tried again in a few seconds */ } }
  if (current !== HOME && current !== GUARD && !data.sites.some(s => s.host === current)) current = HOME;
  draw();
}
async function act(path, body, button, done) {
  if (button) button.disabled = true;
  try { await call(path, body); if (done) say(done); await refresh(true); }
  catch (e) { const box = $("act-error"); if (box) box.textContent = e.message; say(e.message); }
  finally { if (button) button.disabled = false; }
}

function go(host, name) { current = host; showing = name || ""; filter = "all"; open.clear(); refresh(true); scrollTo(0, 0); $("main").focus({preventScroll: true});
  const tab = $("sites").querySelector("[aria-current=true]"); if (tab) tab.scrollIntoView({block: "nearest", inline: "nearest"}); }
const bad = s => s.report ? s.report.findings.filter(f => f.status === "problem").length : 0;
const looks = s => s.report ? s.report.findings.filter(f => f.status === "look").length : 0;
const plural = (n, one, many) => n + " " + (n === 1 ? one : many || one + "s");
function when(iso) {
  const d = new Date(iso), today = new Date().toDateString() === d.toDateString();
  const t = d.toLocaleTimeString("en-GB", {hour: "2-digit", minute: "2-digit"});
  return today ? "Today " + t : d.toLocaleDateString("en-GB", {day: "numeric", month: "short"}) + " " + t;
}

function draw() {
  const focus = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.k : null;
  const guarding = data.hosted && data.guard.places, watching = data.sites.filter(s => s.watching || (data.hosted && s.kind === "computer")), s = data.sites.find(x => x.host === current);
  const alarm = watching.some(x => x.report && x.report.findings.some(f => f.risk === "Critical" && f.status === "problem"));
  $("owl").setAttribute("class", "owl " + (watching.length || guarding ? "awake" : "asleep") + (alarm ? " alarm" : ""));
  $("owl").setAttribute("aria-label", watching.length ? "Sentowl is watching" : "Sentowl is resting");
  $("mood").textContent = alarm || data.hosted && data.guard.ask ? "Needs you now" : guarding ? "On guard" : watching.length ? "Watching " + plural(watching.length, "thing") : "Not watching yet";
  const todo = data.patrols.reduce((n, p) => n + (p.on ? p.problem : 0), 0);
  $("sites").replaceChildren(...[el("button", {"data-k": "home", "aria-current": current === HOME ? "true" : null, onclick: () => go(HOME)},
    icon("home"), el("span", {}, "Your business"), todo > 0 && el("span", {class: "n"}, todo + " to fix")),
    data.hosted && el("button", {"data-k": "guard", "aria-current": current === GUARD ? "true" : null, onclick: () => go(GUARD)}, icon("guard"), el("span", {}, "Live guard"),
      data.guard.ask ? el("span", {class: "n"}, data.guard.ask + " to decide") : el("span", {class: "fine"}, data.guard.mode === "stop" ? "Stopping" : "Watching")), ...data.sites.map(x => el("button", {
    "data-k": "site-" + x.host, "aria-current": x.host === current ? "true" : null,
    onclick: () => go(x.host)},
    icon(x.kind), el("span", {}, x.practice ? "Practice shop" : x.label),
    x.report ? el("span", {class: bad(x) ? "n" : looks(x) ? "" : "fine"}, bad(x) ? bad(x) + " to fix" : looks(x) ? looks(x) + " to look at" : "Fine") : el("span", {}, data.offline.includes(x.host) && !x.busy ? "Not checked" : "Checking")))].filter(Boolean));
  $("account").hidden = !data.hosted;
  $("practice").hidden = data.sites.some(x => x.practice);
  $("main").replaceChildren(...(problem ? [el("p", {class: "error"}, problem)] : current === GUARD ? guardPage() : s ? report(s) : showing ? patrol(showing) : business()));
  if (focus) { const f = document.querySelector('[data-k="' + CSS.escape(focus) + '"]'); if (f) f.focus(); }
}

function business() {
  const on = data.patrols.filter(p => p.on), sum = k => on.reduce((n, p) => n + p[k], 0);
  const has = k => data.sites.some(s => s.kind === k && !s.practice), out = [];
  out.push(el("div", {class: "top"}, el("div", {}, el("h2", {}, "Your business"),
    el("p", {}, "Each line in the eye is one of " + sum("total") + " ways a business gets hacked. Pick a part of it to see what it covers."))));
  out.push(el("p", {id: "act-error", class: "error", role: "alert"}));
  out.push(overview(on, sum));

  if (data.paused) out.push(el("section", {class: "box"}, el("h3", {}, "Sentowl isn't watching"), el("p", {}, "Your trial or plan has ended. "), el("p", {}, el("a", {href: "/settings"}, "Start a plan"))));
  const left = data.setup.filter(q => !q.answer).length, rows = el("div", {class: "setup"}, ...data.setup.map(q => el("div", {role: "group", "aria-label": q.question},
    el("span", {}, q.question), el("div", {class: "answers"}, ...["yes", "no"].map(v => el("button", {"data-k": "s-" + q.name + v, "aria-pressed": String(q.answer === v),
      onclick: e => act("/api/setup", {name: q.name, answer: q.answer === v ? "" : v}, e.target, "Saved")}, v === "yes" ? "Yes" : "No"))))));
  if (left) out.push(el("section", {class: "box"}, el("h3", {}, "Tell Sentowl about your business"),
    el("p", {}, left + " of " + data.setup.length + " questions left. Each no hides risks that can't affect you, so you get asked less."), rows));

  if (data.hosted || !has("site") || !has("computer") || !has("code") || !has("github")) out.push(el("section", {class: "box"}, el("h3", {}, "Let Sentowl check what it can"),
    el("p", {}, "It only looks. It never changes anything."),
    el("div", {class: "starts"},
      !has("site") && el("div", {}, el("b", {}, "Your website"), el("span", {}, "Encryption, old software, fake emails in your name and lookalike addresses."),
        el("button", {class: "line", "data-k": "web", onclick: () => { $("address").scrollIntoView({block: "center"}); $("address").focus(); }}, "Check a website"),
        !data.sites.some(s => s.practice) && el("button", {class: "line", "data-k": "try", onclick: startPractice}, "Try the practice shop first")),
      (data.hosted || !has("computer")) && el("div", {}, el("b", {}, data.hosted ? "Your computers" : "This computer"), el("span", {}, "Updates, encryption, passwords, apps and sharing. On a Linux server it checks server logins too."),
        data.hosted ? el("button", {class: "line", "data-k": "computer", onclick: e => connectCode(e.target)}, "Connect a computer")
          : el("button", {class: "line", "data-k": "computer", onclick: e => add("/api/add_computer", {}, e.target)}, "Check this computer")),
      !data.hosted && !has("code") && el("form", {onsubmit: e => { e.preventDefault(); add("/api/add_code", {folder: $("folder").value}, e.submitter); }},
        el("label", {for: "folder"}, el("b", {}, "A code project")), el("span", {}, "Keys left in the code, risky packages and common mistakes."),
        el("input", {id: "folder", "data-k": "folder", placeholder: "/Users/you/my-project", autocomplete: "off", spellcheck: "false", value: drafts.folder || "", oninput: e => { drafts.folder = e.target.value; }}),
        el("button", {class: "line", "data-k": "code"}, "Check this folder")),
      !has("github") && el("form", {onsubmit: e => { e.preventDefault(); add("/api/add_github", {key: $("key").value}, e.submitter); }},
        el("label", {for: "key"}, el("b", {}, "GitHub")), el("span", {}, "Checks every project at once, who can change them and GitHub's own warnings."),
        el("span", {}, "1. ", el("a", {href: data.key_page, target: "_blank", rel: "noopener noreferrer"}, "Make a read-only key"), ". Choose All repositories, then Generate."),
        el("span", {}, data.hosted ? "2. Paste it here. It's stored encrypted, and you can remove it any time." : "2. Paste it here. It's kept in your Mac's Keychain."),
        el("input", {id: "key", "data-k": "key", type: "password", placeholder: "github_pat_...", autocomplete: "off", spellcheck: "false", value: drafts.key || "", oninput: e => { drafts.key = e.target.value; }}),
        el("button", {class: "line", "data-k": "github"}, "Connect GitHub"))),
    ticket && el("div", {class: "starts"}, el("div", {}, el("b", {}, "Connect a computer"), el("ol", {class: "steps"},
      el("li", {}, "On that computer, ", el("a", {href: "/sentowl-agent.pyz"}, "download the Sentowl program"), "."),
      el("li", {}, "Open Terminal there, paste this and press Return. It works once, for 15 minutes:", el("br"), el("code", {}, "python3 ~/Downloads/sentowl-agent.pyz connect " + ticket.address + " " + ticket.code)),
      el("li", {}, "It appears on the left when it's done. It checks itself every hour after that."))))));

  const live = new Set(on.map(p => p.name)), ask = questions(risks.filter(r => live.has(r.patrol)));
  if (ask.length) out.push(el("section", {}, el("h3", {}, "Your next questions"),
    el("p", {}, "Sentowl can't see these by itself yet, so it asks you. The most serious ones come first."),
    el("div", {class: "rows"}, ...ask.slice(0, 5).map(risk))));

  out.push(el("section", {}, el("h3", {}, "Your patrols"),
    el("p", {}, "Switch off any that don't apply to you. Open one to see every risk in it."),
    el("table", {class: "patrols"}, el("thead", {}, el("tr", {}, ...["Patrol", "How it's going", "To fix", "Sorted", "Not known", "On"].map((h, i) => el("th", {scope: "col", class: i > 1 ? "num" : ""}, h)))),
      el("tbody", {}, ...data.patrols.map(p => el("tr", {class: p.on ? "" : "off"},
        el("th", {scope: "row"}, el("button", {class: "link", "data-k": "p-" + p.name, onclick: () => go(HOME, p.name)}, p.name), el("small", {}, "Checks " + p.auto + " of " + p.total + " itself")),
        el("td", {}, bar(p)),
        el("td", {class: "num" + (p.problem ? " warn" : "")}, String(p.problem)), el("td", {class: "num"}, String(p.fine)), el("td", {class: "num"}, String(p.unknown)),
        el("td", {class: "num"}, el("input", {type: "checkbox", class: "switch", role: "switch", "data-k": "t-" + p.name, checked: p.on, "aria-label": p.name + " patrol",
          onchange: e => act("/api/patrol", {name: p.name, on: e.target.checked}, null, "Saved")}))))))));
  if (!left) {
    const d = el("details", {class: "fold", open: open.has("setup")}, el("summary", {"data-k": "setup"}, "Your setup answers"), el("div", {class: "box"}, rows));
    d.addEventListener("toggle", () => d.open ? open.add("setup") : open.delete("setup"));
    out.push(el("section", {}, d));
  }
  return out;
}
/* A thin bar of what's wrong, sorted and not known. The numbers sit beside it. */
function bar(p) {
  const b = el("div", {class: "bar", "aria-hidden": "true"});
  for (const k of ["problem", "fine", "unknown"]) if (p[k]) { const i = el("i", {class: k}); i.style.flexGrow = p[k]; b.append(i); }
  return b;
}

/* The eye. Every line in the iris is one risk, grouped by patrol, and the ones to fix stick out past the edge. */
let awake = false;
function overview(on, sum) {
  const C = 280, GAP = on.length > 1 ? 2.6 : 0, name = new Set(on.map(p => p.name)), mine = risks.filter(r => name.has(r.patrol));
  const step = (360 - GAP * on.length) / Math.max(1, mine.length), iris = draws("g", {class: "iris"}), words = draws("g"), hits = draws("g"), paths = draws("defs");
  const at = (a, r) => { const t = (a - 90) * Math.PI / 180; return [(C + r * Math.cos(t)).toFixed(1), (C + r * Math.sin(t)).toFixed(1)]; };
  const arc = (a, b, r, back) => "M" + at(back ? b : a, r) + "A" + r + "," + r + " 0 " + (b - a > 180 ? 1 : 0) + (back ? " 0 " : " 1 ") + at(back ? a : b, r);
  const order = {problem: 0, fine: 1, unknown: 2, na: 3}, fix = sum("problem"), unknown = sum("unknown");
  const big = draws("text", {class: "big", x: C, y: C + 12}), small = draws("text", {class: "small", x: C, y: C + 40}), third = draws("text", {class: "small", x: C, y: C + 62});
  const tell = (a, b, c, word) => { big.textContent = a; small.textContent = b; third.textContent = c || ""; big.setAttribute("class", word ? "big word" : "big"); };
  const rest = () => { eye.classList.remove("picked"); for (const g of iris.children) g.classList.remove("on");
    fix ? tell(fix, "to fix") : unknown ? tell(unknown, "not known yet") : tell("0", "to fix"); };
  let a = GAP / 2;
  for (const p of on) {
    const list = mine.filter(r => r.patrol === p.name).sort((x, y) => order[x.state] - order[y.state] || level[x.risk] - level[y.risk]), start = a, g = draws("g", {class: "g"});
    for (const r of list) {
      const t = a + step / 2, out = r.state === "problem" ? 232 : r.state === "na" ? 132 : 212 - level[r.risk] * 14, [x1, y1] = at(t, 112), [x2, y2] = at(t, out);
      g.append(draws("line", {class: r.state, x1, y1, x2, y2}));
      if (r.state === "problem") { const [cx, cy] = at(t, 234); g.append(draws("circle", {class: "tip", cx, cy, r: 4})); }
      a += step;
    }
    iris.append(g);
    const mid = (start + a) / 2, low = mid > 90 && mid < 270, id = "arc" + iris.children.length;
    if ((a - start) * Math.PI / 180 * 250 > p.name.length * 4.7) {
      paths.append(draws("path", {id, d: arc(start - 9, a + 9, low ? 262 : 252, low)}));
      words.append(draws("text", {}, draws("textPath", {href: "#" + id, startOffset: "50%"}, p.name)));
    }
    hits.append(draws("path", {class: "hit", d: arc(start - GAP / 2, a + GAP / 2, 270) + "L" + at(a + GAP / 2, 104) + "A104,104 0 " + (a - start > 180 ? 1 : 0) + " 0 " + at(start - GAP / 2, 104) + "Z", onclick: () => go(HOME, p.name), onmouseleave: rest,
      onmouseenter: () => { rest(); eye.classList.add("picked"); g.classList.add("on"); tell(p.name, p.problem + " to fix, " + p.fine + " sorted", p.unknown + " not known", true); }}));
    a += GAP;
  }
  const busy = data.sites.some(s => s.busy), [sx, sy] = at(0, 212), [ex, ey] = at(38, 212);
  const eye = draws("svg", {class: "eye" + (awake || !mine.length ? "" : " wake"), viewBox: "0 0 560 560", role: "img", "aria-label": fix + " to fix, " + sum("fine") + " sorted, " + unknown + " not known yet, " + sum("na") + " don't apply. The same numbers are in the patrols table."},
    paths, draws("circle", {class: "rim", cx: C, cy: C, r: 222}), iris, busy && draws("path", {class: "sweep", d: "M" + C + "," + C + "L" + sx + "," + sy + "A212,212 0 0 1 " + ex + "," + ey + "Z"}),
    draws("circle", {class: "pupil", cx: C, cy: C, r: 102}), big, small, third, words, hits);
  if (mine.length) awake = true;
  rest();
  const only = (k, yes) => () => eye.classList.toggle("only-" + k, yes);
  const key = (k, text, colour) => { const li = el("li", {onmouseenter: only(k, true), onmouseleave: only(k, false)}, el("b", {}, String(sum(k))), el("span", {}, text)); li.style.setProperty("--c", "var(--" + colour + ")"); return li; };
  const first = mine.filter(r => r.state === "problem").sort((x, y) => level[x.risk] - level[y.risk]), g = data.guard;
  return el("section", {class: "look"}, eye, el("div", {class: "beside"},
    el("ul", {class: "key"}, key("problem", "To fix", "fix"), key("fine", "Sorted", "fine"), key("unknown", "Not known yet", "dim"), key("na", "Don't apply", "none")),
    data.hosted && el("div", {class: "next"}, el("h3", {}, g.ask ? "Live guard needs you" : !g.places ? "Live guard is off" : g.mode === "stop" ? "Stopping attacks" : "Watching for attacks"),
      el("button", {"data-k": "toguard", onclick: () => go(GUARD)}, el("span", {}, g.ask ? plural(g.ask, "decision") + " waiting" : g.places ? plural(g.places, "place") + " guarded" : "Connect a server or Cloudflare to switch it on"))),
    el("div", {class: "next"}, el("h3", {}, first.length ? "Fix these first" : "Nothing known to fix"),
      first.length ? first.slice(0, 4).map(r => el("button", {"data-k": "n-" + r.flaw, onclick: () => { go(HOME, r.patrol); filter = "problem"; refresh(true); }}, el("div", {}, r.flaw, el("span", {}, r.risk + ", " + r.patrol.replace(/^(?!AI)./, c => c.toLowerCase()) + " patrol"))))
        : el("p", {}, unknown ? "That isn't a promise you're safe. " + plural(unknown, "risk") + (unknown === 1 ? " hasn't" : " haven't") + " been checked or answered yet." : "That isn't a promise you can't be hacked."))));
}

let ticket = null;
async function connectCode(button) {
  button.disabled = true;
  try { ticket = await call("/api/connect_code", {}); refresh(true); }
  catch (e) { $("act-error").textContent = e.message; say(e.message); button.disabled = false; }
}
const drafts = {};
async function add(path, body, button) {
  if (button) button.disabled = true;
  try { const d = await call(path, body); drafts.folder = drafts.key = ""; go(d.host); }
  catch (e) { $("act-error").textContent = e.message; say(e.message); if (button) button.disabled = false; }
}
const level = {Critical: 0, High: 1, Medium: 2, Low: 3};
/* Most serious first. Anything already marked "not sure" goes to the back. */
const FIRST = ["Logins", "Backups", "Email", "Devices", "Cloud", "Code", "Suppliers", "Website", "Domain", "Servers", "AI tools", "General", "Network"];
const questions = list => list.filter(r => r.state === "unknown" && (!r.auto.length || r.note))
  .sort((a, b) => (a.answer === "unsure") - (b.answer === "unsure") || level[a.risk] - level[b.risk] || FIRST.indexOf(a.patrol) - FIRST.indexOf(b.patrol));
const WHERE = {"website": "your website", "proven website": "your website and prove it's yours", "code": "a code folder", "GitHub": "your GitHub", "Mac": "your Mac", "Linux server": "a Linux server"};
const PERSON = {"Happens in the real world": "this happens in the real world, where software can't look.",
  "Depends on what people decide": "it depends on what people decide in the moment.",
  "In a plan, a contract or someone's head": "the answer is in a plan, a contract or someone's head.",
  "People have to practise it": "only people can practise it and know it worked.",
  "A mistake could hurt someone": "a wrong automatic check here could hurt someone.",
  "Could be automatic later": "Sentowl can't reach this yet, but it could one day."};
const ANSWERS = [["sorted", "Yes, sorted"], ["not_sorted", "No"], ["unsure", "Not sure"], ["na", "Doesn't apply"]];

function risk(r) {
  const how = r.by === "sentowl" ? r.note : r.by === "setup" ? "Hidden because you said no to: " + r.note : r.state === "fine" ? "You said this is sorted." : r.state === "na" ? "You said this doesn't apply." :
    r.by === "you" ? "You said this isn't sorted yet." : r.old ? "You answered a while ago. Is it still true?" : r.note;
  const can = r.auto.length && !r.note ? "Sentowl can check this itself. Add " + r.auto.map(a => WHERE[a]).join(" or ") + "." : "";
  return el("div", {class: "ask"}, el("span", {class: "tag " + r.risk}, r.risk),
    el("div", {}, el("b", {}, r.flaw), el("span", {}, r.wrong + "."), el("span", {class: "safe"}, el("b", {}, "Sorted means: "), r.safe + "."),
      how && el("span", {class: "how " + r.state}, how), can && el("span", {class: "how"}, can),
      r.person && !r.auto.length && r.state === "unknown" && el("span", {class: "how"}, "Why it asks you: " + PERSON[r.person]),
      r.by === "sentowl" ? null : el("div", {class: "answers", role: "group", "aria-label": r.flaw}, ...ANSWERS.map(([v, t]) =>
        el("button", {"data-k": "r-" + r.flaw + v, "aria-pressed": String(r.answer === v && !r.old),
          onclick: e => act("/api/answer", {flaw: r.flaw, answer: r.answer === v && !r.old ? "" : v}, e.target, "Saved")}, t)))));
}

function patrol(name) {
  const order = {problem: 0, unknown: 1, fine: 2, na: 3}, mine = risks.filter(r => r.patrol === name);
  const count = k => mine.filter(r => k === "all" || r.state === k).length;
  const shown = mine.filter(r => filter === "all" || r.state === filter)
    .sort((a, b) => order[a.state] - order[b.state] || level[a.risk] - level[b.risk]);
  return [el("button", {class: "link back", "data-k": "back", onclick: () => go(HOME)}, "Back to your business"),
    el("div", {class: "top"}, el("div", {}, el("h2", {}, name === "General" ? "General patrol" : name + " patrol"),
      el("p", {}, "Sentowl can check " + mine.filter(r => r.auto.length).length + " of these " + mine.length + " by itself. It asks you about the rest.")),
      el("div", {class: "seg", role: "group", "aria-label": "Show"}, ...[["all", "All"], ["problem", "To fix"], ["unknown", "Not known"], ["fine", "Sorted"], ["na", "Doesn't apply"]].map(([k, t]) =>
        el("button", {"data-k": "f-" + k, "aria-pressed": String(filter === k), onclick: () => { filter = k; refresh(true); }}, t + " " + count(k))))),
    el("p", {id: "act-error", class: "error", role: "alert"}),
    el("div", {class: "rows"}, ...(shown.length ? shown.map(risk) : [el("p", {class: "plain"}, "Nothing here.")]))];
}

/* ---- the live guard ---- */
let desk = null, every = false;
const guard = (what, body, e, done) => act("/api/guard/" + what, body, e && e.target, done || "Done");
const ago = t => { const m = Math.max(0, Math.round((desk.now - t) / 60)); return m < 1 ? "just now" : m < 60 ? plural(m, "minute") + " ago" : m < 2880 ? plural(Math.round(m / 60), "hour") + " ago" : plural(Math.round(m / 1440), "day") + " ago"; };
const left = t => { const m = Math.max(1, Math.round((t - desk.now) / 60)); return m < 60 ? plural(m, "minute") : plural(Math.round(m / 60), "hour"); };
const WHO = {rules: "Sentowl", AI: "the AI", you: "you"};

function happened(i, buttons) {
  const state = i.state === "stopped" ? (i.may === "pause" ? "Paused" : i.may === "shield" ? "Attack mode was turned on" : i.now ? "They're blocked" : "They were blocked, and that has ended") :
    i.state === "ignored" ? "You said it's fine" : i.may === "block" ? "Seen, not blocked" : "";
  return el("li", {class: i.level + (i.state === "stopped" ? " done" : "")}, el("time", {}, ago(i.last)),
    el("div", {}, el("b", {}, i.title), el("span", {}, (i.drill ? "Drill" : i.where) + (i.ip ? ", from " + i.ip : "") + (i.times > 1 ? ", seen " + i.times + " times" : "")),
      el("span", {}, i.detail), i.judge && el("span", {}, i.judge), buttons && el("span", {}, i.why + " " + i.todo), state && el("strong", {}, state),
      el("div", {class: "answers"}, ...(buttons || (i.may === "block" && i.state === "seen" ? [["Block it", () => guard("block", {id: i.id})]] : []))
        .map(([t, fn]) => el("button", {"data-k": "g" + i.id + t, onclick: fn}, t)))));
}

/* Seven days down, 24 hours across. Brighter means more attacks were last seen in that hour. */
function hours() {
  const now = new Date(desk.now * 1000), days = [6, 5, 4, 3, 2, 1, 0].map(n => new Date(now.getFullYear(), now.getMonth(), now.getDate() - n)), count = {};
  for (const t of desk.seen) { const d = new Date(t * 1000), k = d.toDateString() + d.getHours(); count[k] = (count[k] || 0) + 1; }
  const most = Math.max(1, ...Object.values(count)), two = h => String(h).padStart(2, "0") + ":00", told = el("span", {}, "Pick a square to see its hour.");
  return el("section", {}, el("h3", {}, "When attacks came"), el("p", {}, desk.seen.length ? plural(desk.seen.length, "clear attack") + " in the last 7 days, by the hour each was last seen." : "No clear attacks in the last 7 days."),
    el("div", {class: "box"}, el("table", {class: "hours"}, el("thead", {}, el("tr", {}, el("th", {class: "day"}, el("span", {class: "offscreen"}, "Day")), ...[0, 6, 12, 18].map(h => el("th", {colspan: "6", scope: "colgroup"}, two(h))))),
      el("tbody", {}, ...days.map(d => el("tr", {}, el("th", {scope: "row"}, d.toLocaleDateString("en-GB", {weekday: "short"})), ...Array.from({length: 24}, (_, h) => {
        const n = count[d.toDateString() + h] || 0, later = new Date(d.getFullYear(), d.getMonth(), d.getDate(), h) > now, text = d.toLocaleDateString("en-GB", {weekday: "long"}) + " " + two(h) + ", " + (later ? "not yet" : plural(n, "attack"));
        return el("td", {class: later ? "later" : n ? "h" + Math.ceil(n / most * 4) : "", "aria-label": text, onmouseenter: () => { told.textContent = text; }});
      }))))), el("div", {class: "scale"}, told, el("span", {}, desk.seen.length ? "Brightest is " + plural(most, "attack") + " in an hour" : ""))));
}

function guardPage() {
  if (!desk) return [el("p", {class: "busy"}, "Opening the guard")];
  const stop = desk.mode === "stop", places = desk.servers.length + desk.zones.length, out = [];
  out.push(el("div", {class: "top"}, el("div", {}, el("h2", {}, "Live guard"),
    el("p", {}, !places ? "Nothing is guarded yet. Connect a server or Cloudflare below." : (stop ? "Stopping attacks on " : "Only watching ") + plural(places, "place") + ". " + (desk.week ? plural(desk.week, "attack") + " stopped this week." : "No attacks stopped this week.")))));
  out.push(el("p", {id: "act-error", class: "error", role: "alert"}));

  const mode = (v, title) => el("button", {"data-k": "m" + v, "aria-pressed": String(desk.mode === v), onclick: () => guard("mode", {mode: v}, null, title + " is on")}, title);
  out.push(el("section", {class: "modes"}, el("div", {class: "seg", role: "group", "aria-label": "What the guard does"}, mode("watch", "Only watch"), mode("stop", "Stop attacks")),
    el("p", {}, stop ? "Blocks attackers by itself for 1 to 24 hours. Asks you when it isn't clear. Turns on Cloudflare's attack mode for an hour during a flood." : "Tells you about attacks. Blocks nothing unless you press a button.")));
  if (stop || desk.blocked.length) out.push(el("p", {class: "gap"}, el("button", {class: "danger", "data-k": "stopall", onclick: e => guard("stop_everything", {}, e, "Everything is undone")}, "Undo everything and only watch")));

  if (desk.ask.length) out.push(el("section", {}, el("h3", {}, "Needs your decision"), el("ul", {class: "log"}, ...desk.ask.map(i => happened(i, [
    ...(i.may === "shield" ? [["Turn on attack mode", () => guard("shield", {id: i.id})]] : i.ip ? [["Block for a day", () => guard("block", {id: i.id})]] : []),
    ["It's fine", () => guard("ignore", {id: i.id})], ...(i.ip ? [["It's me, never block", async () => { await guard("trust", {ip: i.ip, on: true}); guard("ignore", {id: i.id}); }]] : [])])))));

  if (desk.blocked.length) out.push(el("section", {}, el("h3", {}, "Blocked right now"), el("div", {class: "rows"}, ...desk.blocked.map(m => el("div", {class: "plain blocked"},
    el("div", {}, el("b", {}, m.what === "shield" ? "Cloudflare's attack mode is on" : m.ip), el("span", {}, (m.drill ? "Drill, so nothing is really blocked" : m.where) + ". " +
      (m.state === "wanted" ? "Starting." : m.state === "undoing" ? "Being undone." : "Ends in " + left(m.until) + ". Started by " + (WHO[m.who] || m.who) + ".") + (m.note ? " " + m.note : ""))),
    m.state !== "undoing" && el("button", {class: "line", "data-k": "u" + m.id, onclick: e => guard("undo", {id: m.id}, e, "Undone")}, "Undo"))))));

  if (places) out.push(hours());
  out.push(el("section", {}, el("h3", {}, "What happened"), el("p", {}, desk.maybe ? plural(desk.maybe, "unclear event") + " this week " + (desk.maybe === 1 ? "isn't" : "aren't") + " shown here." : "The last 7 days."),
    desk.log.length ? el("ul", {class: "log"}, ...(every ? desk.log : desk.log.slice(0, 8)).map(i => happened(i))) : el("p", {class: "rows plain"}, "Nothing yet."),
    desk.log.length > 8 && el("p", {class: "gap"}, el("button", {class: "line", "data-k": "every", onclick: () => { every = !every; refresh(true); }}, every ? "Show fewer" : "Show all " + desk.log.length)),
    el("p", {class: "gap"}, el("button", {class: "line", "data-k": "drill", onclick: e => guard("drill", {}, e, "The drill has run")}, "Run a drill"), " A pretend attack, so you can see what the guard does. Nothing real is touched.")));

  out.push(el("section", {class: "box"}, el("h3", {}, "What it guards"), el("div", {class: "starts"},
    el("div", {}, el("b", {}, "Linux servers"), ...desk.servers.map(s => el("span", {}, s.name + ": " + (desk.now - s.at > 600 ? "gone quiet, last heard " + ago(s.at) : !s.firewall ? "watching, but its firewall isn't working so it can't block" : "on guard"))),
      el("span", {}, "Spots password guessing, break-ins, harmful web requests, new admins, back doors and crypto miners. Blocks at the server's own firewall."),
      ticket ? el("ol", {class: "steps"}, el("li", {}, "On the server, paste these. The code works once, for 15 minutes.", el("br"), el("code", {}, "curl -fsSO " + ticket.address + "/sentowl-agent.pyz"), el("br"),
        el("code", {}, "sudo python3 sentowl-agent.pyz connect " + ticket.address + " " + ticket.code))) : el("button", {class: "line", "data-k": "gserver", onclick: e => connectCode(e.target)}, "Guard a server")),
    el("form", {onsubmit: async e => { e.preventDefault(); await guard("cloudflare", {key: $("cf").value}, {target: e.submitter}, "Cloudflare is connected"); if (desk.zones.length) drafts.cf = ""; }},
      el("b", {}, "Websites on Cloudflare"), ...desk.zones.map(z => el("span", {}, z + ": " + (desk.cloudflare ? "can block, but can't see attacks. " + desk.cloudflare : "on guard"))),
      el("span", {}, "Spots floods, login guessing and harmful requests, and blocks them before they reach your site. It works on free plans too."),
      desk.zones.length ? el("button", {type: "button", class: "line", "data-k": "cfoff", onclick: e => guard("cloudflare_off", {}, e, "Disconnected")}, "Disconnect Cloudflare") : [
        el("span", {}, "1. ", el("a", {href: "https://dash.cloudflare.com/profile/api-tokens", target: "_blank", rel: "noopener noreferrer"}, "Make a custom token"), " with four Zone permissions: Zone Read, Analytics Read, Firewall Services Edit and Zone Settings Edit."),
        el("label", {for: "cf"}, "2. Paste it here. It's stored encrypted."), el("input", {id: "cf", "data-k": "cf", type: "password", autocomplete: "off", spellcheck: "false", value: drafts.cf || "", oninput: e => { drafts.cf = e.target.value; }}),
        el("button", {class: "line", "data-k": "cfgo"}, "Connect Cloudflare")]),
    el("div", {}, el("b", {}, "AI for unclear cases"), el("span", {}, "The fixed rules handle clear attacks. The AI looks at the unclear ones. It can only add a temporary block, and never undo one or hide a warning. It sees attackers' addresses and short pieces of your logs."),
      desk.ai_ready ? el("label", {class: "tick"}, el("input", {type: "checkbox", class: "switch", role: "switch", "data-k": "ai", checked: desk.ai, onchange: e => guard("ai", {on: e.target.checked}, null, "Saved")}), " ", el("span", {}, "Let the AI judge unclear cases")) : el("span", {}, "It isn't set up on this Sentowl yet.")))));

  out.push(el("section", {}, el("h3", {}, "Never block"), el("p", {}, "Add your own office or home address. Sentowl also never blocks whoever is logged in to a server, or Cloudflare itself."),
    el("div", {class: "rows"}, ...desk.trust.map(ip => el("div", {class: "plain blocked"}, el("b", {}, ip), el("button", {class: "line", "data-k": "t" + ip, onclick: e => guard("trust", {ip, on: false}, e, "Removed")}, "Remove"))),
      el("form", {class: "plain inline", onsubmit: e => { e.preventDefault(); const ip = $("trust").value; drafts.trust = ""; guard("trust", {ip, on: true}, {target: e.submitter}, "Added"); }},
        el("label", {for: "trust", class: "offscreen"}, "Address to never block"), el("input", {id: "trust", "data-k": "trust", placeholder: "203.0.113.7", autocomplete: "off", value: drafts.trust || "", oninput: e => { drafts.trust = e.target.value; }}), el("button", {class: "line", "data-k": "tadd"}, "Add")))));
  return out;
}

function row(f) {
  const id = current + f.id;
  const d = el("details", {class: "row", open: open.has(id)},
    el("summary", {"data-k": id}, el("span", {class: "tag " + f.risk}, f.risk),
      el("span", {}, el("b", {}, f.title), f.found && el("span", {class: "sub"}, f.found))),
    el("dl", {class: "more"}, ...[["Why it matters", f.why], ["How to fix it", f.fix], ["After that", f.after]]
      .filter(x => x[1]).map(([t, v]) => el("div", {}, el("dt", {}, t), el("dd", {}, v)))));
  d.addEventListener("toggle", () => d.open ? open.add(id) : open.delete(id));
  return d;
}

function report(s) {
  const r = s.report, out = [];
  const every = el("select", {"aria-label": "How often to check", "data-k": "every",
    onchange: e => act("/api/watch", {host: s.host, on: true, every: +e.target.value}, null, "Saved")},
    ...Object.entries(times).map(([v, t]) => el("option", {value: v, selected: +v === s.every}, t)));
  out.push(el("div", {class: "top"},
    el("div", {}, el("h2", {}, s.practice ? "Practice shop" : s.label), s.kind === "code" && el("p", {}, s.host.slice(5)),
      el("p", {}, s.busy ? "Checking now" : r ? "Last checked " + when(r.at).replace("Today", "today at") +
        (s.watching && !(data.hosted && s.kind === "computer") ? (s.practice ? ", and again every 10 seconds" : ", and " + times[s.every].toLowerCase()) : "") : "Waiting to start")),
    el("div", {class: "tools"},
      s.watching && !s.practice && s.kind !== "computer" && every,
      !(data.hosted && (s.kind === "computer" || s.practice)) && el("button", {"data-k": "watch", class: s.watching ? "line" : "", onclick: e => act("/api/watch", {host: s.host, on: !s.watching}, e.target)},
        s.watching ? "Stop watching" : "Keep watch"),
      !(data.hosted && s.kind === "computer") && el("button", {"data-k": "scan", class: "line", disabled: s.busy, onclick: e => act("/api/scan", {host: s.host}, e.target, "Checking now")}, "Check now"),
      el("button", {"data-k": "remove", class: "line", onclick: e => {
        if (e.target.textContent === "Remove") { e.target.textContent = "Remove for good?"; return; }
        act("/api/remove", {host: s.host}, e.target, "Removed"); }}, "Remove"))));
  out.push(el("p", {id: "act-error", class: "error", role: "alert"}));
  if (s.practice) out.push(practiceBox(s));
  if (data.offline.includes(s.host)) out.push(el("p", {class: "error"}, "Sentowl couldn't get online, so the last check didn't count. Check your own internet connection, then press Check now."));
  if (!r && data.offline.includes(s.host)) return out;
  if (!r) { out.push(el("p", {class: "busy"}, s.kind === "site" ? "Looking at your site, your domain and your email settings. This can take a minute." :
    s.kind === "github" ? "Reading every project and its history. This can take a few minutes." : s.kind === "code" ? "Reading your code and its history. Big projects can take a few minutes." : "Checking this computer's settings. This can take a minute.")); return out; }

  if (s.alerts.length) out.push(el("section", {}, el("h3", {}, "What Sentowl noticed"),
    el("p", {}, "Changes since it started looking, newest first."),
    el("ul", {class: "log"}, ...s.alerts.slice(0, 8).map(a => el("li", {class: a.level},
      el("time", {datetime: a.at}, when(a.at)), el("div", {}, el("b", {}, a.text), a.detail && el("span", {}, a.detail)))))));

  const by = k => r.findings.filter(f => f.status === k), fix = by("problem"), look = by("look"), unk = by("unknown"), fine = by("ok");
  out.push(el("section", {}, el("h3", {}, fix.length ? plural(fix.length, "thing") + " to fix" : "Nothing to fix right now"),
    el("p", {}, fix.length ? "The most urgent one is first. Open it to see what to do." :
      "None of these checks found a problem. That isn't a promise that it can't be hacked."),
    fix.length > 0 && el("div", {class: "rows"}, ...fix.map(row))));
  if (s.kind === "site" && !s.proven) out.push(prove(s, r));
  if (look.length) out.push(el("section", {}, el("h3", {}, "Worth a look"),
    el("p", {}, "These aren't wrong by themselves, but they're worth two minutes."),
    el("div", {class: "rows"}, ...look.map(row))));
  const list = items => el("div", {class: "rows"}, ...items.map(f =>
    el("div", {class: "plain"}, el("b", {}, f.title), f.found && el("span", {}, f.found))));
  if (unk.length) out.push(el("section", {}, el("h3", {}, "Couldn't check"),
    el("p", {}, "Sentowl doesn't know about these, so don't count them as safe."), list(unk)));
  if (fine.length) {
    const d = el("details", {class: "fold", open: open.has("fine")}, el("summary", {"data-k": "fine"}, plural(fine.length, "check") + " passed"), list(fine));
    d.addEventListener("toggle", () => d.open ? open.add("fine") : open.delete("fine"));
    out.push(el("section", {}, d));
  }
  return out;
}

function prove(s, r) {
  return el("section", {class: "box"}, el("h3", {}, "Prove it's yours to unlock " + r.locked.length + " deeper checks"),
    el("p", {}, "These look for private files, admin pages, debug mode, open databases and remote access. They only run on sites you've proved you own."),
    el("ol", {},
      el("li", {}, "Add a file to your website at ", el("code", {}, "/.well-known/sentowl.txt"), " containing only this: ", el("code", {}, s.token)),
      el("li", {}, "Or add a DNS TXT record to ", el("code", {}, s.host), " with this value: ", el("code", {}, "sentowl=" + s.token))),
    el("button", {"data-k": "prove", onclick: e => act("/api/prove", {host: s.host}, e.target, "Proved. Running the deeper checks")}, "I've added it"));
}

function practiceBox(s) {
  const p = data.practice;
  return el("section", {class: "box"}, el("h3", {}, "Attack the practice shop"),
    el("p", {}, "This is a pretend shop that only exists inside Sentowl. Switch an attack on and see what it says."),
    el("div", {class: "attacks"}, ...p.attacks.map(a => el("button", {"data-k": "a-" + a.id, "aria-pressed": String(a.on),
      onclick: e => act("/api/practice/set", {host: s.host, name: a.id, on: !a.on}, e.target)}, a.label))),
    (p.weak > 0 || p.attacks.some(a => a.on)) && el("button", {"data-k": "fixall", onclick: e => act("/api/practice/set", {host: s.host, fix_all: true}, e.target, "Everything is fixed")}, "Fix everything"));
}

async function startPractice() {
  say("Opening the practice shop");
  const d = await call("/api/practice/start", {});
  go(d.host);
}
$("practice").addEventListener("click", startPractice);
$("add").addEventListener("submit", async e => {
  e.preventDefault(); $("add-error").textContent = "";
  try {
    const d = await call("/api/add", {address: $("address").value, permission: $("permission").checked});
    $("add").reset(); go(d.host);
  } catch (x) { $("add-error").textContent = x.message; }
});
refresh(true);
(function again() { setTimeout(async () => { if (!document.hidden || Math.random() < .2) await refresh(); again(); }, data.hosted ? 5000 : 2000); })();
