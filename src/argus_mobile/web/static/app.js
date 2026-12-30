"use strict";
/* The Argus page. Everything that comes from an app or a tool is put on the page as text, never as HTML. */

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
const STATUS = {
  ready: ["Not scanned", ""], queued: ["Waiting", "live"], running: ["Scanning", "live"],
  done: ["Finished", "ok"], interrupted: ["Interrupted", "warn"], failed: ["Failed", "bad"],
};
const PHASE = {
  SUCCESS: ["Finished", "ok"], FAILED: ["Failed", "bad"], TIMEOUT: ["Out of time", "warn"], SKIPPED: ["Skipped", ""], DISABLED: ["Off", ""],
};
const MOBSF = { high: ["High", "high"], warning: ["Warning", "medium"], hotspot: ["To check", "low"], info: ["Info", ""], secure: ["Secure", "ok"] };
const TIERS = [
  ["builtin", "Built-in checks", "Need nothing installed"], ["static", "Static tools", "Read the app without running it"],
  ["mobsf", "MobSF", "Broad static analysis"], ["network", "Outside services", "Reputation and known vulnerabilities"],
  ["dynamic", "Device phases", "Run the app on a connected test device"], ["advanced", "Advanced", "Deeper and slower"],
];
const root = document.getElementById("root");
let version = "", timer = 0, page = 0, outdated = 0;

/* -- building blocks ------------------------------------------------------------------------------ */

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") el.className = value;
    else if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else if (key in el && key !== "list" && typeof value !== "string") el[key] = value;
    else el.setAttribute(key, value === true ? "" : value);
  }
  el.append(...children.flat(9).filter((c) => c !== null && c !== undefined && c !== false));
  return el;
}

function svg(path, size = 24) {
  const ns = "http://www.w3.org/2000/svg", el = document.createElementNS(ns, "svg"), p = document.createElementNS(ns, "path");
  for (const [k, v] of Object.entries({ viewBox: "0 0 24 24", width: size, height: size, fill: "none", stroke: "currentColor", "stroke-width": 1.7, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" })) el.setAttribute(k, v);
  p.setAttribute("d", path);
  el.append(p);
  return el;
}

function toast(text, bad = false) {
  const el = h("div", { class: "toast" + (bad ? " bad" : "") }, text);
  document.getElementById("toasts").append(el);
  setTimeout(() => el.remove(), bad ? 9000 : 4000);
}

async function api(path, body, method) {
  const options = { method: method || (body === undefined ? "GET" : "POST"), headers: { "X-Argus": "1" }, credentials: "same-origin" };
  if (body !== undefined) { options.headers["Content-Type"] = "application/json"; options.body = JSON.stringify(body); }
  let reply;
  try { reply = await fetch(path, options); } catch { throw new Error("The Argus server does not answer. Is it still running?"); }
  const data = await reply.json().catch(() => ({}));
  if (reply.status === 401 && path !== "/api/session") { signIn(); throw new Error("Please sign in again."); }
  if (!reply.ok) throw Object.assign(new Error(data.error || `The server answered with error ${reply.status}.`), { status: reply.status });
  return data;
}

/* Run an action from a button: no double clicks, and errors are shown. */
function act(work) {
  return async (event) => {
    const button = event.currentTarget;
    button.disabled = true;
    try { await work(); } catch (error) { toast(error.message, true); }
    button.disabled = false;
  };
}

function confirmBox(title, text, action) {
  return new Promise((done) => {
    const box = h("dialog", { "aria-label": title },
      h("form", { method: "dialog" }, h("h2", null, title), h("p", null, text),
        h("div", { class: "row" }, h("button", { class: "btn", value: "" }, "Cancel"), h("button", { class: "btn primary", value: "yes" }, action))));
    box.addEventListener("close", () => { done(box.returnValue === "yes"); box.remove(); });
    document.body.append(box);
    box.showModal();
  });
}

const size = (n) => n >= 1073741824 ? `${Number((n / 1073741824).toFixed(1))} GB` : n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round((n || 0) / 1024))} KB`;
const plural = (n, word) => `${n.toLocaleString("en")} ${word}${n === 1 ? "" : "s"}`;
function when(text) {
  if (!text) return "";
  const date = new Date(text), age = (Date.now() - date) / 60000;
  if (age < 1) return "just now";
  if (age < 60) return `${Math.floor(age)} min ago`;
  if (age < 1440 && date.getDate() === new Date().getDate()) return `today ${date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;
  return date.toLocaleDateString([], { day: "numeric", month: "short", year: "numeric" });
}
function lasted(seconds) {
  seconds = Math.max(0, Math.round(seconds));
  return seconds < 60 ? `${seconds}s` : seconds < 3600 ? `${Math.floor(seconds / 60)}m ${seconds % 60}s` : `${Math.floor(seconds / 3600)}h ${Math.floor(seconds % 3600 / 60)}m`;
}

const pill = (text, kind = "") => h("span", { class: `pill ${kind}` }, text);
const panel = (title, extra, ...body) => h("section", { class: "panel" }, h("header", null, h("h2", null, title), extra), ...body);
const empty = (title, text, ...more) => h("div", { class: "empty" }, h("strong", null, title), text && h("span", null, text), ...more);
const lines = (rows) => h("table", { class: "pairs" }, h("tbody", null, rows.filter((r) => r && r[1] !== "" && r[1] !== undefined && r[1] !== null)
  .map(([k, v]) => h("tr", null, h("th", { scope: "row" }, k), h("td", null, v)))));

function copyable(text, mono = true) {
  return h("div", { class: "hash" }, h("span", { class: mono ? "mono" : "" }, text), copyButton(text));
}
function copyButton(text) {
  return h("button", { class: "copy", type: "button", "aria-label": `Copy ${text.slice(0, 40)}`, onclick: async (event) => {
    event.stopPropagation();
    const button = event.currentTarget;
    try { await navigator.clipboard.writeText(text); } catch {
      const area = h("textarea", null, text); document.body.append(area); area.select(); document.execCommand("copy"); area.remove();
    }
    button.textContent = "Copied";
    setTimeout(() => { button.textContent = "Copy"; }, 1500);
  } }, "Copy");
}

function appIcon(scan) {
  const letter = h("span", { class: "appicon blank", "aria-hidden": "true" }, (scan.name || scan.app_id || "?").slice(0, 1).toUpperCase());
  if (!scan.icon) return letter;
  return h("img", { class: "appicon", src: `/api/scans/${scan.id}/icon`, alt: "", onerror: (e) => e.target.replaceWith(letter) });
}

const store = {
  get(key) { try { return localStorage.getItem(key); } catch { return null; } },
  set(key, value) { try { localStorage.setItem(key, value); } catch { /* private window */ } },
};
function theme(value) {
  const dark = value ? value === "dark" : store.get("theme") ? store.get("theme") === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  if (value) store.set("theme", value);
  return dark;
}

/* -- frame and routing ---------------------------------------------------------------------------- */

function signIn() {
  stopPolling();
  const input = h("input", { type: "password", autocomplete: "current-password", required: true, autofocus: true });
  const note = h("div", { class: "notice bad", role: "alert", hidden: true });
  root.replaceChildren(h("div", { class: "gate" }, h("form", { onsubmit: async (event) => {
    event.preventDefault();
    note.hidden = true;
    try { await api("/api/login", { password: input.value }); await begin(); } catch (error) { note.textContent = error.message; note.hidden = false; input.select(); }
  } },
  h("img", { src: "/icon.svg", alt: "" }), h("div", null, h("h1", null, "Sign in to Argus"), h("p", { class: "muted" }, "Mobile app security testing")), note,
  h("label", { class: "field" }, h("span", null, "Password"), input),
  h("button", { class: "btn primary" }, "Sign in"),
  h("p", { class: "muted small" }, "The password was shown in the terminal at the first start. To choose a new one, run ", h("code", null, "argus-web password"), " there."))));
  input.focus();
}

function frame(current, title, ...content) {
  document.title = title ? `${title} · Argus` : "Argus";
  const link = (id, href, text, extra) => h("a", { class: "nav", href, "aria-current": current === id ? "page" : null }, text, extra);
  const main = h("main", { id: "main", tabindex: "-1" }, h("div", { class: "stack" }, ...content));
  root.replaceChildren(h("div", { class: "frame" },
    h("nav", { class: "rail", "aria-label": "Main" },
      h("a", { class: "brand", href: "#/" }, h("img", { src: "/icon.svg", alt: "Argus" }), h("span", null, "Argus")),
      link("scans", "#/", "Scans"), link("tools", "#/tools", "Tools", h("span", { class: "badge", id: "updates", hidden: !outdated, title: "Updates available" }, String(outdated))),
      link("settings", "#/settings", "Settings"), link("help", "#/help", "Help"),
      h("button", { class: "nav push", onclick: (e) => { const dark = document.documentElement.dataset.theme === "dark"; theme(dark ? "light" : "dark"); e.currentTarget.textContent = dark ? "Dark theme" : "Light theme"; } },
        document.documentElement.dataset.theme === "dark" ? "Light theme" : "Dark theme"),
      h("button", { class: "nav", onclick: act(async () => { await api("/api/logout", {}); signIn(); }) }, "Sign out"),
      h("div", { class: "version" }, `Version ${version}`)),
    main));
  return main.firstChild;
}

function stopPolling() { clearTimeout(timer); page += 1; }

/* Repeat work while this page is open. `work` returns how many milliseconds to wait, or 0 to stop. */
function poll(work, wait) {
  const mine = page;
  timer = setTimeout(async () => {
    let next = 5000;
    try { next = await work(); } catch { /* the next round may work again */ }
    if (mine === page && next) poll(work, next);
  }, wait);
}

async function route() {
  stopPolling();
  const mine = page;
  const [name = "", id = "", tab = ""] = location.hash.replace(/^#\/?/, "").split("/");
  try {
    await ({ "": scansPage, scan: scanPage, tools: toolsPage, settings: settingsPage, help: helpPage }[name] || scansPage)(id, tab, () => mine === page);
  } catch (error) {
    if (mine !== page || error.message === "Please sign in again.") return;
    frame("", "Problem", panel(error.status === 404 ? "Not found" : "This page could not be loaded", null,
      empty(error.status === 404 ? "This scan does not exist. It may have been deleted." : error.message, "", h("a", { class: "btn", href: "#/" }, "Go to scans"))));
  }
}

async function countUpdates() {
  try {
    const data = await api("/api/components");
    outdated = data.components.filter((c) => c.outdated).length;
    const badge = document.getElementById("updates");
    if (badge) { badge.textContent = outdated; badge.hidden = !outdated; }
    if (data.checking) setTimeout(countUpdates, 5000);
  } catch { /* only a badge */ }
}

/* -- scans ---------------------------------------------------------------------------------------- */

function counts(summary) {
  if (!summary) return h("span", { class: "muted" }, "–");
  return h("div", { class: "counts" }, SEVERITIES.map((s) => h("span", { class: `count ${summary[s] ? s : "zero"}`, title: `${summary[s]} ${LABEL[s].toLowerCase()}` }, String(summary[s]))));
}

async function scansPage(_id, _tab, alive) {
  let data = await api("/api/scans");
  if (!alive()) return;
  const list = h("div");
  frame("scans", "Scans", h("h1", null, "Scans"), dropZone(data.max_upload), list);
  const draw = () => {
    list.replaceChildren(data.scans.length ? h("section", { class: "panel scroll" }, h("table", null,
      h("thead", null, h("tr", null, ["App", "Version", "Findings", "Status", "Added", ""].map((t, i) => h("th", { scope: "col", class: [1, 4].includes(i) ? "hide-small" : "" }, t)))),
      h("tbody", null, data.scans.map((s) => h("tr", { class: "scanrow", onclick: (e) => { if (!e.target.closest("a, button")) location.hash = `#/scan/${s.id}`; } },
        h("td", null, h("div", { class: "app" }, appIcon(s), h("div", null, h("a", { href: `#/scan/${s.id}` }, s.name || s.filename), h("div", { class: "muted small" }, `${s.platform === "ios" ? "iOS" : "Android"} · ${s.app_id}`)))),
        h("td", { class: "hide-small" }, s.version || "–"), h("td", null, counts(s.summary)), h("td", { class: "tight" }, pill(...STATUS[s.status])),
        h("td", { class: "tight muted hide-small" }, when(s.created)),
        h("td", { class: "tight" }, ["queued", "running"].includes(s.status) ? null : h("button", { class: "btn quiet danger tiny", "aria-label": `Delete ${s.name}`, onclick: () => remove(s, async () => { data = await api("/api/scans"); draw(); }) }, "Delete"))))))) :
      h("section", { class: "panel" }, empty("No apps yet", "Upload an APK or IPA to see its details and scan it.", h("a", { href: "#/help/first" }, "How it works"))));
  };
  draw();
  poll(async () => {
    const old = JSON.stringify(data);
    data = await api("/api/scans");
    if (alive() && JSON.stringify(data) !== old) draw();
    return data.scans.some((s) => ["queued", "running"].includes(s.status)) ? 3000 : 15000;
  }, 3000);
}

async function remove(scan, after) {
  if (!await confirmBox(`Delete ${scan.name || scan.filename}?`, "The uploaded app, its results and its reports are removed from the server. This cannot be undone.", "Delete")) return;
  try { await api(`/api/scans/${scan.id}`, undefined, "DELETE"); toast("Deleted"); await after(); } catch (error) { toast(error.message, true); }
}

function dropZone(limit) {
  const input = h("input", { type: "file", accept: ".apk,.ipa,application/vnd.android.package-archive", hidden: true, onchange: () => input.files[0] && send(input.files[0]) });
  const zone = h("section", { class: "drop", "aria-label": "Upload" });
  const idle = () => zone.replaceChildren(svg("M12 16V4m0 0L7.5 8.500M12 4l4.5 4.500M4 15v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3"),
    h("strong", null, "Drop an APK or IPA here"), h("span", { class: "muted" }, `Up to ${size(limit)}. The file stays on this server.`),
    h("button", { class: "btn primary", onclick: () => input.click() }, "Choose file"), input);
  function send(file) {
    if (file.size > limit) { toast(`${file.name} is larger than ${size(limit)}, the most this server accepts.`, true); return; }
    if (!file.size) { toast(`${file.name} is empty.`, true); return; }
    const bar = h("progress", { max: 1 }), text = h("strong", null, `Uploading ${file.name}`), note = h("span", { class: "muted num" }, "0%");
    const request = new XMLHttpRequest();
    zone.replaceChildren(text, bar, note, h("button", { class: "btn", onclick: () => request.abort() }, "Cancel"));
    bar.value = 0;
    request.upload.onprogress = (e) => { bar.value = e.loaded / e.total; note.textContent = `${Math.round(100 * e.loaded / e.total)}% of ${size(e.total)}`; };
    request.upload.onload = () => { bar.removeAttribute("value"); text.textContent = "Reading the app"; note.textContent = "Hashes, manifest and certificate"; };
    request.onload = () => {
      let data = {};
      try { data = JSON.parse(request.responseText); } catch { /* handled below */ }
      if (request.status === 201) location.hash = `#/scan/${data.id}`;
      else if (request.status === 401) signIn();
      else { idle(); toast(data.error || `The upload failed with error ${request.status}.`, true); }
    };
    request.onerror = () => { idle(); toast("The upload was cut off. Check that the server is running and try again.", true); };
    request.onabort = idle;
    request.open("POST", `/api/scans?name=${encodeURIComponent(file.name)}`);
    request.setRequestHeader("X-Argus", "1");
    request.setRequestHeader("Content-Type", "application/octet-stream");
    request.send(file);
  }
  let depth = 0;
  zone.addEventListener("dragenter", (e) => { e.preventDefault(); depth += 1; zone.classList.add("over"); });
  zone.addEventListener("dragover", (e) => e.preventDefault());
  zone.addEventListener("dragleave", () => { depth -= 1; if (depth <= 0) { depth = 0; zone.classList.remove("over"); } });
  zone.addEventListener("drop", (e) => { e.preventDefault(); depth = 0; zone.classList.remove("over"); if (e.dataTransfer.files[0]) send(e.dataTransfer.files[0]); });
  idle();
  return zone;
}

/* -- one app -------------------------------------------------------------------------------------- */

async function scanPage(id, wanted, alive) {
  const url = `/api/scans/${id}`;
  let scan = await api(url), results = await api(`${url}/results`);
  if (!alive()) return;
  const state = { on: new Set(SEVERITIES), tool: "", text: "", shown: 150, open: new Set(), file: { path: "", view: null } };
  let tab = wanted || "overview", setup = scan.status === "ready";
  const head = h("div"), work = h("div"), strip = h("div"), tabs = h("div", { class: "tabs", role: "tablist" }), body = h("div", { role: "tabpanel" });
  frame("scans", scan.name, head, work, strip, h("div", { class: "stack" }, tabs, body));
  const context = { scan, results, url, state, reload, go };
  const seen = {};

  /* Redraw a part only when what it shows has changed, so open findings and typed text survive polling. */
  function part(name, data, draw) {
    const key = JSON.stringify(data);
    if (seen[name] === key) return;
    seen[name] = key;
    draw();
  }
  function go(name) { tab = name; history.replaceState(null, "", `#/scan/${id}/${name}`); delete seen.body; drawTabs(); }
  async function reload() {
    [scan, results] = await Promise.all([api(url), api(`${url}/results`)]);
    if (alive()) draw();
  }

  function drawTabs() {
    const info = scan.info, parts = Object.values(info.components || {}).reduce((n, l) => n + l.length, 0);
    const has = results.phases.length > 0;
    const items = [["overview", "Overview"], has && ["findings", "Findings", results.findings.length], has && ["data", "Extracted data", extracted(results).total],
      ["permissions", "Permissions", (info.permissions || []).length], info.platform === "android" && ["components", "Components", parts],
      ["manifest", info.platform === "ios" ? "Info.plist" : "Manifest"], has && ["files", "Files"],
      results.phases.some((p) => p.id === "mobsf") && ["mobsf", "MobSF"],
      has && ["phases", "Phases", results.phases.length], results.complete && ["reports", "Reports"]].filter(Boolean);
    if (!items.some(([k]) => k === tab)) tab = "overview";
    part("tabs", [items, tab], () => {
      tabs.replaceChildren(...items.map(([key, text, n]) => h("button", { role: "tab", "aria-selected": String(tab === key), onclick: () => go(key) }, text, n !== undefined && h("span", { class: "n" }, String(n)))));
    });
    const shows = { overview: [info, results.facts, scan.same_file], findings: results.findings, data: [results.extracted, results.categories], phases: [results.phases, results.progress], mobsf: results.phases.find((p) => p.id === "mobsf") }[tab] || tab;
    part("body", [tab, shows], () => {
      const field = document.activeElement?.id, caret = document.activeElement?.selectionStart;
      body.replaceChildren(TABS[tab]({ ...context, scan, results }));
      if (field) { const again = document.getElementById(field); if (again && body.contains(again)) { again.focus(); if (caret !== null) again.setSelectionRange?.(caret, caret); } }
    });
  }

  function draw() {
    const busy = ["queued", "running"].includes(scan.status);
    part("head", [scan, setup], () => {
      head.replaceChildren(h("header", { class: "apphead" }, appIcon(scan),
        h("div", { class: "who" }, h("div", { class: "row" }, h("h1", null, scan.name || scan.filename), pill(...STATUS[scan.status])),
          h("div", { class: "mono" }, scan.app_id),
          h("div", { class: "muted small" }, [scan.info.version && `Version ${scan.info.version}${scan.info.build ? ` (${scan.info.build})` : ""}`, scan.platform === "ios" ? "iOS app" : "Android app", size(scan.size_bytes), scan.filename].filter(Boolean).join(" · "))),
        h("div", { class: "row" },
          busy && h("button", { class: "btn danger", onclick: act(async () => { await api(`${url}/stop`, {}); toast("Stopping. Finished phases are kept."); await reload(); }) }, "Stop"),
          ["interrupted", "failed"].includes(scan.status) && scan.options && h("button", { class: "btn primary", onclick: act(async () => { await api(`${url}/resume`, {}); await reload(); follow(); }) }, "Resume"),
          !busy && scan.status !== "ready" && !setup && h("button", { class: "btn", onclick: () => { setup = true; draw(); } }, "Scan again"),
          !busy && results.complete && h("a", { class: "btn", href: `${url}/report.html?view`, target: "_blank", rel: "noopener" }, "Open report"),
          !busy && h("button", { class: "btn quiet danger", onclick: () => remove(scan, () => { location.hash = "#/"; }) }, "Delete"))));
    });
    part("work", [busy, setup, scan.status, scan.error, scan.queue, busy && [results.phases.map((p) => [p.id, p.status, p.reason]), results.progress]], () => {
      work.replaceChildren(...[scan.info.notice && h("p", { class: "notice warn" }, scan.info.notice),
        scan.error && h("p", { class: "notice bad", role: "alert" }, scan.error),
        busy ? track(scan, results) : setup && setupForm(url, scan, async () => { setup = false; await reload(); follow(); scrollTo({ top: 0 }); }, scan.status !== "ready" && (() => { setup = false; draw(); }))].filter(Boolean));
      work.className = "stack";
      work.hidden = !work.childNodes.length;
    });
    part("strip", [results.summary, results.phases.length > 0], () => {
      strip.hidden = !results.phases.length;
      strip.replaceChildren(h("div", { class: "strip" }, SEVERITIES.map((s) => h("button", { onclick: () => { state.on = new Set([s]); go("findings"); } },
        h("b", { class: results.summary[s] ? s : "none" }, String(results.summary[s])), h("span", { class: "muted" }, LABEL[s])))));
    });
    drawTabs();
  }
  function follow() {
    clearTimeout(timer);
    poll(async () => { await reload(); return ["queued", "running"].includes(scan.status) ? 1500 : 0; }, 1000);
  }
  draw();
  if (["queued", "running"].includes(scan.status)) follow();
}

/* The live view of a running scan: one tile for each phase. */
function track(scan, results) {
  const { order = [], phase, since, limit, step } = results.progress || {};
  const done = new Map(results.phases.map((p) => [p.id, p]));
  if (scan.status === "queued") return panel("Waiting to start", null, h("div", { class: "in" }, scan.queue > 1 ? "Another scan is running. This one starts as soon as it is finished." : "Starting."));
  const now = order.find((p) => p.id === phase && !done.has(p.id));
  const finished = order.filter((p) => done.has(p.id)).length;
  const clock = h("span", { class: "muted num" }), bar = h("progress", { max: order.length || 1, "aria-label": "Phases finished" });
  bar.value = finished;
  const tick = () => { clock.textContent = now ? `${step ? `${step}. ` : ""}${lasted(Date.now() / 1000 - since)} of at most ${lasted(limit)}` : ""; };
  tick();
  const every = setInterval(() => (clock.isConnected || document.hidden ? tick() : clearInterval(every)), 1000);
  return panel(now ? `Running ${now.name}` : "Preparing", h("span", { class: "muted num" }, `${finished} of ${order.length} phases`),
    h("div", { class: "in progress" }, bar, clock, h("ol", { class: "track" }, order.map((p) => {
      const result = done.get(p.id), running = now && p.id === now.id;
      const kind = running ? "running" : result ? { SUCCESS: "ok", FAILED: "bad", TIMEOUT: "warn" }[result.status] || "skip" : "wait";
      const text = running ? "Running" : result ? (result.status === "SUCCESS" ? (result.findings_count ? plural(result.findings_count, "finding") : "Nothing found") : PHASE[result.status][0]) : "Waiting";
      return h("li", { class: kind, title: result?.reason || "" }, h("span", { class: "dot", "aria-hidden": "true" }, { ok: "✓", bad: "!", warn: "!", skip: "–" }[kind] || ""), h("span", null, p.name, h("small", null, text, result?.attempts?.length > 1 && `, ${result.attempts.length} tries`)));
    }))));
}

function setupForm(url, scan, started, cancel) {
  const box = h("section", { class: "panel" }, h("div", { class: "in muted" }, "Loading scan options"));
  api(`${url}/plan`).then(({ phases, mobsf }) => {
    const before = scan.options, picked = new Map();
    for (const p of phases) picked.set(p.id, before ? (p.opt_in ? before.enabled.includes(p.id) : !before.disabled.includes(p.id)) : p.chosen);
    const flags = { online: before?.online || false, allow_upload: before?.allow_upload || false, dynamic: before?.dynamic || false, show_secrets: before?.show_secrets || false };
    const groups = h("div"), device = h("small"), time = h("input", { type: "number", min: 1, max: 86400, placeholder: "Each phase's own limit", value: before?.timeout ? String(before.timeout) : "" });
    const start = h("button", { class: "btn primary", disabled: true }, "Start scan"), count = h("span", { class: "muted small" });
    const sure = h("input", { type: "checkbox", onchange: () => refresh() });
    const usable = (p) => (p.tier === "mobsf" ? mobsf.ready : p.installed && !p.needs_key) && (!p.network || flags.online) && (!p.dynamic || flags.dynamic);
    const REASONS = { mobsf: ["Not running", "#/tools"], install: ["Not installed", "#/tools"], key: ["Needs an API key", "#/settings"], online: ["Needs outside services, below"], device: ["Needs a connected device, below"] };
    const why = (p) => REASONS[p.dynamic && !flags.dynamic ? "device" : p.tier === "mobsf" ? (mobsf.ready ? "online" : "mobsf") : !p.installed ? "install" : p.needs_key ? "key" : "online"];
    function refresh() {
      const n = phases.filter((p) => picked.get(p.id) && usable(p)).length;
      count.textContent = `${plural(n, "phase")} will run`;
      start.disabled = !sure.checked || !n;
      groups.replaceChildren(...TIERS.map(([tier, title, text]) => {
        const all = phases.filter((p) => p.tier === tier), items = all.filter(usable);
        if (!all.length) return null;
        const missing = new Map();
        for (const p of all.filter((x) => !usable(x))) missing.set(why(p), [...(missing.get(why(p)) || []), p.name]);
        return h("div", { class: "group" }, h("h3", null, title, h("span", { class: "muted small" }, text)),
          items.length > 0 && h("div", { class: "phases" }, items.map((p) => h("label", { class: "check" },
            h("input", { type: "checkbox", id: `p-${p.id}`, checked: picked.get(p.id), onchange: (e) => { picked.set(p.id, e.target.checked); refresh(); document.getElementById(`p-${p.id}`)?.focus(); } }),
            h("span", null, p.name, h("small", null, p.summary))))),
          [...missing].map(([reason, names]) => h("p", { class: "missing muted small" }, reason[1] ? h("a", { href: reason[1] }, reason[0]) : reason[0], `: ${names.join(", ")}`)));
      }).filter(Boolean));
    }
    const flag = (name, title, text, extra) => h("label", { class: "check" }, h("input", { type: "checkbox", checked: flags[name], onchange: (e) => { flags[name] = e.target.checked; extra?.(e.target.checked); refresh(); } }), h("span", null, title, h("small", null, text)));
    const upload = flag("allow_upload", "Let them receive the file itself", "For services that have never seen this app");
    upload.hidden = !flags.online;
    const dynamic = flag("dynamic", "Use a connected device", "", async (on) => {
      device.textContent = on ? "Looking for a device" : "Runs the app on a rooted or jailbroken test device attached to the server";
      if (!on) return;
      try { const found = await api(`/api/device/${scan.platform}`); device.textContent = found.device ? `Found ${found.note}` : `Not usable: ${found.note}. These phases will be skipped.`; } catch (error) { device.textContent = error.message; }
    });
    dynamic.lastChild.lastChild.replaceWith(device);
    device.textContent = "Runs the app on a rooted or jailbroken test device attached to the server";
    start.addEventListener("click", act(async () => {
      await api(`${url}/start`, { authorized: sure.checked, phases: phases.filter((p) => picked.get(p.id)).map((p) => p.id), timeout: time.value ? Number(time.value) : null, ...flags });
      await started();
    }));
    refresh();
    box.replaceChildren(h("header", null, h("h2", null, "Set up the scan"), h("a", { class: "small", href: "#/help/options" }, "What do these mean?")),
      h("div", { class: "in" }, groups),
      h("div", { class: "in group" }, h("div", { class: "opts" },
        h("div", { class: "stack" }, flag("online", "Allow outside services", "Sends the app's hash and library names to services such as VirusTotal and OSV", (on) => { upload.hidden = !on; if (!on) { flags.allow_upload = false; upload.querySelector("input").checked = false; } }), upload),
        dynamic, flag("show_secrets", "Show secrets in full", "The report then contains live passwords and keys"),
        h("label", { class: "field" }, h("span", null, "Time limit per phase, in seconds"), time))),
      h("div", { class: "launch" }, h("label", { class: "check" }, sure, h("span", null, h("b", null, "I am authorized to test this app"), h("small", null, "Testing an app without permission is illegal in most countries."))),
        h("div", { class: "row" }, count, cancel && h("button", { class: "btn", onclick: cancel }, "Cancel"), start)));
  }).catch((error) => box.replaceChildren(h("div", { class: "in" }, error.message)));
  return box;
}

/* What deserves a person's attention before anything else. */
function lookFirst(scan, results) {
  const list = results.findings.filter((f) => f.interesting), to = (tab) => `#/scan/${scan.id}/${tab}`;
  if (!list.length) return null;
  return panel("Look at these first", h("a", { class: "small", href: to("findings") }, `All ${results.findings.length} findings`), h("ul", { class: "first" }, list.slice(0, 6).map((f) => h("li", null, pill(LABEL[f.severity], f.severity),
    h("div", null, h("b", null, f.title), (f.impact || f.description) && h("div", { class: "muted small" }, f.impact || f.description))))));
}

/* What was checked, including what is fine. */
function protections(results) {
  const list = results.protections || [], count = list.filter((p) => p.state === "missing").length;
  const show = { present: ["Present", "ok"], missing: ["Missing", "high"], unknown: ["Unknown", ""] };
  return list.length ? panel("Protections", h("span", { class: "muted small" }, count ? `${count} missing` : "None missing"), h("div", { class: "scroll" }, h("table", { class: "protect" }, h("tbody", null, list.map((p) =>
    h("tr", null, h("td", null, h("b", null, p.name), p.detail && h("div", { class: "muted small places" }, p.detail)), h("td", { class: "tight" }, pill(...show[p.state])))))))) : null;
}

const TABS = {
  overview({ scan, results }) {
    const i = scan.info, ios = i.platform === "ios", s = i.signing || {}, cert = (s.certificates || [])[0];
    const shown = ["Permissions", "Signature schemes", "Minimum SDK", "Target SDK", "Architectures"];  // already on this page
    const facts = Object.entries(results.facts || {}).filter(([k]) => !shown.includes(k)), guard = protections(results);
    return h("div", { class: "stack" },
      scan.same_file.length ? h("p", { class: "notice" }, "This exact file was uploaded before: ", scan.same_file.slice(0, 3).map((o, n) => [n ? ", " : "", h("a", { href: `#/scan/${o.id}` }, when(o.created))]), ".") : null,
      lookFirst(scan, results),
      h("div", { class: "two" }, h("div", { class: "stack" },
        panel("File", null, lines([["Name", scan.filename], ["Size", `${size(i.size_bytes)} (${i.size_bytes.toLocaleString("en")} bytes)`], ["MD5", copyable(i.md5)], ["SHA-1", copyable(i.sha1)], ["SHA-256", copyable(i.sha256)], ["Files inside", i.files?.toLocaleString("en")]])),
        guard,
        panel("Signature", null, lines([["Schemes", ios ? "" : (s.schemes || []).join(", ") || "Not signed"], ["Profile", s.profile], ["Team", s.team], ["Profile valid", s.valid_from && `${s.valid_from} to ${s.valid_to}`],
          ["Entitlements", (s.entitlements || []).join(", ")],
          ...(cert ? [["Subject", cert.subject], ["Issuer", cert.issuer !== cert.subject ? cert.issuer : "Self-signed"], ["Valid", cert.valid_from && `${cert.valid_from} to ${cert.valid_to}`], ["Key", cert.key && `${cert.key}, ${cert.signature}`], ["Serial", cert.serial && h("span", { class: "mono" }, cert.serial)], ["SHA-1", copyable(cert.sha1)], ["SHA-256", copyable(cert.sha256)], ["Note", cert.error]] : [["Certificate", ios ? "None embedded" : "None found"]])]))),
        h("div", { class: "stack" },
        panel("App", null, lines([["Name", i.name], [ios ? "Bundle ID" : "Package", i.app_id && copyable(i.app_id)], ["Version", i.version], ["Build", i.build],
          [ios ? "Oldest iOS" : "Oldest Android", ios ? i.min_os : i.min_os && `API ${i.min_os}`], [ios ? "Built with" : "Target", ios ? i.target_os : i.target_os && `API ${i.target_os}`], [ios ? "Executable" : "Main activity", i.main && h("span", { class: "mono" }, i.main)],
          ["Devices", (i.devices || []).join(", ")], ["Processors", (i.abis || []).join(", ")], ["DEX files", i.dex_files], ["URL schemes", (i.url_schemes || []).join(", ")]])),
        panel("What the scan learned", null, facts.length ? lines(facts.map(([k, v]) => [k, String(v)])) : empty("Nothing yet", "Technology, trackers and scores appear here after a scan.")),
        (i.libraries || []).length ? panel(ios ? "Frameworks" : "Native libraries", h("span", { class: "muted small" }, String(i.libraries.length)), h("div", { class: "in chips" }, i.libraries.map((n) => h("code", null, n)))) : null)));
  },

  findings({ results, state }) {
    const list = h("div", { class: "panel" }), info = h("span", { class: "muted small num" });
    const tools = [...new Set(results.findings.flatMap(by))].sort();
    const notable = results.findings.filter((f) => f.interesting).length;
    if (!results.findings.length) return panel("Findings", null, empty(results.complete ? "No findings" : "No findings so far", results.complete ? "None of the phases that ran reported anything. Check under Phases that the ones you need did run." : ""));
    function draw() {
      const text = state.text.toLowerCase();
      const match = results.findings.filter((f) => state.on.has(f.severity) && (!state.tool || by(f).includes(state.tool)) && (!state.notable || f.interesting) &&
        (!text || [f.title, f.description, f.impact, f.evidence, f.location, f.id, f.masvs, f.cwe, f.owasp && `OWASP ${f.owasp}`].some((v) => (v || "").toLowerCase().includes(text))));
      info.textContent = match.length === results.findings.length ? plural(match.length, "finding") : `${match.length} of ${results.findings.length}`;
      list.replaceChildren(...match.slice(0, state.shown).map((f) => finding(f, state)),
        ...(match.length ? [] : [empty("Nothing matches these filters", "", h("button", { class: "btn", onclick: () => { Object.assign(state, { on: new Set(SEVERITIES), tool: "", text: "", notable: false }); star && star.setAttribute("aria-pressed", "false"); search.value = ""; select.value = ""; toggles.forEach((t) => t.setAttribute("aria-pressed", "true")); draw(); } }, "Clear filters"))]),
        ...(match.length > state.shown ? [h("div", { class: "empty" }, h("button", { class: "btn", onclick: () => { state.shown += 300; draw(); } }, `Show ${Math.min(300, match.length - state.shown)} more`))] : []));
    }
    const search = h("input", { type: "search", id: "find", placeholder: "Filter by text, file or CWE", "aria-label": "Filter findings", value: state.text, oninput: (e) => { state.text = e.target.value; draw(); } });
    const select = h("select", { "aria-label": "Tool", onchange: (e) => { state.tool = e.target.value; draw(); } }, h("option", { value: "" }, "All tools"), tools.map((t) => h("option", { value: t, selected: state.tool === t }, t)));
    const toggles = SEVERITIES.map((s) => h("button", { class: `toggle ${s}`, "aria-pressed": String(state.on.has(s)), onclick: (e) => { if (!state.on.delete(s)) state.on.add(s); e.currentTarget.setAttribute("aria-pressed", String(state.on.has(s))); draw(); } }, LABEL[s]));
    const star = notable > 0 && h("button", { class: "toggle star", "aria-pressed": String(Boolean(state.notable)), onclick: () => { state.notable = !state.notable; star.setAttribute("aria-pressed", String(state.notable)); draw(); } }, `Interesting ${notable}`);
    draw();
    return h("div", { class: "stack tightstack" }, h("div", { class: "filters" }, search, select, star, toggles, info), list);
  },

  data({ results, state }) { return dataTab(results, state); },

  permissions({ scan, results }) {
    const list = scan.info.permissions || [], box = h("div", null);
    if (!list.length) return panel("Permissions", null, empty("The app asks for no permissions"));
    const kind = { dangerous: "high", special: "medium", custom: "low", normal: "" };
    const draw = (notes) => box.replaceChildren(panel("Permissions", null, h("div", { class: "scroll" }, h("table", null, h("tbody", null, list.map((p) => h("tr", null, h("td", { class: "tight" }, pill(p.level === "dangerous" ? (scan.platform === "ios" ? "Asks user" : "Dangerous") : p.level[0].toUpperCase() + p.level.slice(1), kind[p.level])),
      h("td", null, h("div", { class: "mono" }, p.name), h("div", { class: "muted small" }, p.reason || notes[p.name]?.description || notes[p.name]?.info || "")))))))));
    draw({});
    if (results.phases.some((p) => p.id === "mobsf" && p.status === "SUCCESS")) api(`/api/scans/${scan.id}/mobsf`).then((m) => draw(m.permissions)).catch(() => {});
    return box;
  },

  components({ scan }) {
    const names = { activity: "Activities", "activity-alias": "Activity aliases", service: "Services", receiver: "Broadcast receivers", provider: "Content providers" };
    const groups = Object.entries(scan.info.components || {}).filter(([, l]) => l.length);
    if (!groups.length) return panel("Components", null, empty("The manifest declares no components"));
    return h("div", { class: "stack" }, groups.map(([kind, list]) => {
      const sorted = [...list].sort((a, b) => b.exported - a.exported || a.name.localeCompare(b.name)), out = list.filter((c) => c.exported).length;
      return panel(names[kind], h("span", { class: "muted small" }, `${list.length}, ${out} exported`), h("div", { class: "scroll" }, h("table", null, h("tbody", null, sorted.map((c) => h("tr", null,
        h("td", { class: "tight" }, c.exported ? pill(c.permission ? "Exported, guarded" : "Exported", c.permission ? "low" : "high") : pill("Private")),
        h("td", null, h("div", { class: "mono" }, c.name), c.permission && h("div", { class: "muted small" }, `Needs ${c.permission}`), c.links.length ? h("div", { class: "muted small" }, `Opens ${c.links.join(", ")}`) : null)))))));
    }));
  },

  manifest({ url, scan }) {
    const name = scan.platform === "ios" ? "Info.plist" : "AndroidManifest.xml", box = panel(name, null, h("div", { class: "in muted" }, "Loading"));
    api(`${url}/manifest`).then((m) => box.replaceWith(h("div", { class: "stack" }, panel(m.name, h("div", { class: "row" }, h("span", { class: "muted small" }, m.source), copyButton(m.text)), code(m.text, "xml")),
      m.others.map((o) => { const el = h("details", { class: "panel fold" }, h("summary", null, h("h2", null, o.name))); el.addEventListener("toggle", () => el.childElementCount < 2 && el.append(code(o.text, "xml")), { once: true }); return el; }))))
      .catch((error) => box.lastChild.replaceWith(empty(`${name} cannot be shown`, error.message)));
    return box;
  },

  files({ url, scan, state }) { return fileViewer(url, state.file, scan.platform === "ios" ? "unpacked holds the app's own files, ipsw the class list of its program." : "jadx holds the decompiled Java source, apktool the resources and smali code."); },

  mobsf({ url, results, state, go }) {
    const phase = results.phases.find((p) => p.id === "mobsf");
    if (phase.status !== "SUCCESS") return panel("MobSF", pill(...PHASE[phase.status]), empty("This scan has no MobSF results", phase.reason || "",
      h("p", { class: "muted" }, "Start MobSF under Tools, wait until it says “Ready for scans”, then select Scan again here. You need no MobSF account and never have to sign in to it."),
      h("a", { class: "btn", href: "#/tools" }, "Go to Tools")));
    const box = h("div", { class: "stack" }, h("p", { class: "muted" }, "Loading"));
    api(`${url}/mobsf`).then((m) => {
      const score = Number(m.score), grade = !m.score && m.score !== 0 ? "" : score >= 70 ? "ok" : score >= 40 ? "warn" : "bad";
      const list = (title, items, row) => items.length ? panel(title, h("span", { class: "muted small" }, String(items.length)), h("div", { class: "scroll tall" }, h("table", null, h("tbody", null, items.map(row))))) : null;
      const fold = (title, count, body) => h("details", { class: "panel fold" }, h("summary", null, h("h2", null, title), count !== null && h("span", { class: "muted small" }, String(count))), body);
      const place = (p) => h("li", { class: "mono" }, p.file ? h("button", { class: "link", type: "button", onclick: () => { state.file.view = [p.file, parseInt(p.lines, 10) || undefined]; go("files"); } }, p.path) : p.path, p.lines && h("span", { class: "muted" }, `, line ${p.lines.split(",").slice(0, 12).join(", ")}`));
      const item = (r) => h("details", { class: "finding" }, h("summary", null, h("span", null, pill(...MOBSF[r.level])), h("span", { class: "title" }, r.title, (r.places.length > 0 || r.text) && h("span", { class: "place" }, r.places.map((p) => p.path).join(", ") || r.text))),
        h("div", { class: "more" }, r.text && h("p", { class: "lines" }, r.text), r.places.length > 0 && h("ul", { class: "said" }, r.places.map(place)), r.refs && h("p", { class: "muted small" }, r.refs), !r.text && !r.places.length && !r.refs && h("p", { class: "muted small" }, "MobSF gives no further details.")));
      const part = (s) => { const el = fold(s.title, s.total, h("div", null, s.rows.map(item))); el.open = s.rows.some((r) => ["high", "warning"].includes(r.level)); return el; };
      box.replaceChildren(...[
        ...m.notes.map((n) => h("p", { class: "notice warn" }, n)),
        h("div", { class: "two" },
          panel("Security score", h("span", { class: "muted small" }, `MobSF ${m.version.replace(/^v/, "")}`), h("div", { class: "in meter" }, h("b", null, m.score ?? "–"), h("div", null, grade && pill({ ok: "Good", warn: "Fair", bad: "Poor" }[grade], grade), h("div", { class: "muted small" }, "Out of 100, by MobSF's own rules")))),
          panel("MobSF's ratings", null, h("div", { class: "in row" }, Object.entries(MOBSF).map(([level, [name, kind]]) => pill(`${name} ${m.counts[level]}`, m.counts[level] ? kind : ""))),
            m.passed.length > 0 && h("ul", { class: "in passed small" }, m.passed.map((t) => h("li", null, t))))),
        h("p", { class: "muted small" }, "This is MobSF's own report, with MobSF's ratings. The Findings tab joins its results with those of the other tools."),
        ...m.sections.map(part),
        list("Possible secrets", m.secrets, (s) => h("tr", null, h("td", { class: "mono" }, s))),
        m.trackers.length ? list("Trackers", m.trackers, (t) => h("tr", null, h("td", null, t.name), h("td", { class: "muted" }, t.categories))) : null,
        list("Domains", m.domains, (d) => h("tr", null, h("td", { class: "mono" }, d.name), h("td", { class: "muted" }, [d.ip, d.country].filter(Boolean).join(", ")), h("td", { class: "tight" }, d.bad && pill("Known malicious", "bad")))),
        list("Addresses", m.urls, (u) => h("tr", null, h("td", { class: "mono" }, u.value), h("td", { class: "muted small" }, u.path))),
        list("Email addresses", m.emails, (u) => h("tr", null, h("td", { class: "mono" }, u.value), h("td", { class: "muted small" }, u.path))),
        ...[["Linked libraries", m.libraries], ["Packages in the app", m.packages]].map(([title, names]) => names.length ? fold(title, names.length, h("div", { class: "in chips" }, names.map((n) => h("code", null, n)))) : null),
        m.certificate && fold("Certificate details", null, h("div", { class: "in" }, h("pre", { class: "log" }, m.certificate))),
        m.log.length ? fold("MobSF's scan log", m.log.length, h("div", { class: "in" }, h("pre", { class: "log" }, m.log.map((e) => `${e.time}  ${e.text}`).join("\n")))) : null,
      ].filter(Boolean));
    }).catch((error) => box.replaceChildren(panel("MobSF", null, empty("MobSF's report cannot be read", error.message))));
    return box;
  },

  phases({ results }) {
    return panel("Phases", null, h("div", { class: "scroll" }, h("table", { class: "phasetable" }, h("thead", null, h("tr", null, ["Phase", "Result", "Time", "Findings", "Version", "Note"].map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", null, results.phases.map((p) => h("tr", null, h("td", null, p.name), h("td", { class: "tight" }, pill(...PHASE[p.status])), h("td", { class: "tight num" }, p.duration_s ? lasted(p.duration_s) : ""), h("td", { class: "tight num" }, p.status === "SUCCESS" ? String(p.findings_count) : ""),
        h("td", { class: "tight" }, p.version || "", p.outdated && [" ", pill("Outdated", "warn")]), h("td", { class: "muted small" }, p.reason || "", (p.attempts || []).length > 1 && h("details", null, h("summary", null, `${p.attempts.length} ways were tried`), h("ol", null, p.attempts.map((a) => h("li", null, a)))))))))));
  },

  reports({ url }) {
    const row = (kind, title, text) => h("tr", null, h("td", null, h("b", null, title), h("div", { class: "muted small" }, text)), h("td", { class: "tight" }, h("div", { class: "row one" }, kind === "html" && h("a", { class: "btn tiny", href: `${url}/report.html?view`, target: "_blank", rel: "noopener" }, "Open"), h("a", { class: "btn tiny", href: `${url}/${kind === "zip" ? "artifacts.zip" : `report.${kind}`}`, download: "" }, "Download"))));
    return panel("Reports", null, h("table", null, h("tbody", null, row("html", "HTML", "One file with filters, for reading and sharing"), row("md", "Markdown", "For wikis and tickets"), row("json", "JSON", "Everything, for scripts"), row("sarif", "SARIF", "For GitHub code scanning and similar"),
      row("zip", "Raw tool output", "Decompiled source and the tools' own results. Secrets in it are not hidden, so treat it as confidential"))));
  },
};

const by = (f) => f.tools || [f.tool];  // every tool that reported it
function finding(f, state) {
  const key = [f.tool, f.id, f.title, f.location].join("|");
  const refs = [f.owasp && `OWASP ${f.owasp}`, f.masvs, f.cwe, f.id].filter(Boolean).join(" · ");
  const el = h("details", { class: "finding", open: state.open.has(key) }, h("summary", null, h("span", null, pill(LABEL[f.severity], f.severity)),
    h("span", { class: "title" }, f.title, f.location && h("span", { class: "place" }, f.location)), h("span", { class: "tool muted small", title: by(f).join(", ") }, by(f).length > 2 ? `${by(f).length} tools` : by(f).join(", "))));
  const fill = () => {
    if (el.childElementCount > 1) return;
    const item = (name, value) => value && h("div", null, h("dt", null, name), h("dd", null, value));
    el.append(h("dl", { class: "more" }, (f.impact || f.description) && h("p", null, f.impact || f.description), item("Details", f.impact && f.description !== f.impact && f.description), item("Where", f.location && h("span", { class: "mono" }, f.location)), item("Evidence", f.evidence && h("pre", null, f.evidence)), item("Fix", f.recommendation), (f.sources || []).length > 1 && item("What each tool said", h("ul", { class: "said" }, f.sources.map((s) => h("li", null, h("b", null, s.tool), ` ${s.title}`, s.location && h("div", { class: "muted small mono" }, s.location))))),
      h("p", { class: "muted small" }, `Reported by ${by(f).join(", ")} · ${refs}`)));
  };
  if (el.open) fill();
  el.addEventListener("toggle", () => { if (el.open) { fill(); state.open.add(key); } else state.open.delete(key); });
  return el;
}

/* Values found in the app, by kind. Keys come first and say whose they are. */
const KEY_KINDS = ["api-key", "token", "private-key", "crypto-key", "credential-url"];
const PEOPLE = ["username", "email", "phone"];
const PLACES = ["domain", "url", "ip"];
const SURE = { certain: ["Certain", "ok"], likely: ["Likely", "low"], guess: ["Guess", ""] };
const ONE = { username: "Name", email: "Email address", phone: "Phone number", domain: "Domain", url: "URL", ip: "IP address", pin: "PIN code", password: "Password" };
function extracted(results) {
  const items = results.extracted || [];
  return { total: items.length, items };
}
function dataTab(results, state) {
  const { items } = extracted(results), names = new Map((results.categories || []).map((c) => [c.id, c.name]));
  if (!items.length) return panel("Extracted data", null, empty(results.complete ? "Nothing was found" : "Nothing found so far", "Passwords, keys, addresses, names and phone numbers in the app are listed here."));
  const box = h("div", { class: "stack" });
  const row = (x) => h("tr", null, h("td", null, h("div", { class: "hash" }, h("span", { class: "mono" }, x.value), !x.secret || !/redacted/.test(x.value) ? copyButton(x.value) : null),
    x.name && x.name !== x.provider && h("div", { class: "small" }, x.name), (x.locations || []).length ? h("div", { class: "muted small places", title: x.locations.join("\n") }, x.locations.slice(0, 2).join(", ") + (x.locations.length > 2 ? ` and ${x.locations.length - 2} more` : "")) : null),
    h("td", { class: "tight hide-small" }, x.confidence && SURE[x.confidence] && pill(...SURE[x.confidence])));
  const keyRow = (x) => h("tr", null, h("td", null, h("div", { class: "row" }, h("b", null, [(x.service || "").startsWith(x.provider) ? "" : x.provider, x.service && x.service !== "Unknown" ? x.service : ""].filter(Boolean).join(" ") || ONE[x.category] || "Unknown value"), pill(LABEL[x.severity], x.severity), x.confidence && SURE[x.confidence] && pill(...SURE[x.confidence])),
    x.name && h("div", { class: "small" }, "Stored as ", h("span", { class: "mono" }, x.name)), h("div", { class: "mono" }, x.value), x.why && h("div", { class: "muted small" }, x.why),
    (x.locations || []).length ? h("div", { class: "muted small places", title: x.locations.join("\n") }, `Found in ${x.locations.slice(0, 3).join(", ")}${x.locations.length > 3 ? ` and ${x.locations.length - 3} more` : ""}, by ${(x.tools || []).join(", ")}`) : null));
  const table = (list, draw) => h("div", { class: "scroll tall" }, h("table", null, h("tbody", null, list.slice(0, 1000).map(draw))));
  function draw() {
    const needle = (state.data || "").toLowerCase();
    const match = items.filter((x) => !needle || [x.value, x.name, x.provider, x.service, ...(x.locations || [])].some((v) => (v || "").toLowerCase().includes(needle)));
    const keys = match.filter((x) => KEY_KINDS.includes(x.category)), notable = match.filter((x) => x.interesting && !KEY_KINDS.includes(x.category));
    const section = (id) => { const list = match.filter((x) => x.category === id); return list.length ? panel(names.get(id) || id, h("span", { class: "muted small" }, String(list.length)), table(list, row)) : null; };
    const order = [...names.keys()].filter((id) => !KEY_KINDS.includes(id)), rest = order.filter((id) => !PEOPLE.includes(id) && !PLACES.includes(id) && id !== "other");
    box.replaceChildren(...[
      panel("Keys discovered", h("span", { class: "muted small" }, String(keys.length)), keys.length ? table(keys, keyRow) : empty("No keys or tokens")),
      notable.length && panel("Interesting findings", h("span", { class: "muted small" }, String(notable.length)), table(notable, keyRow)),
      ...rest.map(section), h("div", { class: "two" }, [...PLACES, ...PEOPLE].filter((id) => order.includes(id)).map(section).filter(Boolean)), section("other"),
    ].filter(Boolean));
  }
  draw();
  return h("div", { class: "stack tightstack" }, h("div", { class: "filters" }, h("input", { type: "search", id: "data-find", placeholder: "Filter by value, provider or file", "aria-label": "Filter extracted data", value: state.data || "", oninput: (e) => { state.data = e.target.value; draw(); } })), box);
}

/* -- code and files ------------------------------------------------------------------------------- */

const WORDS = /\b(abstract|boolean|break|byte|case|catch|char|class|const|continue|default|do|double|else|enum|extends|false|final|finally|float|for|function|if|implements|import|instanceof|int|interface|long|native|new|null|package|private|protected|public|return|short|static|super|switch|synchronized|this|throw|throws|transient|true|try|var|void|volatile|while)\b/;
const RULES = {
  xml: /(?<c><!--[\s\S]*?-->)|(?<k><\/?[\w.:-]+|\/?>|\?>|<\?xml)|(?<s>(?<==)(?:"[^"]*"|'[^']*'))|(?<a>[\w.:-]+(?==["']))/g,
  code: new RegExp(`(?<c>//[^\\n]*|/\\*[\\s\\S]*?\\*/)|(?<s>"(?:\\\\.|[^"\\\\\\n])*"|'(?:\\\\.|[^'\\\\\\n])*')|(?<k>${WORDS.source})|(?<a>@\\w+|\\b\\d[\\w.]*)`, "g"),
};
/* Numbered lines with light colouring. Text nodes only. */
function code(text, kind, focus) {
  const pre = h("pre", { class: "code", tabindex: "0" }), rows = [];
  let row = h("span", { class: "ln" });
  const put = (part, style) => part.split("\n").forEach((piece, i) => {
    if (i) { rows.push(row); row = h("span", { class: "ln" }); }
    if (piece) row.append(style ? h("span", { class: `t-${style}` }, piece) : piece);
  });
  text = text.replace(/\r\n?/g, "\n").replace(/\n$/, "");
  const rule = text.length < 400000 && RULES[kind];
  let at = 0;
  if (rule) for (const m of text.matchAll(rule)) {
    put(text.slice(at, m.index));
    put(m[0], Object.entries(m.groups).find(([, v]) => v !== undefined)[0]);
    at = m.index + m[0].length;
  }
  put(text.slice(at));
  rows.push(row);
  pre.append(...rows);
  if (focus && rows[focus - 1]) { rows[focus - 1].classList.add("hit"); setTimeout(() => rows[focus - 1].scrollIntoView({ block: "center" })); }
  return pre;
}

function fileViewer(url, state, hint) {
  const side = h("div", { class: "side" }), view = h("div", { class: "view" });
  const say = (title, text) => view.replaceChildren(empty(title, text));
  async function read(path, line) {
    state.view = [path, line];
    side.querySelectorAll("[aria-current]").forEach((b) => b.removeAttribute("aria-current"));
    [...side.querySelectorAll("button")].find((b) => b.dataset.path === path && (!b.dataset.line || +b.dataset.line === line))?.setAttribute("aria-current", "true");
    try {
      const file = await api(`${url}/files?read&path=${encodeURIComponent(path)}`);
      const kind = /\.(xml|html?|plist|storyboard)$/i.test(path) || /^\s*<(\?xml|!DOCTYPE plist)/.test(file.text) ? "xml" : /\.(java|kt|js|json|c|cpp|h|m|smali|swift|gradle)$/i.test(path) ? "code" : "";
      view.replaceChildren(h("header", null, h("span", { class: "mono" }, path), h("span", { class: "row" }, h("span", { class: "muted small" }, file.cut ? `First part of ${size(file.size)}` : size(file.size)), copyButton(file.text))), code(file.text, kind, line));
    } catch (error) { say(path.split("/").pop(), error.message); }
  }
  async function open(path, button) {
    const inner = button.nextElementSibling;
    if (inner) { inner.hidden = !inner.hidden; button.setAttribute("aria-expanded", String(!inner.hidden)); return; }
    button.setAttribute("aria-expanded", "true");
    button.after(await tree(path));
  }
  async function tree(path) {
    const { entries, cut } = await api(`${url}/files?path=${encodeURIComponent(path)}`);
    return h("ul", null, entries.map((e) => {
      const full = path ? `${path}/${e.name}` : e.name;
      return h("li", null, h("button", { class: e.folder ? "folder" : "file", "data-path": full, "aria-expanded": e.folder ? "false" : null, title: e.folder ? full : `${full}, ${size(e.size)}`,
        onclick: (event) => (e.folder ? open(full, event.currentTarget).catch((error) => toast(error.message, true)) : read(full)) }, e.name));
    }), cut && h("li", { class: "muted small" }, "Only the first 5,000 entries are shown."));
  }
  const all = () => tree("").then((t) => side.replaceChildren(t.childElementCount ? t : empty("No files yet", "Unpacked and decompiled files appear here after a scan."))).catch(() => side.replaceChildren(empty("No files yet", "")));
  const search = h("input", { type: "search", placeholder: "Search names and contents", "aria-label": "Search files" });
  const form = h("form", { class: "row", onsubmit: async (event) => {
    event.preventDefault();
    if (!search.value.trim()) { all(); return; }
    side.replaceChildren(empty("Searching", ""));
    try {
      const { hits, cut } = await api(`${url}/files?find=${encodeURIComponent(search.value.trim())}`);
      side.replaceChildren(hits.length ? h("ul", null, hits.map((x) => h("li", null, h("button", { class: "file hitrow", "data-path": x.path, "data-line": x.line, title: x.path, onclick: () => read(x.path, x.line) }, h("b", null, x.path.split("/").pop() + (x.line ? `:${x.line}` : "")), x.text && h("small", null, x.text)))), cut && h("li", { class: "muted small" }, "There are more matches. Search for something longer."))
        : empty("No matches", ""));
    } catch (error) { side.replaceChildren(empty(error.message, "")); }
  } }, search, h("button", { class: "btn" }, "Search"));
  search.addEventListener("search", () => { if (!search.value) all(); });
  if (state.view) read(...state.view); else say("Choose a file", hint);
  all();
  return h("section", { class: "panel viewer" }, h("header", null, form), h("div", { class: "split" }, side, view));
}

/* -- tools ---------------------------------------------------------------------------------------- */

async function toolsPage(_id, _tab, alive) {
  let data = await api("/api/components"), mobsf = null;
  if (!alive()) return;
  const body = h("div", { class: "stack" }), note = h("p", { class: "muted" }), command = h("div"), server = h("div");
  const again = h("button", { class: "btn", onclick: act(async () => { await api("/api/components/check", {}); await load(); clearTimeout(timer); poll(load, 1000); }) }, "Check for updates");
  frame("tools", "Tools", h("div", { class: "row apart" }, h("div", null, h("h1", null, "Tools"), note), again), command, server, body);
  let last = "", lastServer = "";
  const run = (path) => act(async () => { await api(path, {}); await load(); clearTimeout(timer); poll(load, 1000); });

  function draw() {
    const busy = data.command?.running;
    note.textContent = data.checking ? "Comparing with the latest releases" : !data.online ? "Update checks are turned off for this server." : data.checked_at ? `Compared with the latest releases ${when(data.checked_at)}.` : "Not compared with the latest releases yet.";
    again.disabled = data.checking || !data.online;
    outdated = data.components.filter((c) => c.outdated).length;
    const badge = document.getElementById("updates");
    if (badge) { badge.textContent = outdated; badge.hidden = !outdated; }
    const c = data.command;
    if (c && (c.running || !command.dataset.closed)) {
      const log = h("pre", { class: "log" }, c.output || "Working");
      command.replaceChildren(panel(c.title, h("div", { class: "row" }, c.running ? pill("In progress", "live") : pill(c.ok ? "Finished" : "Failed", c.ok ? "ok" : "bad"), !c.running && h("button", { class: "btn tiny", onclick: () => { command.dataset.closed = "1"; command.replaceChildren(); } }, "Close")), h("div", { class: "in" }, log)));
      if (c.running) delete command.dataset.closed;
      log.scrollTop = log.scrollHeight;
    }
    const state = (t) => t.outdated ? pill("Update available", "warn") : t.present ? (t.outdated === false ? pill("Up to date", "ok") : pill("Installed")) : pill("Not installed");
    const row = (t) => h("tr", null, h("td", null, t.url ? h("a", { href: t.url, target: "_blank", rel: "noreferrer" }, t.name) : t.name, h("div", { class: "muted small" }, t.summary), !t.recipe && (!t.present || t.outdated) && t.hint && h("div", { class: "small" }, t.commercial ? t.hint : ["On the server: ", h("code", null, t.hint)])),
      h("td", { class: "tight num" }, t.installed || (t.present ? "Unknown" : "–")), h("td", { class: "tight num hide-small" }, t.latest || "–"), h("td", { class: "tight" }, state(t)),
      h("td", { class: "tight" }, t.recipe && (!t.present || t.outdated) ? h("button", { class: `btn tiny${t.outdated ? " primary" : ""}`, disabled: busy, onclick: run(`/api/components/${t.recipe}/install`) }, t.present ? "Update" : "Install") : null));
    const table = (list) => h("div", { class: "scroll" }, h("table", { class: "tools" }, h("thead", null, h("tr", null, h("th", null, "Tool"), h("th", { class: "tight" }, "Installed"), h("th", { class: "tight hide-small" }, "Latest"), h("th", null), h("th", null))), h("tbody", null, list.map(row))));
    const key = JSON.stringify([data.components, busy]);
    if (key === last) return;
    last = key;
    body.replaceChildren(...[["argus", "Argus", ""], ...TIERS].map(([tier, title]) => {
      const list = data.components.filter((t) => t.tier === tier);
      return list.length ? panel(title, null, table(list)) : null;
    }).filter(Boolean));
  }
  async function checkServer() {
    mobsf = await api("/api/mobsf");
    const key = JSON.stringify([mobsf.ready, mobsf.ours, mobsf.reason, data.command?.running]);
    if (!alive() || key === lastServer) return;
    lastServer = key;
    const starting = !mobsf.ready && data.command?.running && data.command.title === "Starting MobSF";
    server.replaceChildren(panel("MobSF server", starting ? pill("Starting", "live") : pill(mobsf.ready ? "Ready for scans" : "Not running", mobsf.ready ? "ok" : ""), h("div", { class: "in row apart" },
      h("div", null, h("div", null, mobsf.ready ? "Every new scan includes MobSF. Its results are in the MobSF tab of the app; you never have to sign in to MobSF." : starting ? "Wait until this says “Ready for scans”. Then start or repeat a scan." : mobsf.docker ? "Start it once, and scans include MobSF from then on. The first start downloads about 800 MB." : "MobSF runs in Docker, which is not usable here. Install Docker on the server, or connect your own MobSF under Settings."), !mobsf.ready && !starting && mobsf.reason && h("div", { class: "muted small" }, mobsf.reason)),
      mobsf.docker && h("button", { class: `btn${mobsf.ours ? "" : " primary"}`, disabled: data.command?.running, onclick: run(`/api/mobsf/${mobsf.ours ? "stop" : "start"}`) }, mobsf.ours ? "Stop MobSF" : "Start MobSF"))));
  }
  async function load() {
    data = await api("/api/components");
    if (!alive()) return 0;
    draw();
    checkServer().catch(() => {});
    return data.command?.running || data.checking ? 1500 : 20000;
  }
  if (data.command && !data.command.running) command.dataset.closed = "1";
  draw();
  checkServer().catch(() => {});
  poll(load, data.command?.running || data.checking ? 1500 : 20000);
}

/* -- settings and help ---------------------------------------------------------------------------- */

const KEYS = {
  mobsf: ["MobSF", "Filled in by itself when Argus starts MobSF"], virustotal: ["VirusTotal", "virustotal.com, under your profile, API key"],
  koodous: ["Koodous", "koodous.com, under your profile"], pithus: ["Pithus", "beta.pithus.org, under your profile"], appsweep: ["AppSweep", "appsweep.guardsquare.com, project settings"],
};

async function settingsPage(_id, _tab, alive) {
  const data = await api("/api/settings");
  if (!alive()) return;
  const address = h("input", { type: "url", value: data.mobsf_url }), sdk = h("input", { type: "number", min: 1, max: 100, value: String(data.min_sdk) });
  const old = h("input", { type: "password", autocomplete: "current-password", required: true }), fresh = h("input", { type: "password", autocomplete: "new-password", minlength: 10, required: true });
  const updates = h("select", null, [["ask", "Tell me, I decide"], ["auto", "Install them by itself"], ["never", "Never look"]].map(([v, t]) => h("option", { value: v, selected: data.updates === v }, t)));
  const save = async (body) => { await api("/api/settings", body); toast("Saved"); await route(); };
  frame("settings", "Settings", h("h1", null, "Settings"),
    panel("API keys", null, h("table", null, h("tbody", null, data.keys.map((k) => {
      const input = h("input", { type: "password", autocomplete: "off", placeholder: k.set ? "Saved. Type to replace" : "Not set", "aria-label": `${KEYS[k.id][0]} API key`, disabled: k.from_environment });
      return h("tr", null, h("td", null, h("b", null, KEYS[k.id][0]), h("div", { class: "muted small" }, k.from_environment ? "Set in the server's environment" : KEYS[k.id][1])),
        h("td", null, h("form", { class: "row keyform", onsubmit: async (e) => { e.preventDefault(); if (!input.value.trim()) return; try { await save({ keys: { [k.id]: input.value } }); } catch (error) { toast(error.message, true); } } }, input, h("button", { class: "btn", disabled: k.from_environment }, "Save"),
          k.set && !k.from_environment && h("button", { class: "btn quiet danger", type: "button", onclick: act(() => save({ keys: { [k.id]: "" } })) }, "Remove"))));
    }))), h("p", { class: "in muted small" }, "Keys are stored on the server and shared with the command line. They are used only in scans that allow outside services; MobSF on this server is the exception.")),
    h("div", { class: "two" },
      panel("Scans and updates", null, h("form", { class: "in stack", onsubmit: async (e) => { e.preventDefault(); try { await save({ mobsf_url: address.value, min_sdk: Number(sdk.value), updates: updates.value }); } catch (error) { toast(error.message, true); } } },
        h("label", { class: "field" }, h("span", null, "MobSF address"), address), h("label", { class: "field" }, h("span", null, "Lowest acceptable Android API level"), sdk, h("small", { class: "muted" }, "Apps that install on older versions get a finding.")), h("label", { class: "field" }, h("span", null, "New versions of the tools"), updates), h("div", null, h("button", { class: "btn primary" }, "Save")))),
      panel("Password", null, h("form", { class: "in stack", onsubmit: async (e) => { e.preventDefault(); try { await api("/api/password", { current: old.value, new: fresh.value }); e.target.reset(); toast("Password changed. Other browsers are signed out."); } catch (error) { toast(error.message, true); } } },
        h("label", { class: "field" }, h("span", null, "Current password"), old), h("label", { class: "field" }, h("span", null, "New password"), fresh, h("small", { class: "muted" }, "At least 10 characters")), h("div", null, h("button", { class: "btn primary" }, "Change password"))))),
    panel("This server", null, lines([["Version", data.version], ["Uploads and results", h("code", null, data.data_folder)], ["Settings file", h("code", null, data.settings_file)]])));
}

async function helpPage(section) {
  const text = document.getElementById("help").content.cloneNode(true);
  frame("help", "Help", h("h1", null, "How to use Argus"), h("div", { class: "help" }, text));
  document.getElementById(`help-${section}`)?.scrollIntoView();
}

/* -- start ---------------------------------------------------------------------------------------- */

async function begin() {
  const session = await api("/api/session");
  if (!session.signed_in) { signIn(); return; }
  version = session.version;
  await route();
  countUpdates();
}
theme();
addEventListener("hashchange", () => { if (version) route(); });
document.addEventListener("dragover", (e) => e.preventDefault());
document.addEventListener("drop", (e) => e.preventDefault());
begin().catch((error) => root.replaceChildren(h("div", { class: "gate" }, h("p", null, error.message))));
