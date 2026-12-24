// raccoon web UI. Talks only to this server. Every value from the server
// is put on the page as text (textContent), never as HTML.
"use strict";

// --------------------------------------------------------------- token ---

// The token arrives in the URL fragment, which is never sent to a server.
// Keep it for this tab only and take it out of the address bar.
const token = (() => {
  const fromHash = new URLSearchParams(location.hash.slice(1)).get("token");
  if (fromHash) {
    try { sessionStorage.setItem("raccoon-token", fromHash); } catch (_) { /* private mode */ }
    history.replaceState(null, "", location.pathname);
    return fromHash;
  }
  try { return sessionStorage.getItem("raccoon-token"); } catch (_) { return null; }
})();

// A link pasted into this tab only changes the fragment; start over with it.
addEventListener("hashchange", () => location.reload());

let serverGone = false;
let activeOperation = null;
let operationPending = false;
let operationPoll = 0;
let deliveredOperation = null;
let dismissedOperation = null;
let hostPlatform = "";

/// Calls the API. When the server cannot be reached (it stops after a
/// while without use, or on Ctrl-C) the page says so and stays put.
async function api(method, path, body) {
  const init = { method, headers: { Authorization: `Bearer ${token}` } };
  if (body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  // One retry for reads: a connection can be refused briefly while the
  // server is busy, which is not the same as the server having stopped.
  // Changes are never re-sent; the first try may have been applied.
  const attempts = method === "GET" ? 2 : 1;
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    try {
      const response = await fetch(path, init);
      const data = await response.json().catch(() => ({}));
      return { status: response.status, data };
    } catch (_) {
      if (attempt + 1 < attempts) await new Promise((resolve) => setTimeout(resolve, 2000));
    }
  }
  showGone();
  return { status: 0, data: {} };
}

function showGone() {
  if (serverGone) return;
  serverGone = true;
  alertText("raccoon web has stopped (it stops after a while without use, or on Ctrl-C). Run `raccoon web` again for a new link.");
  status("");
  for (const control of document.querySelectorAll("main button, main input, nav button")) control.disabled = true;
}

// ------------------------------------------------------------- helpers ---

const $ = (id) => document.getElementById(id);

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}

function bytes(n) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let value = n;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1; }
  return unit === 0 ? `${value} B` : `${value.toFixed(1)} ${units[unit]}`;
}

const actionLabel = value => ({auto:"Allowed by policy",ask:"Review required",never:"Keep",mixed:"Mixed choices"})[value] || value;
const riskLabel = value => ({regenerable:"Can be recreated",redownloadable:"Can be downloaded again",review:"Your files",protected:"Managed data"})[value] || value;

const plural = (n, word, many) => `${n} ${n === 1 ? word : (many || `${word}s`)}`;

let home = "";

/// A path for people: `~/...` under home, with control and bidirectional
/// characters (which can make a name read as something else) shown as the replacement character.
function display(path) {
  let shown = path;
  if (home && (path === home || path.startsWith(`${home}/`))) shown = `~${path.slice(home.length)}`;
  return shown.replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "\ufffd");
}

function status(text) { $("status").textContent = text; }

function alertText(text) {
  $("alert").textContent = text;
  $("alert").hidden = !text;
}

function showError(data, fallback) {
  if (serverGone) return;
  alertText(`${(data && data.error) || fallback}`);
}

/// Clears the alert and the "not done" lists when the user does
/// something new.
function clearAlert() {
  if (serverGone) return;
  alertText("");
  for (const box of document.querySelectorAll("[id^=problems-]")) box.hidden = true;
}

/// Asks with the confirm dialog; resolves true only for the OK button.
/// `destructive` styles the OK button as dangerous; Cancel has the focus.
function confirmDialog(title, body, okLabel, destructive = true) {
  const dialog = $("confirm");
  $("confirm-title").textContent = title;
  $("confirm-body").replaceChildren(...body);
  $("confirm-ok").textContent = okLabel;
  $("confirm-ok").classList.toggle("danger", destructive);
  return new Promise((resolve) => {
    dialog.addEventListener("close", () => resolve(dialog.returnValue === "ok"), { once: true });
    dialog.returnValue = "cancel";
    dialog.showModal();
  });
}

/// Lists what was not done and why, under the toolbar of `view`.
function showProblems(view, rows) {
  const box = $(`problems-${view}`);
  box.replaceChildren();
  box.hidden = rows.length === 0;
  if (!rows.length) return;
  box.append(el("p", `Not done (${rows.length}):`, "strong"));
  const list = el("ul");
  for (const [path, reason] of rows) list.append(el("li", `${display(path)}: ${reason}`));
  box.append(list);
}

/// The reason an apply result was not removed, or null if it was.
function problem(outcome) {
  switch (outcome.status) {
    case "deleted": case "trashed": case "restored": return null;
    case "needs_approval": return `needs approval: ${outcome.reason}`;
    case "refused": return `refused: ${outcome.reason}`;
    case "changed_since_plan": return `changed since the scan: ${outcome.detail}`;
    case "failed": return `failed: ${outcome.error}`;
    default: return outcome.status.replace(/_/g, " ");
  }
}

function outcome(report) {
  const counts = report.counts || {};
  const parts = Object.entries(counts).map(([k, v]) => `${k.replace(/_/g, " ")} ${v}`);
  const space = report.space || {};
  let observed = "";
  if (space.available_before !== null && space.available_before !== undefined && space.available_after !== null && space.available_after !== undefined) {
    const change=space.available_after-space.available_before;
    observed=` Observed home-volume available-space change: ${change>=0?"+":"\u2212"}${bytes(Math.abs(change))}; other activity and snapshots can affect this.`;
  }
  return `Deleted ${bytes(space.deleted_bytes || 0)}; moved ${bytes(space.trashed_bytes || 0)} to Trash (still uses space)${parts.length ? ` (${parts.join(", ")})` : ""}.${observed}`;
}

// --------------------------------------------------------------- views ---

function show(view) {
  for (const tab of document.querySelectorAll(".tab")) {
    if (tab.dataset.view === view) tab.setAttribute("aria-current", "page");
    else tab.removeAttribute("aria-current");
  }
  for (const section of document.querySelectorAll(".view")) {
    section.hidden = section.id !== `view-${view}`;
  }
  clearAlert();
  if (view === "home") loadDashboard();
  if (view === "settings") loadInsights(true);
  if (view === "explore") loadExplore(explorePath);
  if (view === "pending") loadPending();
  if (view === "history") loadHistory();
}

// --------------------------------------------------------------- clean ---

let categoryFocus = null;
let scan = null;          // the scan document
let modes = {};           // item id -> "delete" | "trash"
let advice = {};          // item id -> suggest row
let aiBackend = "";
let aiExperimental = false;
let lastOutcome = "";     // the last removal's result
const selected = new Set();
let focusedId = null;      // an item or group id
const expanded = new Set(); // group ids whose items are listed

async function startScan() {
  if (!$("scope-form").reportValidity()) return;
  clearAlert();
  const { status: code, data } = await api("POST", "/api/scan/start", {roots: scanRoots()});
  if (code !== 202) return showError(data, "could not start a scan");
  // Already running (another tab, or a reload): follow that one.
  pollScan();
}

async function pollScan() {
  const { status: code, data } = await api("GET", "/api/status");
  if (code !== 200) return;
  home = data.home || home;
  $("cancel-scan").hidden = !data.scanning;
  $("scan").disabled = Boolean(data.scanning);
  $("home-scan").disabled = Boolean(data.scanning);
  if (data.scanning) {
    const p = data.progress || {};
    status(`Scanning\u2026 ${plural(p.files || 0, "file")}, ${bytes(p.bytes || 0)}. Cancel keeps the previous results.`);
    setTimeout(pollScan, 500);
    return;
  }
  await loadScan();
}

let scanRequest = 0;
async function loadScan() {
  const request = ++scanRequest;
  const filter = $("clean-filter").value || "";
  const { status: code, data } = await api("GET", `/api/scan?filter=${encodeURIComponent(filter)}`);
  if (request !== scanRequest) return;
  if (code !== 200) return showError(data, "could not load the scan");
  scan = data.scan;
  modes = data.remove_modes || {};
  const ids = new Set(scan ? scan.items.flatMap((d) => d.item.group ? [d.item.id, d.item.group.id] : [d.item.id]) : []);
  for (const id of [...selected]) if (!ids.has(id)) selected.delete(id);
  if (focusedId && !ids.has(focusedId)) focusedId = null;
  renderClean();
  renderCoverage();
  loadDashboard();
  if (reviewActive) await refreshReview();
  if (!scan) return status("No scan yet.");
  // A removal's result stays visible over the rescan that follows it.
  status(lastOutcome ? `${lastOutcome} Scanned again.` : `Scanned in ${(scan.elapsed_ms / 1000).toFixed(1)} s.`);
  lastOutcome = "";
}

/// Folds the scan's items into rows: lone items, and groups of items of
/// one rule in one project (`item.group`), largest total first.
function cleanRows(items) {
  const rows = [];
  const at = new Map();
  for (const d of items) {
    const g = d.item.group;
    if (!g) { rows.push({ item: d }); continue; }
    if (!at.has(g.id)) {
      at.set(g.id, rows.length);
      rows.push({ group: g, members: [] });
    }
    rows[at.get(g.id)].members.push(d);
  }
  const size = (r) => r.item ? r.item.item.bytes : r.members.reduce((sum, d) => sum + d.item.bytes, 0);
  return rows.sort((a, b) => size(b) - size(a));
}

/// Re-renders the list and puts keyboard focus back on the control the
/// user just used (`what` is a selector inside the row with `id`).
function rerenderKeeping(id, what) {
  renderClean();
  const row = [...$("items").tBodies[0].rows].find((r) => r.dataset.id === id);
  const control = row && row.querySelector(what);
  if (control) control.focus();
}

function baseName(path) {
  const parts = display(path).split("/");
  return parts[parts.length - 1];
}

function age(mtime) {
  const days = Math.max(0, Math.floor((Date.now() / 1000 - mtime) / 86400));
  return days === 0 ? "changed today" : `changed ${plural(days, "day")} ago`;
}

function renderClean() {
  const tbody = $("items").tBodies[0];
  tbody.replaceChildren();
  const items = scan ? scan.items.filter(d => !categoryFocus || d.item.category === categoryFocus) : [];
  $("empty-clean").hidden = items.length > 0;
  $("empty-clean").textContent = scan ? "Nothing to clean." : "Press Scan to look for reclaimable space.";
  const focusRow = (row, show) => {
    for (const r of tbody.rows) {
      if (r === row) r.setAttribute("aria-current", "true"); else r.removeAttribute("aria-current");
    }
    show();
  };
  // Enter shows the details from the row or its checkbox; Space on the
  // row does too, while on the checkbox it keeps toggling it.
  const focusable = (row, focus) => {
    row.tabIndex = 0;
    row.addEventListener("click", (event) => { if (event.target === row || event.target.tagName === "TD") focus(); });
    row.addEventListener("keydown", (event) => {
      // Buttons inside the row (a group's disclosure) handle their own keys.
      if (event.target.closest("button")) return;
      if (event.key === "Enter" || (event.key === " " && event.target === row)) {
        event.preventDefault();
        focus();
      }
    });
  };
  const itemRow = (d, member) => {
    const row = el("tr");
    row.dataset.id = d.item.id;
    if (member) row.className = "member";
    if (d.item.id === focusedId) row.setAttribute("aria-current", "true");
    const box = el("input");
    box.type = "checkbox";
    box.checked = selected.has(d.item.id);
    box.disabled = d.action === "never";
    box.setAttribute("aria-label", `Select ${display(d.item.path)}`);
    box.addEventListener("change", () => {
      if (box.checked) selected.add(d.item.id); else selected.delete(d.item.id);
      rerenderKeeping(d.item.id, "input");
    });
    const pick = el("td");
    pick.append(box);
    const ai = advice[d.item.id];
    const pathCell=el("td",display(d.item.path),"path");
    pathCell.append(el("span",`${bytes(d.item.bytes)} \u00b7 ${d.item.category.replaceAll("-"," ")} \u00b7 ${riskLabel(d.item.risk)} \u00b7 ${actionLabel(d.action)}${ai?` \u00b7 AI: ${ai.verdict || "no answer"}`:""}`,"mobile-summary"));
    row.append(
      pick,
      pathCell,
      el("td", d.item.category.replaceAll("-", " ")),
      el("td", bytes(d.item.bytes), "num"),
      el("td", riskLabel(d.item.risk), `risk risk-${d.item.risk}`),
      el("td", actionLabel(d.action), `action action-${d.action}`),
      el("td", ai ? (ai.verdict || "no answer") : "", ai && ai.verdict ? `ai ai-${ai.verdict}` : "ai"),
    );
    focusable(row, () => {
      focusedId = d.item.id;
      focusRow(row, () => renderDetails(d));
    });
    return row;
  };
  const groupRow = (r) => {
    const { group, members } = r;
    const row = el("tr");
    row.dataset.id = group.id;
    row.className = "group";
    if (group.id === focusedId) row.setAttribute("aria-current", "true");
    const open = expanded.has(group.id);
    const ids = members.filter((d) => d.action !== "never").map((d) => d.item.id);
    const picked = ids.filter((id) => selected.has(id)).length;
    const folder = baseName(members[0].item.path);
    const name = `${folder} \u00d7${members.length} in ${display(group.root)}`;
    const spoken = `${plural(members.length, `${folder} folder`)} in ${display(group.root)}`;
    const box = el("input");
    box.type = "checkbox";
    box.checked = ids.length > 0 && picked === ids.length;
    box.indeterminate = picked > 0 && picked < ids.length;
    box.disabled = ids.length === 0;
    box.setAttribute("aria-label", `Select all ${spoken}`);
    box.addEventListener("change", () => {
      // A partly chosen group becomes fully chosen, like the TUI.
      const all = picked < ids.length;
      for (const id of ids) if (all) selected.add(id); else selected.delete(id);
      rerenderKeeping(group.id, "input");
    });
    const pick = el("td");
    pick.append(box);
    const toggle = el("button", "", "link disclosure");
    const arrow = el("span", open ? "\u25be " : "\u25b8 ");
    arrow.setAttribute("aria-hidden", "true");
    toggle.append(arrow, name);
    toggle.setAttribute("aria-label", spoken);
    toggle.setAttribute("aria-expanded", String(open));
    toggle.addEventListener("click", () => {
      if (open) expanded.delete(group.id); else expanded.add(group.id);
      focusedId = group.id;
      rerenderKeeping(group.id, "button");
    });
    const path = el("td", "", "path");
    path.append(toggle);
    const actions = [...new Set(members.map((d) => d.action))];
    const action = actions.length === 1 ? actions[0] : "mixed";
    row.append(
      pick,
      path,
      el("td", members[0].item.category.replaceAll("-", " ")),
      el("td", bytes(members.reduce((sum, d) => sum + d.item.bytes, 0)), "num"),
      el("td", riskLabel(members[0].item.risk), `risk risk-${members[0].item.risk}`),
      el("td", actionLabel(action), `action action-${action}`),
      el("td", "", "ai"),
    );
    focusable(row, () => {
      focusedId = group.id;
      focusRow(row, () => renderGroupDetails(r));
    });
    return row;
  };
  const rows = cleanRows(items);
  for (const r of rows) {
    if (r.item) { tbody.append(itemRow(r.item, false)); continue; }
    tbody.append(groupRow(r));
    if (expanded.has(r.group.id)) for (const d of r.members) tbody.append(itemRow(d, true));
  }
  const focusedGroup = rows.find((r) => r.group && r.group.id === focusedId);
  const focused = items.find((d) => d.item.id === focusedId);
  if (focusedGroup) renderGroupDetails(focusedGroup);
  else if (focused) renderDetails(focused);
  else $("details").replaceChildren(el("p", "Select a row (click, or Tab and Enter) to see why raccoon decided what it did.", "muted"));
  const docker = scan && scan.docker;
  $("docker").hidden = !(docker && docker.status === "ok" && docker.reclaimable_bytes > 0);
  if (!$("docker").hidden) {
    $("docker").textContent = `Docker: up to ${bytes(docker.reclaimable_bytes)} can be freed with \`${docker.command}\` (stopped containers, unused networks, dangling images, build cache; volumes are kept). raccoon only read Docker's usage; running it is up to you.`;
  }
  updateTotals();
}

function renderGroupDetails({ group, members }) {
  const counts = {};
  for (const d of members) counts[d.action] = (counts[d.action] || 0) + 1;
  const actions = Object.keys(counts).length === 1
    ? `${members[0].action} \u00b7 all ${members.length}`
    : ["auto", "ask", "never"].filter((a) => counts[a]).map((a) => `${a} ${counts[a]}`).join(" \u00b7 ");
  const files = members.reduce((sum, d) => sum + d.item.files, 0);
  const newest = Math.max(...members.map((d) => d.item.newest_mtime));
  const size = members.reduce((sum, d) => sum + d.item.bytes, 0);
  $("details").replaceChildren(
    el("p", `${display(group.root)}/\u2026/${baseName(members[0].item.path)} (${plural(members.length, "item")})`, "path strong"),
    el("p", `Action: ${actions}`),
    el("p", `${bytes(size)} \u00b7 ${plural(files, "file")} \u00b7 newest ${age(newest)}`),
    el("p", `Risk: ${members[0].item.risk} \u00b7 rule ${members[0].item.rule_id}`),
    el("p", "Each item is checked and removed on its own. The checkbox selects every item the policy allows; the name lists them.", "muted"),
  );
}

function renderDetails(d) {
  const ai = advice[d.item.id];
  const removal = d.action === "never" ? "kept" : (modes[d.item.id] === "delete" ? "would be deleted permanently" : "would be moved to Trash");
  const lines = [
    el("p", display(d.item.path), "path strong"),
    el("p", `${actionLabel(d.action)} \u00b7 ${d.reason}`),
    el("p", `${bytes(d.item.bytes)} \u00b7 ${plural(d.item.files, "file")} \u00b7 ${age(d.item.newest_mtime)} \u00b7 ${removal}`),
    el("p", `Risk: ${d.item.risk} \u00b7 rule ${d.item.rule_id}`),
  ];
  if (d.item.git) {
    const git = d.item.git.state === "tracked" ? "contains tracked files"
      : d.item.git.state === "unknown" ? `unknown (${d.item.git.reason})` : "nothing tracked";
    lines.push(el("p", `Git: ${git}`));
  }
  if (ai) {
    lines.push(el("p", `AI (${aiBackend}${aiExperimental ? ", experimental" : ""}): ${ai.verdict || "no answer"}${ai.reason ? ` \u2014 ${ai.reason}` : ""}. Advice only; it does not change the action.`));
  }
  $("details").replaceChildren(...lines);
  const actions = el("div", "", "toolbar");
  if (d.item.category && ["videos", "images", "audio", "documents"].includes(d.item.category)) actions.append(actionButton("Preview locally", () => openDesktop(d, true)));
  actions.append(actionButton(d.action === "never" ? "Manage in file manager" : "Show in file manager", () => openDesktop(d, false)));
  $("details").append(actions);
  if (d.action !== "never") {
    for (const [label, kind] of [["Keep", "keep"], ["Snooze 30 days", "snooze"], ["Ignore this folder", "ignore"]]) actions.append(actionButton(label, () => savePreference(d, kind)));
  }
}

function chosen() {
  return scan ? scan.items.filter((d) => selected.has(d.item.id)) : [];
}

function updateTotals() {
  const picks = chosen();
  const size = picks.reduce((sum, d) => sum + d.item.bytes, 0);
  $("totals").textContent = scan
    ? `About ${bytes(scan.totals.bytes)} in ${plural(scan.items.length, "item")} \u00b7 selected ${bytes(size)} (${picks.length})`
    : "";
  $("remove").disabled = serverGone || operationBusy() || picks.length === 0;
  $("archive").disabled = serverGone || operationBusy() || picks.length === 0;
  $("remove").textContent = picks.length ? `Remove ${plural(picks.length, "item")} (${bytes(size)})` : "Remove selected";
  const note=$("category-note");note.hidden=!categoryFocus;
  if(categoryFocus)note.replaceChildren(el("span",`Showing ${categoryFocus.replaceAll("-"," ")}. `),actionButton("Show all categories",()=>{categoryFocus=null;renderClean();}));
}

/// The confirm dialog body: items grouped by how they will be removed.
function removalBody(entries) {
  const body = [];
  for (const [mode, heading] of [["delete", "Delete permanently (cannot be restored)"], ["trash", "Move to Trash (put back from History)"]]) {
    const group = entries.filter((e) => e.mode === mode);
    if (!group.length) continue;
    const size = group.reduce((sum, e) => sum + e.bytes, 0);
    body.push(el("h3", `${heading}: ${plural(group.length, "item")}, ${bytes(size)}`));
    const list = el("ul");
    for (const e of group) list.append(el("li", `${bytes(e.bytes)}  ${display(e.path)}${e.note ? `  (${e.note})` : ""}`));
    body.push(list);
  }
  return body;
}

async function removeSelected() {
  const picks = chosen();
  if (!picks.length) return;
  const size = picks.reduce((sum, d) => sum + d.item.bytes, 0);
  const body = removalBody(picks.map((d) => ({ mode: modes[d.item.id], bytes: d.item.bytes, path: d.item.path })));
  body.push(el("p", "Each item is checked again before it is removed; anything that changed since the scan is left alone.", "muted"));
  const ok = await confirmDialog(`Remove ${plural(picks.length, "item")}, ${bytes(size)}?`, body, `Remove ${plural(picks.length, "item")}`);
  if (!ok) return status("Cancelled; nothing was removed.");
  clearAlert();
  status("Removing\u2026");
  const { status: code, data } = await api("POST", "/api/remove", { ids: picks.map((d) => d.item.id) });
  if (code !== 200) return showError(data, "removal failed");
  selected.clear();
  showProblems("clean", data.results.filter((r) => problem(r.outcome)).map((r) => [r.path, problem(r.outcome)]));
  lastOutcome = outcome(data);
  offerUndo(data);
  status(lastOutcome);
  startScan();
}

async function askAi(consent) {
  if (!scan) return status("Scan first.");
  clearAlert();
  status("Asking the AI\u2026");
  const { status: code, data } = await api("POST", "/api/suggest", { consent: Boolean(consent) });
  if (code === 409 && data.needs_consent) {
    const c = data.needs_consent;
    status("");
    const ok = await confirmDialog(
      `Ask ${c.backend} about ${plural(c.items, "item")}?`,
      [
        el("p", `Sends to: ${c.provider} (${c.backend}).`),
        el("p", `What: ${c.sends}, sizes, ages, rule names. Not sent: file contents.`),
        el("p", "Uses your own login; it may count against your plan."),
        el("p", "The answer is advice only: it never changes what the policy allows, and nothing is removed.", "muted"),
      ],
      "Send",
      false,
    );
    if (ok) return askAi(true);
    return status("Not sent.");
  }
  if (code !== 200) { status(""); return showError(data, "the AI request failed"); }
  aiBackend = data.backend;
  aiExperimental = data.experimental;
  advice = {};
  for (const row of data.items) advice[row.item_id] = row;
  renderClean();
  status(data.sent_items
    ? `${data.backend} answered for ${data.items.filter((r) => r.verdict).length} of ${data.sent_items} items. Advice only.`
    : "Nothing to ask about.");
}

// ------------------------------------------------------------- explore ---

let explorePath = null;
let exploreRequest = 0;

async function loadExplore(path) {
  const request = ++exploreRequest;
  const filesOnly = $("explore-files-only").checked;
  status(filesOnly ? "Searching files\u2026" : "Measuring\u2026");
  const params = new URLSearchParams();
  if (path) params.set("path", path);
  if (filesOnly) params.set("files_only", "true");
  const { status: code, data } = await api("GET", `/api/explore?${params}`);
  if (request !== exploreRequest || $("view-explore").hidden) return;
  if (code !== 200 && code !== 206) { status(""); return showError(data, "could not measure"); }
  explorePath = data.path;
  $("explore-path").textContent = `${display(data.path)} \u00b7 ${bytes(data.total_bytes)} \u00b7 ${filesOnly ? "files only \u00b7 " : ""}read-only`;
  const tbody = $("explore").tBodies[0];
  tbody.replaceChildren();
  for (const e of data.entries) {
    const row = el("tr");
    const name = display(e.path.slice(data.path.length).replace(/^\//, "")) + (e.is_dir ? "/" : "");
    const cell = el("td", null, "path");
    if (e.is_dir) {
      const link = el("button", name, "link");
      link.type = "button";
      link.addEventListener("click", () => loadExplore(e.path));
      cell.append(link);
    } else {
      cell.textContent = name;
    }
    row.append(cell, el("td", bytes(e.bytes), "num"), el("td", e.files, "num"));
    tbody.append(row);
  }
  status(`${filesOnly ? plural(data.total_entries, "file") : plural(data.total_entries, "entry", "entries")}${data.total_entries > data.entries.length ? `, largest ${data.entries.length} shown` : ""}.${code === 206 ? " Some files could not be measured." : ""}`);
}

// ------------------------------------------------------------- pending ---

let pending = [];
let pendingModes = {};    // item id -> "delete" | "trash"
const pendingSelected = new Set();

async function loadPending() {
  const { status: code, data } = await api("GET", "/api/pending");
  if (code !== 200) return showError(data, "could not load the queue");
  pending = data.pending.entries;
  pendingModes = data.remove_modes || {};
  const ids = new Set(pending.map((e) => e.item.id));
  for (const id of [...pendingSelected]) if (!ids.has(id)) pendingSelected.delete(id);
  const tbody = $("pending").tBodies[0];
  tbody.replaceChildren();
  $("empty-pending").hidden = pending.length > 0;
  for (const e of pending) {
    const box = el("input");
    box.type = "checkbox";
    box.checked = pendingSelected.has(e.item.id);
    box.setAttribute("aria-label", `Select ${display(e.item.path)}`);
    box.addEventListener("change", () => {
      if (box.checked) pendingSelected.add(e.item.id); else pendingSelected.delete(e.item.id);
      updatePendingButtons();
    });
    const pick = el("td");
    pick.append(box);
    const row = el("tr");
    row.append(
      pick,
      el("td", display(e.item.path), "path"),
      el("td", bytes(e.item.bytes), "num"),
      el("td", e.item.risk, `risk risk-${e.item.risk}`),
      el("td", e.requested_by),
      el("td", e.reason),
    );
    tbody.append(row);
  }
  updatePendingButtons();
  status(`${plural(pending.length, "item")} waiting.`);
}

function updatePendingButtons() {
  const n = pendingSelected.size;
  $("approve").disabled = serverGone || n === 0;
  $("reject").disabled = serverGone || n === 0;
}

async function approvePending() {
  const picks = pending.filter((e) => pendingSelected.has(e.item.id));
  if (!picks.length) return;
  const size = picks.reduce((sum, e) => sum + e.item.bytes, 0);
  const body = removalBody(picks.map((e) => ({
    mode: pendingModes[e.item.id],
    bytes: e.item.bytes,
    path: e.item.path,
    note: `asked by ${e.requested_by}: ${e.reason}`,
  })));
  const ok = await confirmDialog(`Approve and remove ${plural(picks.length, "item")}, ${bytes(size)}?`, body, `Remove ${plural(picks.length, "item")}`);
  if (!ok) return status("Cancelled; nothing changed.");
  clearAlert();
  const { status: code, data } = await api("POST", "/api/pending/approve", { ids: picks.map((e) => e.item.id) });
  if (code !== 200) return showError(data, "approval failed");
  pendingSelected.clear();
  showProblems("pending", data.apply.results.filter((r) => problem(r.outcome)).map((r) => [r.path, problem(r.outcome)]));
  await loadPending();
  status(outcome(data.apply));
}

async function rejectPending() {
  const picks = pending.filter((e) => pendingSelected.has(e.item.id));
  if (!picks.length) return;
  const remember = el("input");
  remember.type = "checkbox";
  remember.id = "remember";
  const label = el("label", " Never ask about these again");
  label.prepend(remember);
  const list = el("ul");
  for (const e of picks) list.append(el("li", display(e.item.path)));
  const ok = await confirmDialog(
    `Reject ${plural(picks.length, "item")}?`,
    [list, el("p", "Nothing is removed. Without the box below, a later scan may queue them again."), label],
    "Reject",
    false,
  );
  if (!ok) return status("Cancelled; nothing changed.");
  clearAlert();
  const { status: code, data } = await api("POST", "/api/pending/reject", { ids: picks.map((e) => e.item.id), remember: remember.checked });
  if (code !== 200) return showError(data, "reject failed");
  pendingSelected.clear();
  await loadPending();
  status(`Rejected ${plural(data.rejected.length, "item")}; nothing was removed.`);
}

// ------------------------------------------------------------- history ---

async function loadHistory() {
  const { status: code, data } = await api("GET", "/api/history");
  if (code !== 200) return showError(data, "could not load history");
  const list = $("history");
  list.replaceChildren();
  $("empty-history").hidden = data.operations.length > 0;
  // Items already put back, per operation and path.
  const back = new Set(
    data.operations.flatMap((op) => op.entries)
      .filter((e) => e.outcome.status === "restored")
      .map((e) => `${e.outcome.from_op} ${e.path}`),
  );
  for (const op of [...data.operations].reverse()) {
    const item = el("li");
    const when = new Date(op.at * 1000).toLocaleString();
    const counts = Object.entries(op.counts).map(([k, v]) => `${k.replace(/_/g, " ")} ${v}`).join(", ");
    item.append(el("p", `${when} \u00b7 ${op.actor} \u00b7 processed ${bytes(op.freed_bytes)} \u00b7 ${counts}`, "strong"));
    const entries = el("ul");
    for (const e of op.entries) entries.append(el("li", `${e.outcome.status.replace(/_/g, " ")}  ${bytes(e.bytes)}  ${display(e.path)}`));
    item.append(entries);
    const waiting = op.entries.filter((e) => e.outcome.status === "trashed" && !back.has(`${op.op_id} ${e.path}`));
    if (waiting.length) {
      const restore = el("button", `Put back ${plural(waiting.length, "trashed item")}`);
      restore.type = "button";
      restore.addEventListener("click", () => restoreOp(op, waiting));
      item.append(restore);
    }
    list.append(item);
  }
  status(`${plural(data.operations.length, "operation")}.`);
}

async function restoreOp(op, trashed) {
  const list = el("ul");
  for (const e of trashed) list.append(el("li", display(e.path)));
  const ok = await confirmDialog(`Put back ${plural(trashed.length, "item")}?`, [list, el("p", "Items whose original place is taken are left in the Trash.", "muted")], "Put back", false);
  if (!ok) return status("Cancelled; nothing changed.");
  clearAlert();
  const { status: code, data } = await api("POST", "/api/restore", { op_id: op.op_id });
  if (code !== 200) return showError(data, "restore failed");
  // The operation may also hold deleted items; report on the ones offered.
  const offered = new Set(trashed.map((e) => e.path));
  const results = data.results.filter((r) => offered.has(r.path));
  const done = results.filter((r) => r.outcome.status === "restored").length;
  showProblems("history", results
    .filter((r) => r.outcome.status !== "restored")
    .map((r) => [r.path, r.outcome.reason || r.outcome.error || r.outcome.status.replace(/_/g, " ")]));
  await loadHistory();
  status(`Put back ${done} of ${plural(results.length, "item")}.`);
}

async function loadDashboard() {
  const { status: code, data } = await api("GET", "/api/dashboard");
  if (code !== 200) return showError(data, "could not read storage");
  const box = $("dashboard");
  const cards = el("div", "", "storage-cards");
  const card = (label, value, note) => {
    const node = el("div", "", "storage-card");
    node.append(el("h3", label), el("p", value, "storage-number"), el("p", note, "muted"));
    cards.append(node);
  };
  if (data.volume) {
    card("Available on disk", bytes(data.volume.available), `${bytes(data.volume.used)} used of ${bytes(data.volume.capacity)}. Home filesystem; reserved space can make totals differ.`);
  } else card("Available on disk", "Unavailable", data.volume_error || "Could not read this filesystem.");
  card("Ready to clean", data.has_scan ? bytes(data.ready.bytes) : "Scan needed", `${plural(data.ready.count,"item")} allowed by your policy. Allocation estimate; review before removal.`);
  card("Needs review", data.has_scan ? bytes(data.review.bytes) : "Scan needed", `${plural(data.review.count,"item")} awaiting your decision. Personal files go to Trash.`);
  card("Managed in another app", data.has_scan ? bytes(data.managed.bytes) : "Scan needed", `${plural(data.managed.count,"managed item")}: apps, libraries or backups. Use their owning app to manage them.`);
  box.replaceChildren(cards, el("p", "Moving files to Trash does not free their space. Empty Trash in your file manager when you are sure. Snapshots, shared blocks and other activity affect available space.", "notice"));
  if (data.partial) box.append(el("p", "Partial scan: some locations were unavailable. Totals cover only the items found.", "problems"));
  if(data.kept.count)box.append(el("p",`${plural(data.kept.count,"item")} (${bytes(data.kept.bytes)}) kept by your policy or review preferences.`,"muted"));
  const map = $("usage-map"); map.replaceChildren();
  const categories = Object.entries(data.categories).sort((a,b) => b[1].bytes-a[1].bytes);
  const total = categories.reduce((sum, [,v]) => sum+v.bytes,0);
  for (const [category, bucket] of categories) {
    const label=`${category.replaceAll("-", " ")} \u00b7 ${bytes(bucket.bytes)} \u00b7 ${plural(bucket.count,"item")}`;
    const button = el("button", label, "usage-category");button.setAttribute("aria-label",label);
    const meter = el("progress"); meter.max = 100; meter.value = total ? bucket.bytes/total*100 : 0; meter.setAttribute("aria-hidden", "true"); button.append(meter);
    button.addEventListener("click", async () => { $("clean-filter").value = ""; selected.clear(); await loadScan(); categoryFocus = category; renderClean(); show("clean"); });
    map.append(button);
  }
  if (!categories.length) map.append(el("p", "Scan to discover files and categories.", "muted"));
  loadInsights(false, data.volume);
}

function actionButton(label, run) {
  const button = el("button", label); button.type = "button";
  button.addEventListener("click", () => Promise.resolve().then(run).catch(error => alertText(error.message)));
  return button;
}

async function openDesktop(d, preview) {
  const {status:code, data} = await api("POST", preview ? "/api/preview" : "/api/reveal", {ids:[d.item.id]});
  if (code !== 200) showError(data, "could not open the local viewer");
  else status(preview ? "Opened in your local preview app." : "Opened the file manager. Use the owning app or OS settings to manage protected data.");
}

function offerUndo(report) {
  const box = $("undo");
  const trashed = (report.results || []).filter(r => r.outcome.status === "trashed");
  box.hidden = false;
  box.replaceChildren(el("p",outcome(report)));
  if (!report.op_id || !trashed.length) return;
  box.append(el("span", `Moved ${plural(trashed.length, "item")} to Trash. `), actionButton("Undo", async () => {
    const {status:code, data} = await api("POST", "/api/restore", {op_id:report.op_id});
    if (code !== 200) return showError(data, "could not undo");
    const failures = data.results.filter(r => r.outcome.status !== "restored");
    box.replaceChildren(el("p", failures.length ? "Some items could not be restored. Open History for details." : "Items restored."));
    startScan();
  }));
}

let reviewQueue = [];
let reviewModes = {};
let reviewActive = false;
let reviewBusy = false;
function beginReview(items, goal, removeModes) {
  reviewActive = true; reviewBusy = false; reviewModes = removeModes || {};
  reviewQueue = items.filter(d => d.action !== "never").sort((a,b) => b.item.bytes-a.item.bytes);
  $("goal-note").textContent = goal ? `Goal ${bytes(goal)}. This collection contains ${bytes(reviewQueue.reduce((n,d)=>n+d.item.bytes,0))} of estimated allocation. Trash still uses space; no immediate savings are promised.` : "";
  renderReview();
}
function renderReview() {
  const box = $("guided-review"); box.hidden = false; box.replaceChildren();
  if(reviewBusy){box.append(el("p","Refreshing the scan before the next file\u2026"));return;}
  const d = reviewQueue[0];
  if (!d) { reviewActive=false;box.append(el("p", "Review complete. Files kept this time remain available in future reviews.")); return; }
  box.append(el("h3", `${reviewQueue.length} remaining`), el("p", display(d.item.path), "path"), el("p", `${bytes(d.item.bytes)} \u00b7 ${age(d.item.newest_mtime)} \u00b7 ${d.reason}`));
  if (["videos","images","audio","documents"].includes(d.item.category)) box.append(actionButton("Preview locally", () => openDesktop(d,true)));
  box.append(actionButton("Keep this time", () => {reviewQueue.shift();renderReview();}), actionButton("Review removal", async () => {
    if(!reviewModes[d.item.id])return alertText("Scan again before reviewing removal.");
    const ok = await confirmDialog("Remove this file?", removalBody([{path:d.item.path,bytes:d.item.bytes,mode:reviewModes[d.item.id]}]), reviewModes[d.item.id] === "delete" ? "Delete permanently" : "Move to Trash");
    if (!ok) return;
    const {status:code,data} = await api("POST","/api/remove",{ids:[d.item.id]});
    if(code !== 200) return showError(data,"could not remove");
    offerUndo(data); status(outcome(data));
    const failed=data.results.filter(r=>problem(r.outcome));if(failed.length)alertText(failed.map(r=>problem(r.outcome)).join("; "));
    reviewQueue.shift();reviewBusy=true;renderReview();startScan();
  }));
  box.append(actionButton("Keep", async () => {if(await savePreference(d,"keep")){reviewQueue.shift();reviewBusy=true;renderReview();}}),actionButton("Snooze 30 days", async () => {if(await savePreference(d,"snooze")){reviewQueue.shift();reviewBusy=true;renderReview();}}));
}

async function refreshReview(){
  const {status:code,data}=await api("GET","/api/scan");if(code!==200||!data.scan)return;
  const remaining=new Set(reviewQueue.map(d=>d.item.id));reviewQueue=data.scan.items.filter(d=>remaining.has(d.item.id)&&d.action!=="never").sort((a,b)=>b.item.bytes-a.item.bytes);
  reviewModes=data.remove_modes||{};reviewBusy=false;renderReview();
}

async function savePreference(d, kind) {
  if (kind === "ignore" && !await confirmDialog("Ignore this folder?", [el("p", display(d.item.path.replace(/\/[^/]+$/, ""))),el("p", "All cleanup candidates in this folder will be kept until you remove this preference.")], "Ignore folder", false)) return false;
  const {status:code, data} = await api("POST","/api/preferences",{id:d.item.id,kind});
  if (code !== 200) {showError(data,"could not save preference");return false;}
  status(kind === "snooze" ? "Snoozed for 30 days." : "Preference saved."); startScan(); return true;
}

async function loadInsights(settings, volume) {
  const {status:code,data} = await api("GET","/api/insights");
  if(code !== 200) return showError(data,"could not read saved preferences or usage history");
  const growth = data.growth;
  const box = $("growth"); box.replaceChildren();
  if (growth.allocation_change === null) box.append(el("p", "Two complete scans with the same coverage are needed to compare usage.", "muted"));
  else {
    const sign = growth.allocation_change >= 0 ? "+" : "\u2212";
    box.append(el("p", `${sign}${bytes(Math.abs(growth.allocation_change))} in discovered items since ${new Date(growth.baseline*1000).toLocaleString()}.`, "strong"),el("p", "This compares scan allocations, not whole-disk usage. File changes, deletion, shared blocks and scan limits affect comparisons. Up to 60 local baselines are retained.", "muted"));
    const list=el("ul");for(const change of growth.changes)list.append(el("li",`${change.bytes>=0?"+":"\u2212"}${bytes(Math.abs(change.bytes))}  ${display(change.path)}`));box.append(list);
  }
  const prefs = data.preferences;
  const reminder=$("review-reminder");const alerts=prefs.alerts;
  const low=volume && volume.available < alerts.low_space_gib*1024**3;
  const due=!growth.latest || Date.now()/1000-growth.latest > alerts.reminder_days*86400;
  reminder.hidden=!(alerts.enabled && (low||due));
  reminder.textContent=low ? `Low disk space: ${bytes(volume.available)} available. Review files to decide what you can remove.` : "It is time to review your storage. Run a complete scan to refresh the overview.";
  if(!settings)return;
  $("alerts-enabled").checked=alerts.enabled;$("alert-space").value=alerts.low_space_gib;$("alert-days").value=alerts.reminder_days;
  const list=$("preferences-list");list.replaceChildren();
  for(const preference of prefs.exclusions){
    const row=el("p");row.append(el("span",`${preference.kind} \u00b7 ${display(preference.path)}${preference.until?` \u00b7 until ${new Date(preference.until*1000).toLocaleDateString()}`:""} `),actionButton("Remove preference",async()=>{
      const {status:code,data}=await api("POST","/api/preferences",{path:preference.path});
      if(code!==200)return showError(data,"could not remove preference");loadInsights(true);startScan();
    }));list.append(row);
  }
  if(!prefs.exclusions.length)list.append(el("p","No saved Keep, Ignore or Snooze preferences.","muted"));
}

function scanRoots() {
  const value = $("scan-location").value;
  return value === "custom" ? [$("custom-scope").value.trim()] : value ? [value] : [];
}
function updateScopeControl() {
  const custom = $("scan-location").value === "custom";
  $("custom-scope").hidden = !custom;
  $("custom-scope-label").hidden = !custom;
  $("custom-scope").required = custom;
}
function restoreScope(roots) {
  const options = [...$("scan-location").options].map(option => option.value);
  const root = roots.length === 1 ? display(roots[0]) : "";
  $("scan-location").value = options.includes(root) ? root : "custom";
  if (!options.includes(root)) $("custom-scope").value = roots[0] || "";
}
function renderCoverage() {
  const warnings = scan ? scan.warnings || [] : [];
  const box = $("coverage-clean"); box.hidden = !warnings.length; box.replaceChildren();
  $("scope-current").textContent = scan ? `Last completed scan: ${(scan.roots || []).map(display).join(", ")}.` : "Choose a folder to begin.";
  if (!warnings.length) return;
  box.append(el("p", `Partial scan: ${plural(warnings.length, "location")} could not be fully read. Sizes cover only what was found.`));
  if (warnings.some(warning => /permission|denied|not permitted/i.test(warning.message))) {
    box.append(el("p", hostPlatform === "macos" ? "For folders you want to scan, check System Settings > Privacy & Security > Files and Folders or Full Disk Access. Grant only the access you want, then scan again. You can also choose a smaller folder." : "Check folder read permissions, or choose a smaller folder you can access. Raccoon does not need administrator access."));
  }
  const list = el("ul");
  for (const warning of warnings.slice(0, 20)) list.append(el("li", `${display(warning.path)}: ${warning.message}`));
  box.append(list);
}
function operationBusy() { return operationPending || Boolean(activeOperation && activeOperation.state === "running"); }
function operationControls() {
  const busy = operationBusy();
  $("duplicates-scan").disabled = busy;
  for (const button of document.querySelectorAll("#guided-review button")) button.disabled = busy;
  if (busy) $("approve").disabled = true;
  updateTotals();
}
async function beginOperation(path, body) {
  if (operationBusy()) return status("A copy or comparison is already running.");
  operationPending = true; operationControls();
  try {
    const {status: code, data} = await api("POST", path, body);
    if (code !== 202) return showError(data, "could not start the operation");
    activeOperation = data.operation;
    deliveredOperation = null;
    pollOperation();
  } finally { operationPending = false; operationControls(); }
}
async function cancelOperation() {
  if (!activeOperation || activeOperation.state !== "running") return;
  $("cancel-operation").disabled = true;
  const {status: code, data} = await api("POST", "/api/operations/cancel", {id: activeOperation.id});
  if (code !== 200 && code !== 409) showError(data, "could not request cancellation");
  pollOperation();
}
async function pollOperation() {
  const request = ++operationPoll;
  const {status: code, data} = await api("GET", "/api/operations/status");
  if (request !== operationPoll || code !== 200) return;
  activeOperation = data.operation;
  operationControls();
  const box = $("operation"); box.hidden = !activeOperation || activeOperation.id === dismissedOperation;
  if (!activeOperation) return;
  const op = activeOperation, progress = op.progress || {};
  const meter = $("operation-progress");
  if (op.kind === "archive" && progress.total_bytes > 0) {meter.max = progress.total_bytes * 3; meter.value = (progress.bytes || 0) + (progress.verified_bytes || 0);}
  else meter.removeAttribute("value");
  const detail = op.kind === "archive"
    ? `${progress.phase || "preparing"}: ${progress.files || 0}/${progress.total_files || 0} files verified; ${bytes(progress.bytes || 0)} of ${bytes(progress.total_bytes || 0)} copied; ${bytes(progress.verified_bytes || 0)} read for verification.`
    : `Comparing locally: ${progress.files || 0} files processed; ${bytes(progress.bytes || 0)} read.`;
  $("operation-status").textContent = `${op.kind === "archive" ? "Archive" : "Duplicate scan"} - ${op.state}. ${detail}`;
  $("cancel-operation").hidden = op.state !== "running";
  $("dismiss-operation").hidden = op.state === "running";
  $("cancel-operation").disabled = Boolean(op.cancel_requested);
  $("operation-note").textContent = op.state === "running"
    ? op.cancel_requested ? "Cancellation requested. Originals stay in place; the current step is stopping." : "You can use the other views while this runs. Originals stay in place during copying and comparison."
    : `${op.error || "Completed."}${progress.directory ? ` Destination: ${display(progress.directory)}.` : ""}`;
  if (op.state === "running") { setTimeout(() => {if (request === operationPoll) pollOperation();}, 750); return; }
  if (op.state !== "complete" || deliveredOperation === op.id) return;
  deliveredOperation = op.id;
  const result = await api("GET", `/api/operations/result?id=${encodeURIComponent(op.id)}`);
  if (result.status !== 200) return showError(result.data, "could not read the completed operation");
  if (op.kind === "archive") renderArchiveResult(result.data);
  else renderDuplicateResults(result.data);
}
async function findDuplicates(event) {
  event.preventDefault();
  clearAlert();
  await beginOperation("/api/duplicates/scan", {path: $("duplicates-root").value});
}
function renderDuplicateResults(data) {
  $("duplicates-status").textContent = `${plural(data.report.groups.length, "group")} found. ${data.partial ? "Partial coverage: choose a smaller folder to retry unavailable files or scan limits." : "Completed."} Files under 1 MiB and hard links are excluded.`;
  const box = $("duplicate-groups"); box.replaceChildren();
  let shown = 0;
  const more = actionButton("Show more groups", addGroups);
  function addGroups() {
    const end = Math.min(shown + 50, data.report.groups.length);
    for (; shown < end; shown += 1) box.insertBefore(duplicateGroup(data.report.groups[shown], shown), more);
    more.hidden = shown >= data.report.groups.length;
  }
  box.append(more); addGroups();
}
function duplicateGroup(group, index) {
  const section = el("section", "", "details duplicate-group");
  section.append(el("h3", `${plural(group.paths.length, "copy", "copies")} - ${bytes(group.logical_bytes)} each`));
  let keeper = null, shown = 0;
  const copies = new Set(), inputs = new Map(), rows = el("div");
  const remove = actionButton("Review selected copies", async () => {
    if (!keeper || !copies.size) return;
    if (copies.size > 1000) return alertText("Choose at most 1000 copies per review.");
    const list = el("ul"); for (const path of copies) list.append(el("li", display(path)));
    if (!await confirmDialog("Move duplicate copies to Trash?", [el("p", `Keeper: ${display(keeper)}`), list, el("p", "Contents and extended metadata are verified again. Protected, changed or kept files are refused. Trash still occupies disk space.")], "Move copies to Trash")) return;
    const {status: code, data} = await api("POST", "/api/duplicates/remove", {keeper, copies: [...copies]});
    if (code !== 200) return showError(data, "could not remove duplicates");
    offerUndo(data); status(outcome(data));
    const failed = data.results.filter(result => problem(result.outcome));
    if (failed.length) alertText(failed.map(result => `${display(result.path)}: ${problem(result.outcome)}`).join("; "));
    $("duplicate-groups").replaceChildren(el("p", "Review finished. Scan again before choosing another group.")); startScan();
  });
  const more = actionButton("Show more copies", addRows);
  function addRows() {
    const end = Math.min(shown + 50, group.paths.length);
    for (; shown < end; shown += 1) {
      const path = group.paths[shown], row = el("div", "", "duplicate-row"), label = el("label"), radio = el("input"), copyLabel = el("label"), copy = el("input");
      radio.type = "radio"; radio.name = `keeper-${index}`;
      label.append(radio, document.createTextNode(` Keep ${display(path)}`));
      if (group.modified[shown]) label.append(el("span", ` - modified ${new Date(group.modified[shown]*1000).toLocaleString()}`, "muted"));
      copy.type = "checkbox"; copy.disabled = !keeper || path === keeper; copy.setAttribute("aria-label", `Move ${display(path)} to Trash`);
      copyLabel.append(copy, document.createTextNode(" Move this copy to Trash")); inputs.set(path, copy);
      copy.addEventListener("change", () => {if (copy.checked) copies.add(path); else copies.delete(path); remove.disabled = !copies.size;});
      radio.addEventListener("change", () => {keeper = path; copies.clear(); for (const [name, input] of inputs) {input.disabled = name === keeper; input.checked = name !== keeper; if (input.checked) copies.add(name);} remove.disabled = !copies.size;});
      row.append(label, copyLabel); rows.append(row);
    }
    more.hidden = shown >= group.paths.length;
  }
  section.append(rows, more, el("p", "Only displayed copies can be selected. Review the full list before confirming.", "muted"), remove);
  remove.disabled = true; addRows(); return section;
}
async function archiveSelected() {
  if (operationBusy()) return status("Wait for the active operation or cancel it first.");
  const picks = chosen(); if (!picks.length) return status("Select personal files in Clean first.");
  if (picks.some(d => !["videos","images","audio","installers","archives","documents","disk-images","other-large-files","backups","logs","incomplete-downloads"].includes(d.item.category))) return alertText("Archive supports personal files. Select them without caches, apps or managed libraries.");
  const label = el("label", "Existing destination folder on your drive"), input = el("input"); input.type = "text"; input.id = "archive-destination"; input.placeholder = "/Volumes/External/Archive"; label.htmlFor = input.id;
  const list = el("ul"); for (const d of picks) list.append(el("li", display(d.item.path)));
  if (!await confirmDialog("Copy files to your archive drive?", [label, input, list, el("p", "Copies are verified byte for byte, including extended metadata. Originals stay in place. You can cancel while copying; partial copies may remain. Existing files are never overwritten.")], "Copy and verify", false)) return;
  await beginOperation("/api/archive/copy", {ids: picks.map(d => d.item.id), destination: input.value});
}
function renderArchiveResult(data) {
  const box = $("undo"); box.hidden = false;
  box.replaceChildren(el("p", `Verified ${plural(data.copies.length, "copy", "copies")} in ${display(data.directory)}. ${data.same_filesystem ? "This destination is on the same filesystem; archiving here will not recover space on that filesystem." : "Originals are still in place."}`));
  box.append(actionButton("Review moving originals to Trash", async () => {
    const list = el("ul"); for (const copy of data.copies) list.append(el("li", display(copy.source)));
    if (!await confirmDialog("Move archived originals to Trash?", [el("p", `Verified archive: ${display(data.directory)}`), list, el("p", "Every copy is verified again. Disconnecting the drive or changing a file prevents that file's removal. Trash still occupies space until you empty it in your file manager.")], "Move originals to Trash")) return;
    const {status: code, data: report} = await api("POST", "/api/archive/trash", {path: data.directory});
    if (code !== 200) return showError(report, "could not verify or remove originals"); offerUndo(report); status(outcome(report)); startScan();
  }));
}

// ---------------------------------------------------------------- init ---

async function init() {
  if (!token) {
    $("no-token").hidden = false;
    for (const section of document.querySelectorAll(".view")) section.hidden = true;
    return;
  }
  for (const tab of document.querySelectorAll(".tab")) tab.addEventListener("click", () => show(tab.dataset.view));
  $("scan").addEventListener("click", startScan);
  $("scope-form").addEventListener("submit", event => {event.preventDefault();startScan();});
  $("scan-location").addEventListener("change", updateScopeControl);
  $("cancel-operation").addEventListener("click", cancelOperation);
  $("dismiss-operation").addEventListener("click", () => {
    if (activeOperation && activeOperation.state !== "running") {
      dismissedOperation = activeOperation.id;
      $("operation").hidden = true;
    }
  });
  $("duplicates-form").addEventListener("submit",findDuplicates);
  $("archive").addEventListener("click",archiveSelected);
  $("alerts-form").addEventListener("submit",async event=>{
    event.preventDefault();const {status:code,data}=await api("POST","/api/alerts",{enabled:$("alerts-enabled").checked,low_space_gib:Number($("alert-space").value),reminder_days:Number($("alert-days").value)});
    if(code!==200)return showError(data,"could not save alerts");status("Alert preferences saved. Alerts appear while Raccoon is open.");loadDashboard();
  });
  setInterval(()=>{if(!serverGone)loadDashboard();},60000);
  for (const [label, filter] of [["Old downloads","kind:old-downloads"],["Screenshots","kind:screenshots"],["Screen recordings","kind:screen-recordings"],["Large files","min:100"]]) {
    $("guided-presets").append(actionButton(label, async () => {
      const {status:code,data} = await api("GET",`/api/scan?filter=${encodeURIComponent(filter)}`);
      if(code !== 200) return showError(data,"could not load review");
      beginReview(data.scan ? data.scan.items : [],null,data.remove_modes);
    }));
  }
  $("goal-form").addEventListener("submit", async event => {
    event.preventDefault();
    const {status:code,data} = await api("GET","/api/scan");
    if(code === 200) beginReview(data.scan ? data.scan.items : [], Number($("space-goal").value)*1024**3,data.remove_modes);
  });
  $("cancel-scan").addEventListener("click", () => api("POST", "/api/scan/cancel", {}));
  $("clean-filter-form").addEventListener("submit", (event) => {
    event.preventDefault();
    selected.clear();
    categoryFocus = null;
    focusedId = null;
    loadScan();
  });
  $("clean-filter-kind").addEventListener("change", () => {
    $("clean-filter").value = $("clean-filter-kind").value;
    $("clean-filter-form").requestSubmit();
  });
  $("select-auto").addEventListener("click", () => {
    for (const d of scan ? scan.items : []) if (d.action === "auto" && (!categoryFocus || d.item.category === categoryFocus)) selected.add(d.item.id);
    renderClean();
  });
  $("clear-selection").addEventListener("click", () => { selected.clear(); renderClean(); });
  $("remove").addEventListener("click", removeSelected);
  $("ask-ai").addEventListener("click", () => askAi(false));
  $("explore-files-only").addEventListener("change", () => loadExplore(explorePath));
  $("explore-up").addEventListener("click", () => {
    if (!explorePath) return;
    loadExplore(explorePath.replace(/\/[^/]+\/?$/, "") || "/");
  });
  $("approve").addEventListener("click", approvePending);
  $("reject").addEventListener("click", rejectPending);

  const { status: code, data } = await api("GET", "/api/status");
  if (code === 401) {
    $("no-token").hidden = false;
    for (const section of document.querySelectorAll(".view")) section.hidden = true;
    return;
  }
  if (code !== 200) return;
  home = data.home || "";
  loadDashboard();
  hostPlatform = data.platform || "";
  if (data.has_scan) restoreScope(data.roots || []);
  updateScopeControl();
  pollOperation();
  // Scanning begins only after the person chooses a scope and presses Scan.
  if (data.scanning) pollScan();
  else if (!data.started) status("Choose a folder and press Scan. Nothing has been removed.");
  else loadScan();
}

init();
