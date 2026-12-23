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
  for (const box of document.querySelectorAll(".problems")) box.hidden = true;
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
  return `Freed ${bytes(report.freed_bytes || 0)}${parts.length ? ` (${parts.join(", ")})` : ""}.`;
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
  if (view === "explore") loadExplore(explorePath);
  if (view === "pending") loadPending();
  if (view === "history") loadHistory();
}

// --------------------------------------------------------------- clean ---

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
  clearAlert();
  const { status: code, data } = await api("POST", "/api/scan/start", {});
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
  const items = scan ? scan.items : [];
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
    row.append(
      pick,
      el("td", display(d.item.path), "path"),
      el("td", d.item.category.replaceAll("-", " ")),
      el("td", bytes(d.item.bytes), "num"),
      el("td", d.item.risk, `risk risk-${d.item.risk}`),
      el("td", d.action, `action action-${d.action}`),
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
      el("td", members[0].item.risk, `risk risk-${members[0].item.risk}`),
      el("td", action, `action action-${action}`),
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
    el("p", `Action: ${d.action} \u00b7 ${d.reason}`),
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
  $("remove").disabled = serverGone || picks.length === 0;
  $("remove").textContent = picks.length ? `Remove ${plural(picks.length, "item")} (${bytes(size)})` : "Remove selected";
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
    item.append(el("p", `${when} \u00b7 ${op.actor} \u00b7 freed ${bytes(op.freed_bytes)} \u00b7 ${counts}`, "strong"));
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

// ---------------------------------------------------------------- init ---

async function init() {
  if (!token) {
    $("no-token").hidden = false;
    for (const section of document.querySelectorAll(".view")) section.hidden = true;
    return;
  }
  for (const tab of document.querySelectorAll(".tab")) tab.addEventListener("click", () => show(tab.dataset.view));
  $("scan").addEventListener("click", startScan);
  $("cancel-scan").addEventListener("click", () => api("POST", "/api/scan/cancel", {}));
  $("clean-filter-form").addEventListener("submit", (event) => {
    event.preventDefault();
    selected.clear();
    focusedId = null;
    loadScan();
  });
  $("clean-filter-kind").addEventListener("change", () => {
    $("clean-filter").value = $("clean-filter-kind").value;
    $("clean-filter-form").requestSubmit();
  });
  $("select-auto").addEventListener("click", () => {
    for (const d of scan ? scan.items : []) if (d.action === "auto") selected.add(d.item.id);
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
  // Only the very first visit scans by itself; a reload keeps what the
  // user chose (e.g. a cancelled scan stays cancelled).
  if (data.scanning) pollScan();
  else if (!data.started) startScan();
  else loadScan();
}

init();
