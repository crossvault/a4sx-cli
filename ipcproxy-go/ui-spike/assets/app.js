// a4sx Mesh desktop UI (M3): Antigravity-inspired 3-pane workspace with full in-app operations.
// Calls Go methods by name through the Wails v3 runtime (zero external dependencies, zero npm build).
import { Call } from "/wails/runtime.js";

const SVC = "main.UI.";
const call = (m, ...a) => Call.ByName(SVC + m, ...a);
let SAVED_BACKUP_UI_ENABLED = false;
const CELL_WAKING_UI_ENABLED = false;
const IMPORT_FLOWS_UI_ENABLED = false;
const MARKETPLACE_UI_ENABLED = false;
let expUpdatesRowVisible = false;
let sidebarKind = "cells";

const _pendingDeferredRedraws = new Set();
function deferRedraw(fn, opts) {
  const o = opts || {};
  const key = o.key ? String(o.key) : "";
  if (key && _pendingDeferredRedraws.has(key)) return false;
  if (key) _pendingDeferredRedraws.add(key);
  setTimeout(() => {
    try {
      if (typeof fn === "function") fn();
    } finally {
      if (key) _pendingDeferredRedraws.delete(key);
      if (typeof o.focusAfter === "function") {
        try {
          const target = o.focusAfter();
          if (target && target.isConnected && typeof target.focus === "function") {
            target.focus();
          }
        } catch (_) {}
      }
    }
  }, 0);
  return true;
}
if (typeof window !== "undefined") {
  window.A4SXDeferRedraw = deferRedraw;
}
const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
const plural = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;

// Pure DOM & SVG construction helpers (zero HTML string interpolation).
const SVG_NS = "http://www.w3.org/2000/svg";
function domEl(tag, attrs, ...children) {
  const node = document.createElement(tag);
  if (attrs && typeof attrs === "object") {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "class") node.className = String(v);
      else if (k === "text") node.textContent = String(v);
      else if (k === "style" && typeof v === "object") Object.assign(node.style, v);
      else if (k === "dataset" && typeof v === "object") {
        for (const [dk, dv] of Object.entries(v)) {
          if (dv !== undefined && dv !== null) node.dataset[dk] = String(dv);
        }
      } else if (k === "disabled") node.disabled = !!v;
      else if (k === "value") node.value = String(v);
      else if (k === "type") node.type = String(v);
      else if (k === "title") node.title = String(v);
      else if (k === "colSpan") node.colSpan = Number(v);
      else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
      else if (v === true) node.setAttribute(k, "");
      else node.setAttribute(k, String(v));
    }
  }
  const appendItem = (ch) => {
    if (ch === undefined || ch === null || ch === false) return;
    if (Array.isArray(ch)) { for (const c of ch) appendItem(c); return; }
    if (typeof ch === "string" || typeof ch === "number") node.appendChild(document.createTextNode(String(ch)));
    else node.appendChild(ch);
  };
  for (const ch of children) appendItem(ch);
  return node;
}
// Safe replaceChildren helper that strips null, undefined, and false so literal "null" never appears in DOM.
function setChildren(el, ...children) {
  if (!el) return;
  const nodes = [];
  const push = (ch) => {
    if (ch === undefined || ch === null || ch === false) return;
    if (Array.isArray(ch)) { for (const c of ch) push(c); return; }
    nodes.push(ch);
  };
  for (const ch of children) push(ch);
  el.replaceChildren(...nodes);
}

// d2-error-helpers: begin (d2_error_help_test.js runs this part)
// ---- Friendly error formatting & safe detail helpers (D2 UI error clarity)
function safeErrorText(raw) {
  if (raw === undefined || raw === null) return "";
  if (typeof raw === "number") return Number.isNaN(raw) ? "" : String(raw);
  const s = String(raw).trim();
  if (!s || s === "null" || s === "undefined" || s === "NaN") return "";
  return s;
}

function classifyErrorReason(raw) {
  const s = safeErrorText(raw);
  const lo = s.toLowerCase();
  if (!lo) return { kind: "unknown", message: "", detail: "" };
  if (/not[_ ]signed[_ ]in|sign[_ ]?in ended|signed[_ ]?in[_ ]?elsewhere|unauthorized|\b401\b|auth.*expired|token.*expired|need.*sign.?in/.test(lo)) {
    return { kind: "auth", message: "You are not signed in to a4sx on this computer.", detail: s };
  }
  if (/timed?\s*out|timeout|deadline exceeded/.test(lo)) {
    return { kind: "timeout", message: "The request took too long to finish.", detail: s };
  }
  if (/not\s*json|invalid\s*json|unexpected\s*end\s*of\s*json|syntaxerror/.test(lo)) {
    return { kind: "bad_reply", message: "a4sx returned a reply this app could not understand.", detail: s };
  }
  if (/a4sx.*not found|not installed|executable file not found|enoent.*a4sx/.test(lo)) {
    return { kind: "missing_cli", message: "a4sx is not installed or this app cannot find it.", detail: s };
  }
  if (/permission\s*denied|access\s*(?:is\s*)?denied|\b403\b|forbidden/.test(lo)) {
    return { kind: "permission", message: "Permission was denied while completing this action.", detail: s };
  }
  if (/offline|unreachable|connection\s*refused|no\s*such\s*host|network|econnreset|enotfound|fetch\s*failed/.test(lo)) {
    return { kind: "offline", message: "Could not reach a4sx right now.", detail: s };
  }
  if (/\b404\b|not\s*found/.test(lo)) {
    return { kind: "not_found", message: "The requested item could not be found.", detail: s };
  }
  if (/\b5\d\d\b|internal\s*server\s*error|bad\s*gateway|service\s*unavailable/.test(lo)) {
    return { kind: "server", message: "The a4sx service had a problem right now.", detail: s };
  }
  if (/claim.*expired|approval.*expired|expired/.test(lo)) {
    return { kind: "expired", message: "The approval request expired before it was confirmed.", detail: s };
  }
  return { kind: "other", message: "", detail: s };
}

function isPlainErrorSentence(text) {
  const s = safeErrorText(text);
  if (!s) return false;
  if (/\b(?:not json|invalid json|exit status|errno|stderr|stdout|a4sx_[a-z0-9_]+|schtasks|traceback|panic:|error:|cli_bin)\b/i.test(s)) return false;
  if (/[\\/](?:Users|home|var|tmp|Program Files|AppData|System32)[\\/]/i.test(s)) return false;
  if (/^[a-z]+_[a-z0-9_]+$/.test(s)) return false;
  if (/^[a-z0-9_.-]+\s+[a-z0-9_.-]+:/.test(s)) return false;
  return true;
}

function friendlyProblemEntry(key, rawVal) {
  const k = safeErrorText(key);
  const raw = safeErrorText(rawVal);
  const cls = classifyErrorReason(raw);
  const isTimeout = cls.kind === "timeout";
  let msg = "";
  let action = "retry";
  if (k === "cells") {
    msg = isTimeout ? "Loading your cells took too long." : "Could not load your cells.";
  } else if (k === "me") {
    msg = isTimeout ? "Loading your account details took too long." : "Could not load your account details.";
  } else if (k === "usage") {
    msg = isTimeout ? "Loading your usage details took too long." : "Could not load your usage details.";
  } else if (k === "meshes") {
    msg = isTimeout ? "Loading your meshes took too long." : "Could not load your meshes.";
  } else if (k === "flows") {
    msg = isTimeout ? "Loading live cell connections took too long." : "Could not load live cell connections.";
  } else if (k.startsWith("mesh_peers:")) {
    const mid = k.slice("mesh_peers:".length);
    const label = (typeof meshNameById === "function" && mid) ? safeErrorText(meshNameById(mid)) : "";
    const where = (label && label !== mid) ? ` in ${label}` : " in this mesh";
    msg = isTimeout ? `Loading cells${where} took too long.` : `Could not load cells${where}.`;
  } else if (k.startsWith("mesh_members:")) {
    const mid = k.slice("mesh_members:".length);
    const label = (typeof meshNameById === "function" && mid) ? safeErrorText(meshNameById(mid)) : "";
    const where = (label && label !== mid) ? ` for ${label}` : " for this mesh";
    msg = isTimeout ? `Loading people${where} took too long.` : `Could not load people${where}.`;
  } else {
    msg = cls.message || "Could not load some information from a4sx.";
  }
  if (cls.kind === "auth") {
    msg = cls.message;
    action = "signin";
  } else if (cls.kind === "missing_cli") {
    msg = cls.message;
    action = "settings";
  } else if (cls.kind === "bad_reply") {
    if (!k || (!["cells", "me", "usage", "meshes", "flows"].includes(k) && !k.startsWith("mesh_"))) {
      msg = cls.message;
    }
  }
  const detail = raw ? `${k || "error"}: ${raw}` : (k || msg);
  return { key: k, message: msg, action, detail, hasRawDetail: Boolean(raw && raw !== msg) };
}

function makeActionBtn(label, onClick, opts = {}) {
  const btn = domEl("button", {
    class: "btn btn-xs" + (opts.primary ? " btn-primary" : (opts.ghost ? " btn-ghost" : "")),
    type: "button",
    text: label,
  });
  btn.onclick = onClick;
  return btn;
}

function renderInlineErrorBox(el, message, opts = {}) {
  if (!el) return;
  const msg = safeErrorText(message) || "Something went wrong. Please try again.";
  const detail = safeErrorText(opts.detail);
  const actions = Array.isArray(opts.actions) ? opts.actions.filter(Boolean) : [];
  if (typeof el.replaceChildren !== "function" || typeof domEl !== "function") {
    el.textContent = msg;
    el.hidden = false;
    return;
  }
  const children = [domEl("div", null, msg)];
  const btnItems = actions.slice();
  if (detail && detail !== msg) {
    btnItems.push(makeActionBtn("Copy details", () => copyText(detail, "error details"), { ghost: true }));
  }
  if (btnItems.length) {
    children.push(domEl("div", { class: "btn-group", style: { marginTop: "6px", flexWrap: "wrap" } }, ...btnItems));
  }
  if (detail && detail !== msg) {
    children.push(
      domEl("details", { style: { marginTop: "6px" } },
        domEl("summary", { class: "muted", text: "Details" }),
        domEl("div", { class: "mono muted", style: { marginTop: "4px", whiteSpace: "pre-wrap", fontSize: "11.5px" }, text: detail })
      )
    );
  }
  el.replaceChildren(...children);
  el.hidden = false;
}

function formatModalErrorPayload(res, fallbackMsg) {
  const fb = safeErrorText(fallbackMsg) || "Could not finish this action. Please try again.";
  if (res && typeof res === "object") {
    const rawErr = safeErrorText(res.error_message || res.error);
    const rawSum = safeErrorText(res.summary);
    const rawDetail = safeErrorText(res.error_detail || res.error);
    if (res.status === "timeout" || /different account|wrong user|wrong account|account mismatch|signed in as another|other account/i.test(`${rawErr} ${rawSum}`)) {
      const formatted = typeof formatBrowserConfirmError === "function"
        ? safeErrorText(formatBrowserConfirmError(res, fb))
        : "";
      const cls = classifyErrorReason(`${rawErr} ${rawSum}`);
      const detail = (rawDetail && rawDetail !== formatted) ? rawDetail : "";
      return { message: formatted || cls.message || fb, detail, kind: res.status === "timeout" ? "timeout" : "auth" };
    }
    const cls = classifyErrorReason(`${rawErr} ${rawSum}`);
    let msg = "";
    if (res.error_message && isPlainErrorSentence(res.error_message)) msg = safeErrorText(res.error_message);
    else if (rawErr && isPlainErrorSentence(rawErr)) msg = rawErr;
    else if (rawSum && isPlainErrorSentence(rawSum)) msg = rawSum;
    else if (cls.message) msg = cls.message;
    else msg = fb;
    const detail = (rawDetail && rawDetail !== msg) ? rawDetail : (rawErr && rawErr !== msg ? rawErr : "");
    return { message: msg, detail, kind: cls.kind };
  }
  const raw = safeErrorText(res);
  const cls = classifyErrorReason(raw);
  const msg = (raw && isPlainErrorSentence(raw)) ? raw : (cls.message || fb);
  const detail = (raw && raw !== msg) ? raw : "";
  return { message: msg, detail, kind: cls.kind };
}

function showModalError(errEl, resOrText, opts = {}) {
  if (!errEl) return;
  const info = formatModalErrorPayload(resOrText, opts.fallback);
  const actions = [];
  if (info.kind === "auth" && typeof beginLogin === "function") {
    actions.push(makeActionBtn("Sign in again", () => {
      if (typeof opts.onClose === "function") opts.onClose();
      beginLogin();
    }));
  } else if (typeof opts.onRetry === "function") {
    actions.push(makeActionBtn(opts.retryLabel || "Try again", opts.onRetry));
  }
  if (info.kind === "missing_cli" && typeof openSettings === "function") {
    actions.push(makeActionBtn("Open Settings", () => {
      if (typeof opts.onClose === "function") opts.onClose();
      openSettings("host");
    }));
  }
  if (Array.isArray(opts.extraActions)) {
    for (const a of opts.extraActions) if (a) actions.push(a);
  }
  renderInlineErrorBox(errEl, info.message, { detail: info.detail, actions });
}

function clearModalError(errEl) {
  if (!errEl) return;
  if (typeof errEl.replaceChildren === "function") errEl.replaceChildren();
  else errEl.textContent = "";
  errEl.hidden = true;
}
// d2-error-helpers: end
function svgEl(tag, attrs, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  if (attrs && typeof attrs === "object") {
    for (const [k, v] of Object.entries(attrs)) {
      if (v !== undefined && v !== null && v !== false) node.setAttribute(k, String(v));
    }
  }
  for (const ch of children) {
    if (ch) node.appendChild(ch);
  }
  return node;
}
function chevSVG() {
  return svgEl("svg", { width: 11, height: 11, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "2.2", "stroke-linecap": "round", "stroke-linejoin": "round" },
    svgEl("polyline", { points: "6 9 12 15 18 9" })
  );
}
function plusSVG() {
  return svgEl("svg", { width: 13, height: 13, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round" },
    svgEl("line", { x1: 12, y1: 5, x2: 12, y2: 19 }),
    svgEl("line", { x1: 5, y1: 12, x2: 19, y2: 12 })
  );
}

// Theme palette for canvas & dynamic inline styles (reads CSS custom properties so dark & light follow system setting).
const C = {
  bg: "#1b1b1d",
  panel2: "#222225",
  line: "#2a2a2e",
  grid: "#222226",
  fg: "#ececef",
  fgStrong: "#ffffff",
  muted: "#9a9aa2",
  dim: "#6e6e77",
  accent: "#3b82f6",
  in: "#38bdf8",
  out: "#c084fc",
  msgIn: "#34d399",
  msgOut: "#fbbf24",
  good: "#34c759",
  warn: "#f59e0b",
  warnSolid: "#f59e0b",
  bad: "#ef4444",
  link: "#60a5fa",
  orbit: "rgba(59,130,246,.22)",
  spoke: "rgba(59,130,246,.26)",
  edge: "rgba(96,165,250,.42)",
  edgeFocus: "rgba(56,189,248,.82)",
  pulseRGB: "59,130,246",
};
function syncThemePalette() {
  if (typeof getComputedStyle !== "function") return;
  const cs = getComputedStyle(document.documentElement);
  const pick = (name, fb) => (cs.getPropertyValue(name) || "").trim() || fb;
  C.bg = pick("--bg-main", C.bg);
  C.panel2 = pick("--bg-card", C.panel2);
  C.line = pick("--border", C.line);
  C.grid = pick("--traffic-grid", C.grid);
  C.fg = pick("--fg", C.fg);
  C.fgStrong = pick("--fg-strong", C.fgStrong);
  C.muted = pick("--muted", C.muted);
  C.dim = pick("--dim", C.dim);
  C.accent = pick("--accent", C.accent);
  C.in = pick("--traffic-in", C.in);
  C.out = pick("--traffic-out", C.out);
  C.msgIn = pick("--traffic-msg-in", C.msgIn);
  C.msgOut = pick("--traffic-msg-out", C.msgOut);
  C.good = pick("--good", C.good);
  C.warn = pick("--warn", C.warn);
  C.warnSolid = pick("--warn-solid", C.warnSolid);
  C.bad = pick("--bad", C.bad);
  C.link = pick("--traffic-link", C.link);
  C.orbit = pick("--traffic-orbit", C.orbit);
  C.spoke = pick("--traffic-spoke", C.spoke);
  C.edge = pick("--traffic-edge", C.edge);
  C.edgeFocus = pick("--traffic-edge-focus", C.edgeFocus);
  C.pulseRGB = pick("--traffic-pulse-rgb", C.pulseRGB);
}
syncThemePalette();
if (typeof window !== "undefined" && window.matchMedia) {
  const mq = window.matchMedia("(prefers-color-scheme: light)");
  const onThemeChange = () => {
    syncThemePalette();
    if (snap) render();
  };
  if (mq.addEventListener) mq.addEventListener("change", onThemeChange);
  else if (mq.addListener) mq.addListener(onThemeChange);
}
if (typeof MutationObserver !== "undefined" && document.documentElement) {
  new MutationObserver(() => {
    syncThemePalette();
    if (snap) render();
  }).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
}

// ---- global state
let snap = null, live = null, info = null, accountsSnap = null, updateState = null;
let hostSetupState = null, autostartState = null;
let hostSetupBusy = false, watchdogBusy = false, autostartBusy = false;
let currentView = "home";
let meshSel = null;
let meshSubTab = "cells";
let cellKeyPageStatus = { available: false, has_page: false, key_origin: "" };
let selectedItem = null; // { kind: "cell"|"peer"|"session"|"mesh", id: string, meshID?: string }
let highlightCell = null;
let trafficFilter = null;
let toastTimer = null, lastActionResult = null;
let hostStatusLoaded = false, hostStatusBusy = false, updateBusy = false, restartBusy = false, logoutBusy = false, accountsBusy = false;
let loginState = { in_progress: false, status: "idle" }, loginPollTimer = null;

// Modal states
let attachModalCtx = null, attachModalBusy = false, attachModalFallback = false, attachModalSeq = 0;
let attachApproveState = null;
let createMeshBusy = false, createMeshPolicy = "own", createMeshJoinPolicy = "invite";
let pendingCreatedMeshID = "";
let pendingCreatedMeshUntil = 0;
const createdMeshNames = new Map();
function rememberCreatedMesh(meshID, name, policy) {
  const mid = String(meshID || "").trim();
  const nm = String(name || "").trim();
  if (!mid || !nm) return;
  createdMeshNames.set(mid, { name: nm, until: Date.now() + 30000 });
  if (snap && typeof snap === "object") {
    if (!snap.meshes || typeof snap.meshes !== "object") {
      snap.meshes = { meshes: [] };
    }
    if (!Array.isArray(snap.meshes.meshes)) {
      snap.meshes.meshes = [];
    }
    const existing = snap.meshes.meshes.find((x) => x && x.mesh_id === mid);
    if (existing) {
      if (!existing.name || !String(existing.name).trim()) existing.name = nm;
    } else {
      const entry = { mesh_id: mid, name: nm, member_count: 1, role: "owner" };
      if (policy) entry.traffic_policy = policy;
      snap.meshes.meshes.push(entry);
    }
  }
}
let joinMeshBusy = false, joinMeshMode = "invite", joinMeshAutoTimer = null, joinMeshChecked = "";
let meshDiscoverBusy = false, meshDiscoverPending = false, meshDiscoverLoaded = false, meshDiscoverResults = null, meshDiscoverError = "";
let createCellBusy = false, createCellSeq = 0;
let renameCellCtx = null, renameCellBusy = false, renameCellSeq = 0;
let confirmModalAction = null, confirmModalBusy = false;

// Mesh sub-tab async states (keyed by meshID)
const meshPolicyCache = new Map();
const meshInvitesCache = new Map();
const meshSettingsCache = new Map();
const meshShowCache = new Map();
const meshMembersCache = new Map();
const meshRequestsCache = new Map();
const meshRequestsFilterCache = new Map();
let meshMembersFilter = "";
let meshRequestsFilter = "pending";
let rulesBusy = false, invitesBusy = false, msetBusy = false, approvalsBusy = false;
let approvingRef = "";   // the request or cell whose approval runs: it can be waiting for the browser
let rulesViewMode = "matrix"; // "matrix" | "editor"
let matrixFilter = "";
let matrixPopoverCtx = null;
let matrixPopoverTrigger = null;
let matrixExplainSeq = 0;
let matrixExplainBusy = false;
let msetOfflineVal = "";                    // "" = nothing is marked
let msetShown = { ttl: "", offline: "" };   // what the page was filled with
let msetLoadedForMesh = "";
let dismissedAttentionSig = "";

// Filters & tree expansion state
let sidebarFilter = "";
let homeFilter = "";
let homeStatusFilter = "all"; // "all" | "online" | "attention" | "offline"
const expandedFreeGroups = new Set();
let peerFilter = "";
let peerStatusFilter = "all"; // "all" | "online" | "offline"
let peerOwnerFilter = "all"; // "all" | "mine" | "others" (feature-flagged)

function announceSR(msg) {
  const el = $("#sr-announcer");
  if (!el || !msg) return;
  el.textContent = "";
  setTimeout(() => { el.textContent = msg; }, 20);
}
let peerFromCell = "";
let peerFromCellMesh = "";
let peerLiveCache = new Map(); // meshID -> { peers: [...], fromCell: "" } (on-demand ListMeshPeers)
const peerLoadingSet = new Set();
const peerLoadFailedSet = new Set();
const PRESET_DESCRIPTIONS = {
  own: "Each person's cells can message each other. Cells of different people can't, until an admin allows it.",
  open: "Every cell can message every other cell, including other people's. A browser cell only reaches its own person's cells.",
  closed: "No cell can message another until an admin allows it.",
};
function presetDescription(p) {
  return PRESET_DESCRIPTIONS[String(p || "").toLowerCase()] || "";
}
function isMeshPeersDeferred(meshID, s = snap) {
  if (!meshID || peerLiveCache.has(meshID)) return false;
  const incMap = (s && s.mesh_peers_incomplete) || {};
  const msg = incMap[meshID];
  return typeof msg === "string" && msg.toLowerCase().includes("more than");
}
function meshDisplayName(m) {
  if (!m) return "";
  const trimmed = typeof m.name === "string" ? m.name.trim() : "";
  if (trimmed) return trimmed;
  const mid = m.mesh_id || "";
  if (mid && typeof createdMeshNames !== "undefined") {
    const rec = createdMeshNames.get(mid);
    if (rec && rec.name && rec.until > Date.now()) return rec.name;
  }
  return mid;
}
function formatMeshOptionLabel(m, list) {
  if (!m) return "";
  const name = meshDisplayName(m);
  const trimmed = typeof m.name === "string" ? m.name.trim() : "";
  if (!trimmed) return m.mesh_id || "";
  const dup = Array.isArray(list) && list.filter((x) => x && typeof x.name === "string" && x.name.trim() === trimmed).length > 1;
  return dup ? `${name} (${m.mesh_id})` : name;
}
function cursorAppOnlyNotice(kind, hLabel) {
  const isCursor = String(kind || "").toLowerCase() === "cursor" || /cursor/i.test(String(hLabel || ""));
  if (!isCursor) return "";
  return "New messages wait here until you ask Cursor to read them.";
}
function detectedChatPrograms() {
  const hs = hostSetupState || (snap && snap.host_setup) || null;
  const list = (hs && Array.isArray(hs.harnesses)) ? hs.harnesses : [];
  return list.filter((h) => h && h.installed && h.name && !h.part_of).map((h) => String(h.name));
}
// Plain-language instructions per supported program when 0 open chats are found.
const CHAT_PROGRAM_STEPS = {
  "claude-code": { name: "Claude Code", step: "Open Claude Code in a terminal or editor and start a chat." },
  "antigravity": { name: "Antigravity", step: "Open Antigravity and start a conversation." },
  "codex": { name: "Codex", step: "Open Codex and start a chat." },
  "opencode": { name: "OpenCode", step: "Open OpenCode and start a chat." },
  "grok": { name: "Grok Build", step: "Open Grok Build and start a chat." },
  "cursor": { name: "Cursor", step: "Open Cursor and start a chat." },
  "chatgpt": { name: "ChatGPT", step: "Open the ChatGPT app and start a chat." },
  "claude-desktop": { name: "Claude Desktop", step: "Open Claude Desktop and start a chat." },
};
function emptyChatProgramInstructions() {
  const hs = hostSetupState || (snap && snap.host_setup) || null;
  const list = (hs && Array.isArray(hs.harnesses)) ? hs.harnesses : [];
  const items = [];
  const seen = new Set();
  for (const h of list) {
    if (!h || !h.installed || h.part_of) continue;
    const id = String(h.id || "").toLowerCase().trim();
    const spec = CHAT_PROGRAM_STEPS[id];
    const name = (spec && spec.name) || String(h.name || id || "").trim();
    if (!name || seen.has(name.toLowerCase())) continue;
    seen.add(name.toLowerCase());
    items.push({
      id,
      name,
      step: (spec && spec.step) || `Open ${name} and start a chat.`,
    });
  }
  return items;
}
function renderEmptyChatSteps(listEl, leadEl) {
  if (!listEl) return;
  const items = emptyChatProgramInstructions();
  if (!items.length) {
    if (leadEl) {
      const hs = hostSetupState || (snap && snap.host_setup) || null;
      leadEl.textContent = hs
        ? "Install one of these supported programs, start a chat, then press Refresh:"
        : "Checking installed programs on this computer…";
    }
    const fallbackOrder = ["claude-code", "antigravity", "codex", "opencode", "grok", "cursor", "chatgpt"];
    const hs = hostSetupState || (snap && snap.host_setup) || null;
    if (!hs) {
      listEl.replaceChildren();
      listEl.hidden = true;
      return;
    }
    listEl.replaceChildren(...fallbackOrder.map((id) => {
      const spec = CHAT_PROGRAM_STEPS[id];
      return domEl("li", { class: "empty-chat-step", dataset: { program: id } },
        domEl("span", { class: "empty-chat-step-name", text: spec.name + ":" }),
        domEl("span", { class: "muted", text: spec.step })
      );
    }));
    listEl.hidden = false;
    return;
  }
  if (leadEl) {
    leadEl.textContent = items.length === 1
      ? "Open a chat in this program, then press Refresh:"
      : "Open a chat in one of these programs, then press Refresh:";
  }
  listEl.replaceChildren(...items.map((item) =>
    domEl("li", { class: "empty-chat-step", dataset: { program: item.id || item.name.toLowerCase() } },
      domEl("span", { class: "empty-chat-step-name", text: item.name + ":" }),
      domEl("span", { class: "muted", text: item.step })
    )
  ));
  listEl.hidden = false;
}
function formatNameList(names, conj = "or") {
  if (!names || !names.length) return "";
  if (names.length === 1) return names[0];
  if (names.length === 2) return `${names[0]} ${conj} ${names[1]}`;
  return `${names.slice(0, -1).join(", ")}, ${conj} ${names[names.length - 1]}`;
}
function applyThemePref(pref) {
  const val = pref === "light" || pref === "dark" ? pref : "system";
  if (document.documentElement) {
    if (val === "system") delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = val;
  }
  const sel = $("#setting-theme");
  if (sel && sel.value !== val) sel.value = val;
  syncThemePalette();
}
function syncPeerFromCellMesh(meshID) {
  const m = meshID || "";
  if (m !== peerFromCellMesh) {
    peerFromCellMesh = m;
    peerFromCell = "";
  }
}
function invalidateMeshRequestsFilterCache(meshID) {
  if (!meshID) return;
  for (const k of [...meshRequestsFilterCache.keys()]) {
    if (k.startsWith(meshID + "|")) meshRequestsFilterCache.delete(k);
  }
}
function cellsLifecycleEnabled() { return !!(info && info.cells_lifecycle_enabled); }
function layout4Enabled() { return !!(info && info.layout4 === true); }
function isNewCellName(s) { return /^[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?$/.test(s); }
const NEW_CELL_NAME_RULE = "A cell name can have 1 to 48 lowercase letters, digits and hyphens. It starts and ends with a letter or digit.";
const COLLAPSED_TREE_GROUPS_STORAGE_KEY = "a4sx_collapsed_tree_groups_v1";
const COLLAPSED_TREE_GROUPS_MAX = 500;
function loadCollapsedTreeGroups() {
  try {
    const raw = safeStorageGet(COLLAPSED_TREE_GROUPS_STORAGE_KEY);
    if (!raw) return new Set();
    const arr = JSON.parse(raw);
    if (!Array.isArray(arr)) return new Set();
    return new Set(arr.filter((x) => typeof x === "string" && x.length > 0 && x.length <= 256).slice(0, COLLAPSED_TREE_GROUPS_MAX));
  } catch (_) {
    return new Set();
  }
}
function saveCollapsedTreeGroups() {
  try {
    const arr = [...collapsedTreeGroups].filter((x) => typeof x === "string" && x.length > 0 && x.length <= 256).slice(0, COLLAPSED_TREE_GROUPS_MAX);
    safeStorageSet(COLLAPSED_TREE_GROUPS_STORAGE_KEY, JSON.stringify(arr));
  } catch (_) {}
}
const collapsedTreeGroups = loadCollapsedTreeGroups();
let lastAutoOpenedSelKey = "";
const OFFLINE_FOLDS_STORAGE_KEY = "a4sx.offlineFolds";
let expandedOfflineFolds = new Set();
function loadOfflineFolds() {
  try {
    const raw = safeStorageGet(OFFLINE_FOLDS_STORAGE_KEY);
    if (!raw) return new Set();
    const arr = JSON.parse(raw);
    return Array.isArray(arr) ? new Set(arr.filter((x) => typeof x === "string")) : new Set();
  } catch (_) {
    return new Set();
  }
}
function saveOfflineFolds() {
  try {
    safeStorageSet(OFFLINE_FOLDS_STORAGE_KEY, JSON.stringify([...expandedOfflineFolds]));
  } catch (_) {}
}
function offlineFoldKey(meshID, groupKey) {
  return `${meshID}:${groupKey}`;
}
function isOfflineFoldExpanded(meshID, groupKey) {
  return expandedOfflineFolds.has(offlineFoldKey(meshID, groupKey));
}
function toggleOfflineFold(meshID, groupKey) {
  const k = offlineFoldKey(meshID, groupKey);
  if (expandedOfflineFolds.has(k)) expandedOfflineFolds.delete(k);
  else expandedOfflineFolds.add(k);
  saveOfflineFolds();
}
expandedOfflineFolds = loadOfflineFolds();

// Live indexes
const busyCells = new Map();
const selectedCellKeys = new Set(); // cellKey(meshID, name)
const busyCellKeys = new Map();     // cellKey(meshID, name) -> label
let bulkInFlight = false;
let moveCellCtx = null;
function cellKey(meshID, name) { return `${meshID && meshID !== "standalone" ? meshID : "standalone"}::${name}`; }
function splitCellKey(key) {
  const i = key.indexOf("::");
  if (i < 0) return { mesh_id: "", name: key };
  const mesh = key.slice(0, i);
  return { mesh_id: mesh === "standalone" ? "" : mesh, name: key.slice(i + 2) };
}
function findLocalCell(name, meshID) {
  if (!snap) return null;
  const wantMesh = meshID && meshID !== "standalone" ? meshID : "";
  return cellsOf(snap).find((c) => c.name === name && (c.mesh_id && c.mesh_id !== "standalone" ? c.mesh_id : "") === wantMesh) || null;
}
const peerNames = new Map();
const sessionIndex = new Map();
const cellIndex = new Map();
const peerIndex = new Map();

// Responsive pane layout state
const BP_WIDE = 1220;
const BP_NARROW = 900;
let userSidebarPref = safeStorageGet("a4sx.sidebar") || "open";
let userInspectorPref = safeStorageGet("a4sx.inspector") || "open";
let userThemePref = safeStorageGet("a4sx.theme") || "system";
let firstRunChecklistDismissed = safeStorageGet("a4sx.firstRunChecklistDismissed") === "1";
let firstRunChecklistExpanded = false;
let firstRunChecklistCollapsed = safeStorageGet("a4sx.firstRunChecklistCollapsed") === "1";
let firstRunReplySeen = false;
applyThemePref(userThemePref);
let overlaySidebarOpen = false;
let overlayInspectorOpen = false;
let lastLayoutBucket = viewportBucket();

function safeStorageGet(k) {
  try { return localStorage.getItem(k); } catch (_) { return null; }
}
function safeStorageSet(k, v) {
  try { localStorage.setItem(k, v); } catch (_) {}
}
function viewportBucket() {
  if (window.innerWidth >= BP_WIDE) return "wide";
  if (window.innerWidth >= BP_NARROW) return "medium";
  return "narrow";
}

function applyPaneLayout() {
  const shell = $("#app-shell");
  const bucket = viewportBucket();
  const backdrop = $("#pane-backdrop");
  const hideInspectorForView = currentView === "traffic";

  if (bucket === "wide") {
    overlaySidebarOpen = false;
    overlayInspectorOpen = false;
    shell.classList.remove("sidebar-drawer-open");
    shell.classList.toggle("sidebar-collapsed", userSidebarPref === "collapsed");
    const showInsp = !hideInspectorForView && userInspectorPref !== "collapsed";
    shell.classList.toggle("inspector-collapsed", !showInsp);
    shell.classList.toggle("inspector-open", showInsp);
    backdrop.hidden = true;
  } else if (bucket === "medium") {
    overlaySidebarOpen = false;
    shell.classList.remove("sidebar-drawer-open");
    shell.classList.toggle("sidebar-collapsed", userSidebarPref === "collapsed");
    const showInsp = !hideInspectorForView && overlayInspectorOpen;
    shell.classList.toggle("inspector-collapsed", !showInsp);
    shell.classList.toggle("inspector-open", showInsp);
    backdrop.hidden = !showInsp;
  } else {
    shell.classList.toggle("sidebar-collapsed", false);
    shell.classList.toggle("sidebar-drawer-open", overlaySidebarOpen);
    const showInsp = !hideInspectorForView && overlayInspectorOpen;
    shell.classList.toggle("inspector-collapsed", !showInsp);
    shell.classList.toggle("inspector-open", showInsp);
    backdrop.hidden = !(overlaySidebarOpen || showInsp);
  }

  const inspOpen = !shell.classList.contains("inspector-collapsed");
  const sideOpen = bucket === "narrow" ? overlaySidebarOpen : !shell.classList.contains("sidebar-collapsed");
  $("#inspector-toggle").classList.toggle("on", inspOpen);
  $("#inspector-toggle").setAttribute("aria-expanded", inspOpen ? "true" : "false");
  $("#sidebar-toggle").classList.toggle("on", sideOpen);
  $("#sidebar-toggle").setAttribute("aria-expanded", sideOpen ? "true" : "false");
  $("#setting-show-inspector").checked = bucket === "wide" ? userInspectorPref !== "collapsed" : overlayInspectorOpen;
  $("#setting-show-sidebar").checked = bucket === "narrow" ? overlaySidebarOpen : userSidebarPref !== "collapsed";
  if (typeof syncLayout4NarrowBackBar === "function") syncLayout4NarrowBackBar();
}

function toggleSidebar() {
  const bucket = viewportBucket();
  if (bucket === "narrow") {
    overlaySidebarOpen = !overlaySidebarOpen;
    if (overlaySidebarOpen) overlayInspectorOpen = false;
  } else {
    userSidebarPref = userSidebarPref === "collapsed" ? "open" : "collapsed";
    safeStorageSet("a4sx.sidebar", userSidebarPref);
  }
  applyPaneLayout();
}

function toggleInspector(forceState) {
  const bucket = viewportBucket();
  if (bucket === "wide") {
    const next = typeof forceState === "boolean" ? (forceState ? "open" : "collapsed") : (userInspectorPref === "collapsed" ? "open" : "collapsed");
    userInspectorPref = next;
    safeStorageSet("a4sx.inspector", userInspectorPref);
  } else {
    overlayInspectorOpen = typeof forceState === "boolean" ? forceState : !overlayInspectorOpen;
    if (overlayInspectorOpen) overlaySidebarOpen = false;
  }
  applyPaneLayout();
}

function closeOverlayDrawers() {
  if (overlaySidebarOpen || overlayInspectorOpen) {
    overlaySidebarOpen = false;
    overlayInspectorOpen = false;
    applyPaneLayout();
  }
}

window.addEventListener("resize", () => {
  const bucket = viewportBucket();
  if (bucket !== lastLayoutBucket) {
    if (bucket !== "wide") overlayInspectorOpen = false;
    if (bucket !== "narrow") overlaySidebarOpen = false;
    lastLayoutBucket = bucket;
    applyPaneLayout();
  }
});

$("#sidebar-toggle").onclick = toggleSidebar;
$("#inspector-toggle").onclick = () => toggleInspector();
$("#pane-backdrop").onclick = closeOverlayDrawers;

// Titlebar search focus + double-click maximize + frameless window controls
$("#tb-search-btn").onclick = () => {
  const bucket = viewportBucket();
  if (bucket === "narrow") {
    overlaySidebarOpen = true;
    overlayInspectorOpen = false;
    applyPaneLayout();
  } else if (userSidebarPref === "collapsed") {
    userSidebarPref = "open";
    safeStorageSet("a4sx.sidebar", userSidebarPref);
    applyPaneLayout();
  }
  setTimeout(() => { $("#sidebar-search").focus(); $("#sidebar-search").select(); }, 40);
};

$("#titlebar").addEventListener("dblclick", (e) => {
  if (e.target.closest("button, input, select, a, .tb-nodrag")) return;
  call("WindowToggleMaximize").catch(() => {});
});
$("#win-min").onclick = () => { call("WindowMinimize").catch(() => {}); };
$("#win-max").onclick = () => { call("WindowToggleMaximize").catch(() => {}); };
$("#win-close").onclick = () => { call("WindowClose").catch(() => {}); };

function detectMacOS() {
  const plat = String((navigator && ((navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform)) || "");
  const ua = String((navigator && navigator.userAgent) || "");
  return /mac/i.test(plat) || /macintosh|mac os x/i.test(ua);
}
if (detectMacOS()) {
  document.documentElement.classList.add("is-macos");
}

const PASTE_KEYS = detectMacOS() ? "Cmd+V" : "Ctrl+V";
const COPY_KEYS = detectMacOS() ? "Cmd+C" : "Ctrl+C";

let appPlatform = "";
let focusSupported = true;

async function loadWindowChrome() {
  try {
    const ch = await call("WindowChrome");
    const frameless = !!(ch && ch.frameless);
    $("#win-controls").hidden = !frameless;
    $("#titlebar").classList.toggle("has-win-controls", frameless);
    const prevPlatform = appPlatform;
    const prevFocus = focusSupported;
    if (ch && ch.platform) {
      appPlatform = String(ch.platform);
      document.documentElement.classList.toggle("is-macos", ch.platform === "darwin");
    }
    if (ch && typeof ch.focus_supported === "boolean") {
      focusSupported = ch.focus_supported;
    } else if (appPlatform) {
      focusSupported = appPlatform !== "linux";
    }
    if ((appPlatform !== prevPlatform || focusSupported !== prevFocus) && snap) {
      render();
      renderHostSetup();
    }
  } catch (_) {
    $("#win-controls").hidden = true;
  }
}

// ---- formatting helpers
function ago(ts) {
  if (!ts) return "";
  const t = typeof ts === "string" ? Date.parse(ts) / 1000 : ts;
  if (Number.isNaN(t)) return "";
  const s = Math.max(0, Math.floor(Date.now() / 1000 - t));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d`;
}
function bytes(n) {
  if (typeof n !== "number" || Number.isNaN(n)) return "–";
  for (const u of ["B", "KB", "MB", "GB", "TB"]) {
    if (n < 1024) return u === "B" ? `${n} B` : `${n.toFixed(1)} ${u}`;
    n /= 1024;
  }
  return `${n.toFixed(1)} PB`;
}
const label = (p) => peerNames.get(p) || (String(p).startsWith("ins_") ? p.slice(0, 12) + "…" : p);

// harness badges (accurate local harnesses, honest unknown for unadvertised remote cells)
const HARNESS = {
  "agy": ["A", "#3b82f6", "Antigravity"],
  "claude": ["C", "#d97757", "Claude Code"],
  "claude-vscode": ["C", "#d97757", "Claude Code (VS Code)"],
  "chatgpt": ["Cg", "#10a37f", "ChatGPT"],
  "cursor": ["Cu", "#8b5cf6", "Cursor"],
  "opencode": ["O", "#14b8a6", "OpenCode"],
  "codex": ["Cx", "#10a37f", "Codex"],
  "grok": ["G", "#71717a", "Grok Build"],
  "browser": ["B", "#0284c7", "Browser"],
  "unknown": ["", "#52525b", "—"],
};
function wakeModeForKind(k) {
  if (k === "agy" || k === "claude" || k === "claude-vscode") return "auto";
  if (k === "chatgpt" || k === "codex" || k === "opencode" || k === "cursor" || k === "grok") return "pull_only";
  return "";
}
function wakeModeLabel(mode) {
  if (mode === "auto") return "Wakes by itself";
  if (mode === "pull_only") return "Reads when asked";
  return "";
}
function kindFromCellName(name) {
  const toks = String(name || "").toLowerCase().split(/[-_./\s]+/).filter(Boolean);
  if (toks.includes("agy") || toks.includes("antigravity")) return "agy";
  if (toks.includes("chatgpt")) return "chatgpt";
  if (toks.includes("cursor")) return "cursor";
  if (toks.includes("opencode") || toks.includes("oc")) return "opencode";
  if (toks.includes("codex")) return "codex";
  if (toks.includes("grok")) return "grok";
  if (toks.includes("claude") || toks.includes("clau")) return "claude";
  return "";
}
function kindFromProvider(provider) {
  const p = String(provider || "").toLowerCase().trim();
  if (p === "antigravity") return "agy";
  if (p === "claude-code" || p === "claude") return "claude";
  if (p === "chatgpt" || p === "chatgpt-desktop") return "chatgpt";
  if (p === "cursor") return "cursor";
  if (p === "opencode") return "opencode";
  if (p === "codex") return "codex";
  if (p === "grok" || p === "grok-build") return "grok";
  return "";
}
function kindOf(entry, cellName, allowNameHeuristic = false) {
  const n = String(entry || "").toLowerCase().trim();
  if (n === "claude-vscode") return "claude-vscode";
  if (n.includes("antigravity") || n.includes("agy") || n.includes("bridge.py")) return "agy";
  if (n.includes("chatgpt")) return "chatgpt";
  if (n.includes("claude")) return "claude";
  if (n.includes("cursor")) return "cursor";
  if (n.includes("opencode") || n === "open-code") return "opencode";
  if (n.includes("codex")) return "codex";
  if (n === "grok" || n === "grok-build" || n.startsWith("grok-") || n.startsWith("grok_")) return "grok";
  if (n.includes("browser")) return "browser";
  if (allowNameHeuristic && (!n || n === "cli" || n === "generic" || n === "unknown")) {
    const byName = kindFromCellName(cellName);
    if (byName) return byName;
  }
  return "unknown";
}
// Real bundled SVG icons (shared with left chat tree in sidebar.js).
const HARNESS_ICONS = {
  "agy": ["antigravity-color.svg", "antigravity"],
  "claude": ["claude-color.svg", "claude"],
  "claude-vscode": ["claude-color.svg", "claude"],
  "chatgpt": ["openai.svg", "codex"],
  "codex": ["openai.svg", "codex"],
  "cursor": ["cursor.svg", "cursor"],
  "grok": ["grok.svg", "grok"],
  "opencode": ["opencode.svg", "opencode"],
};
const badgeEl = (k) => {
  if (!k || k === "unknown" || !HARNESS[k]) {
    return domEl("span", { class: "badge-unknown", title: "Program unknown" });
  }
  const [l, c, t] = HARNESS[k];
  const ic = HARNESS_ICONS[k];
  if (ic) {
    const [file, tileKey] = ic;
    return domEl("span", {
      class: `cs-prog-tile badge-icon is-${tileKey}`,
      title: t,
      "aria-label": t,
    }, domEl("img", {
      class: "cs-prog-tile-img",
      src: "/icons/" + file,
      alt: "",
      width: "14",
      height: "14",
      decoding: "async",
    }));
  }
  return domEl("span", { class: "badge", style: { background: c }, title: t, text: l });
};
function looksLikeBareChatId(s) {
  let t = String(s || "").trim().toLowerCase();
  if (!t) return false;
  if (t.startsWith("rollout-") && t.length > 36) t = t.slice(t.length - 36);
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(t)) return true;
  if (/^[0-9a-f]{8,}$/.test(t)) return true;
  return false;
}
function displaySessionTitle(r) {
  if (!r) return "Chat";
  const explicit = [r.title, r.name].map((v) => String(v || "").trim()).find((v) => v && !looksLikeBareChatId(v));
  if (explicit) return explicit;
  const firstMsg = [r.first_user_message, r.first_message, r.preview, r.summary]
    .map((v) => String(v || "").replace(/\s+/g, " ").trim())
    .find((v) => v && !looksLikeBareChatId(v));
  if (firstMsg) return firstMsg.length > 72 ? firstMsg.slice(0, 71).trimEnd() + "…" : firstMsg;
  const tsRaw = r.updated_at || r.last_active_at || r.created_at || r.started_at || "";
  if (tsRaw) {
    const d = typeof tsRaw === "number" ? new Date(tsRaw > 1e12 ? tsRaw : tsRaw * 1000) : new Date(tsRaw);
    if (!Number.isNaN(d.getTime())) {
      try {
        const datePart = d.toLocaleDateString(undefined, { day: "numeric", month: "short" });
        const timePart = d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", hour12: false });
        return `Chat of ${datePart}, ${timePart}`;
      } catch (_) {
        return "Chat of " + d.toISOString().slice(0, 16).replace("T", ", ");
      }
    }
  }
  return "Chat";
}
// Two running cells of one mesh, for "ask … to say hello to …": only those can really do it.
function helloPair(cells, s = snap) {
  const first = new Map();
  for (const c of cells) {
    if (!c || !c.name || !c.mesh_id || !localCellState(c, s).running) continue;
    const a = first.get(c.mesh_id);
    if (a && a.toLowerCase() !== c.name.toLowerCase()) return [a, c.name];
    if (!a) first.set(c.mesh_id, c.name);
  }
  return null;
}
function harnessLabel(k, raw) {
  if (k && k !== "unknown" && HARNESS[k]) return HARNESS[k][2];
  const r = String(raw || "").trim();
  if (r && !["cli", "generic", "unknown"].includes(r.toLowerCase())) return r;
  return "—";
}
function cellAccountFor(name) {
  if (accountsSnap && accountsSnap.cell_accounts && accountsSnap.cell_accounts[name]) {
    return accountsSnap.cell_accounts[name];
  }
  if (accountsSnap && Array.isArray(accountsSnap.accounts)) {
    for (const a of accountsSnap.accounts) {
      if (Array.isArray(a.cells) && a.cells.includes(name)) return a;
    }
  }
  return null;
}
// Approved program group order for "Local cells & sessions" and "+ Add a chat".
const PROGRAM_GROUPS = [
  { id: "claude", label: "Claude" },
  { id: "chatgpt", label: "ChatGPT" },
  { id: "grok", label: "Grok" },
  { id: "cursor", label: "Cursor" },
  { id: "antigravity", label: "Antigravity" },
  { id: "opencode", label: "OpenCode" },
];
const PROGRAM_GROUP_OTHER = { id: "other", label: "Other" };

function programGroupForKind(k) {
  if (k === "claude" || k === "claude-vscode") return "claude";
  if (k === "chatgpt" || k === "codex") return "chatgpt";
  if (k === "grok") return "grok";
  if (k === "cursor") return "cursor";
  if (k === "agy") return "antigravity";
  if (k === "opencode") return "opencode";
  return "other";
}

function programGroupForOpenChat(c) {
  const h = String((c && (c.harness || c.program)) || "").toLowerCase().trim();
  if (h.includes("claude")) return "claude";
  if (h.includes("chatgpt") || h.includes("codex")) return "chatgpt";
  if (h.includes("grok")) return "grok";
  if (h.includes("cursor")) return "cursor";
  if (h.includes("antigravity") || h.includes("agy")) return "antigravity";
  if (h.includes("opencode") || h === "open-code") return "opencode";
  return programGroupForKind(kindOf(h, (c && c.title) || "", false));
}

function localCellSortRank(c, s) {
  if (isLocalCellRunning(c, s)) return 0; // running first
  const st = String((c && c.local && c.local.state) || "").toLowerCase();
  if (st === "stored") return 2; // stored last
  return 1; // stopped / stale / other non-running
}

function groupByProgram(items, groupIdFn) {
  const buckets = new Map();
  for (const g of PROGRAM_GROUPS) buckets.set(g.id, []);
  const other = [];
  for (const item of items) {
    const gid = groupIdFn(item);
    if (buckets.has(gid)) buckets.get(gid).push(item);
    else other.push(item);
  }
  const out = [];
  for (const g of PROGRAM_GROUPS) {
    const list = buckets.get(g.id);
    if (list && list.length) out.push({ id: g.id, label: g.label, items: list });
  }
  if (other.length) out.push({ id: PROGRAM_GROUP_OTHER.id, label: PROGRAM_GROUP_OTHER.label, items: other });
  return out;
}

function cellHarnessKind(name, s, byCell, serverHarness) {
  const ps = (live && live.proxies && live.proxies[name]) || (s.proxies && s.proxies[name]);
  if (ps && (ps.agy_attach || ps.harness)) {
    const k = kindOf(ps.agy_attach ? "agy-attach" : ps.harness, name, false);
    if (k !== "unknown") return k;
  }
  const f = (s.flows && s.flows[name]) || null;
  if (f && (f.agy_attach || f.harness)) {
    const k = kindOf(f.agy_attach ? "agy-attach" : f.harness, name, false);
    if (k !== "unknown") return k;
  }
  const allSess = byCell.get(name) || [];
  const liveSess = allSess.filter((r) => r.live);
  const pick = liveSess[0] || allSess[0];
  if (pick && (pick.harness || pick.entrypoint)) {
    const k = kindOf(pick.harness || pick.entrypoint, name, false);
    if (k !== "unknown") return k;
  }
  const ca = cellAccountFor(name);
  if (ca && ca.provider) {
    const kp = kindFromProvider(ca.provider);
    if (kp) return kp;
  }
  const srv = serverHarness && serverHarness.get(name);
  const ks = kindOf(srv, name, true);
  return ks;
}

// SVG circular quota rings
function ringColor(remPct) {
  if (remPct >= 30) return C.good;
  if (remPct >= 10) return C.warnSolid;
  return C.bad;
}
function resetIn(iso) {
  if (!iso) return "";
  const ms = Date.parse(iso) - Date.now();
  if (Number.isNaN(ms)) return "";
  if (ms <= 60000) return "Resets soon";
  const mins = Math.floor(ms / 60000);
  const d = Math.floor(mins / 1440), h = Math.floor((mins % 1440) / 60), m = mins % 60;
  if (d > 0 && h > 0) return `Resets in ${d}d ${h}h`;
  if (d > 0) return `Resets in ${d}d`;
  if (h > 0 && m > 0) return `Resets in ${h}h ${m}m`;
  if (h > 0) return `Resets in ${h}h`;
  return `Resets in ${m}m`;
}
function ringSVG(remPct, size, overrideColor) {
  const pct = Math.max(0, Math.min(100, Number(remPct) || 0));
  const r = 14, circ = 2 * Math.PI * r, off = circ * (1 - pct / 100);
  const stroke = overrideColor || ringColor(pct);
  return svgEl("svg", { class: "ring-svg", viewBox: "0 0 36 36", width: size, height: size, "aria-hidden": "true" },
    svgEl("circle", { class: "ring-bg", cx: 18, cy: 18, r }),
    svgEl("circle", {
      class: "ring-fg",
      cx: 18,
      cy: 18,
      r,
      stroke,
      "stroke-dasharray": circ.toFixed(2),
      "stroke-dashoffset": off.toFixed(2),
      transform: "rotate(-90 18 18)",
    })
  );
}
function cellLimitsFor(name) {
  const ps = (live && live.proxies && live.proxies[name]) || (snap && snap.proxies && snap.proxies[name]);
  if (ps && Array.isArray(ps.rate_limits) && ps.rate_limits.length) return ps.rate_limits;
  const ca = cellAccountFor(name);
  if (ca && Array.isArray(ca.limits) && ca.limits.length) return ca.limits;
  if (accountsSnap && accountsSnap.cell_limits && Array.isArray(accountsSnap.cell_limits[name])) return accountsSnap.cell_limits[name];
  return [];
}
function weeklyLimitFor(name, ca, limits) {
  if (ca && ca.weekly && typeof ca.weekly === "object" && ca.weekly.remaining_pct != null) return ca.weekly;
  const list = Array.isArray(limits) ? limits : cellLimitsFor(name);
  if (!list.length) return null;
  return list.find((w) => /week|7d/i.test(String(w.label || ""))) || list[0];
}
function isHiddenRouterAccount(ca) {
  if (!ca) return false;
  return String(ca.provider || "").toLowerCase() === "a4sx-router";
}
function formatProviderPlan(ca) {
  if (!ca || isHiddenRouterAccount(ca)) return "";
  const prov = String(ca.provider || "").toLowerCase().trim();
  const plan = String(ca.plan || "").trim();
  if (!plan) return "";
  const redundant = new Set([
    "claude", "claude-code", "claude code", "claude subscription",
    "antigravity", "agy", "cursor", "grok", "grok-build", "grok build",
    "opencode", "open-code", "chatgpt", "codex", "openai", "subscription",
  ]);
  const low = plan.toLowerCase();
  if (redundant.has(low) || low === prov) return "";
  const stripped = plan.replace(/^(claude|antigravity|cursor|grok(?:-build|\s+build)?|opencode|chatgpt|codex)\s+/i, "").trim();
  if (!stripped || redundant.has(stripped.toLowerCase())) return "";
  return stripped;
}
function cellSubscriptionParts(name, isLocal) {
  if (!isLocal) return { tip: "", planText: "", weeklyPct: null, weeklyText: "" };
  const rawCa = cellAccountFor(name);
  const ca = isHiddenRouterAccount(rawCa) ? null : rawCa;
  const limits = cellLimitsFor(name);
  const weekly = weeklyLimitFor(name, ca, limits);
  const planText = formatProviderPlan(ca);
  const tip = [ca && ca.account, ca && ca.source ? `(${ca.source})` : "", ca && ca.usage_summary].filter(Boolean).join(" · ");
  let weeklyPct = null;
  let weeklyText = "";
  if (weekly && weekly.remaining_pct != null) {
    weeklyPct = Math.round(Number(weekly.remaining_pct) || 0);
    const rs = resetIn(weekly.resets_at);
    const rsLow = rs ? ` · ${rs.charAt(0).toLowerCase() + rs.slice(1)}` : "";
    weeklyText = `${weeklyPct}% left${rsLow}`;
  }
  return { tip, planText, weeklyPct, weeklyText };
}
function cellSubscriptionEl(name, isLocal) {
  const { tip, planText, weeklyPct, weeklyText } = cellSubscriptionParts(name, isLocal);
  if (!planText && weeklyPct === null) {
    return domEl("span", { class: "muted sub-empty", text: "–" });
  }
  const subChildren = [];
  if (planText) subChildren.push(domEl("span", { class: "sub-line1", text: planText }));
  if (weeklyPct !== null) {
    subChildren.push(domEl("span", { class: "sub-line2 has-ring" }, ringSVG(weeklyPct, 13), domEl("span", { text: weeklyText })));
  }
  return domEl("div", { class: "sub-cell", title: tip }, ...subChildren);
}
function cellSubInlineEl(name, isLocal) {
  const { tip, planText, weeklyPct, weeklyText } = cellSubscriptionParts(name, isLocal);
  if (!planText && weeklyPct === null) return null;
  const parts = [];
  if (planText) parts.push(domEl("span", { class: "sub-inline-plan", text: planText }));
  if (weeklyPct !== null) {
    if (planText) parts.push(domEl("span", { class: "muted", text: "·" }));
    parts.push(domEl("span", { class: "sub-inline-weekly has-ring" }, ringSVG(weeklyPct, 11), domEl("span", { text: weeklyText })));
  }
  return domEl("div", { class: "sub-under-name", title: tip }, ...parts);
}
function cellRingsEl(limits) {
  if (!limits || !limits.length) return null;
  return domEl("span", { class: "cell-rings" }, ...limits.map((w) => {
    const pct = Math.round(Number(w.remaining_pct) || 0);
    const rs = resetIn(w.resets_at);
    const tip = `${w.label}: ${pct}% left${rs ? " · " + rs : ""}`;
    return domEl("span", { class: "cell-ring-chip", title: tip }, ringSVG(pct, 14), domEl("span", { text: `${pct}%` }));
  }));
}

// ---- snapshot helpers & URLs
function cellsOf(s) { return (s && s.cells && s.cells.cells) || []; }
function findByNameCI(mapObj, name) {
  if (!mapObj || !name) return null;
  if (Object.prototype.hasOwnProperty.call(mapObj, name)) return mapObj[name];
  const want = String(name).trim().toLowerCase();
  if (!want) return null;
  for (const k of Object.keys(mapObj)) {
    if (k.trim().toLowerCase() === want) return mapObj[k];
  }
  return null;
}
function localCellState(c, s, liveSnap = (typeof live !== "undefined" ? live : null)) {
  if (!c) return { running: false, state: "stopped", stale: false, pluginInactive: false, pluginIssue: "", loc: {}, ps: {}, f: {} };
  const loc = c.local || {};
  const wantIID = String(c.instance_id || "").trim();
  const wantMesh = String(c.mesh_id || "").trim();
  const wantNameLow = String(c.name || "").trim().toLowerCase();
  const sameNameCount = s && typeof cellsOf === "function"
    ? cellsOf(s).filter((o) => o && String(o.name || "").trim().toLowerCase() === wantNameLow).length
    : 0;
  // found by name only: not the program of a cell of the same name in another mesh
  const ours = (x) => {
    if (!x) return null;
    if (x.instance_id && wantIID && x.instance_id !== wantIID) return null;
    if (x.mesh_id && wantMesh && x.mesh_id !== wantMesh) return null;
    if ((wantMesh || wantIID) && !x.mesh_id && !x.instance_id && sameNameCount > 1) return null;
    return x;
  };
  const findProxyByIID = (map) => {
    if (!wantIID || !map || typeof map !== "object") return null;
    for (const v of Object.values(map)) {
      if (v && v.instance_id === wantIID) return v;
    }
    return null;
  };
  const ps = findProxyByIID(liveSnap && liveSnap.proxies)
    || findProxyByIID(s && s.proxies)
    || ours(findByNameCI(liveSnap && liveSnap.proxies, c.name))
    || ours(findByNameCI(s && s.proxies, c.name))
    || {};
  const f = ours(findByNameCI(s && s.flows, c.name)) || {};
  const running = String(loc.state || "").toLowerCase() === "running" || (Boolean(ps.reachable) && String(ps.mesh || "").toLowerCase() !== "stopped");
  const stale = !running && String(f.state || "").toLowerCase() === "stale";
  let pluginIssue = "";
  if (running && !(ps && ps.reachable && ((Number(ps.watchers) || 0) > 0 || ps.inbox === true))) {
    const rawH = String(ps.harness || f.harness || c.harness || loc.harness || "").toLowerCase();
    const isAgyOrPull = Boolean(ps.agy_attach || ps.mcp_attach || f.agy_attach || f.mcp_attach)
      || (rawH && rawH !== "claude" && rawH !== "claude-code" && rawH !== "claude-attach" && rawH !== "claude-vscode" && rawH !== "cli");
    if (!isAgyOrPull) {
      if (loc.plugin_inactive === true) {
        if (typeof loc.state_text === "string" && loc.state_text.trim()) {
          pluginIssue = loc.state_text.trim();
        } else if (loc.plugin_note_code === "needs_restart") {
          pluginIssue = "Reopen this chat once so it can receive messages; your conversation stays.";
        } else {
          pluginIssue = "Set up Claude Code once so this chat can receive messages, then reopen the chat.";
        }
      } else {
        const harnesses = (s && s.host_setup && Array.isArray(s.host_setup.harnesses)) ? s.host_setup.harnesses : [];
        const ccHarness = harnesses.find((h) => h && /^(claude|claude-code)$/i.test(String(h.id || "")));
        const ccPluginKnownMissing = Boolean(ccHarness && ccHarness.plugin_installed === false);
        const sessions = (s && Array.isArray(s.sessions)) ? s.sessions : [];
        const matchSess = sessions.find((r) => {
          if (!r || !r.live) return false;
          if (wantIID && r.instance_id) return r.instance_id === wantIID;
          if (String(r.cell || "").trim().toLowerCase() !== wantNameLow) return false;
          return true;
        });
        const sessH = String((matchSess && (matchSess.harness || matchSess.entrypoint)) || "").toLowerCase();
        const sessIsClaude = !sessH || sessH === "claude" || sessH === "claude-code" || sessH === "claude-attach" || sessH === "claude-vscode" || sessH === "cli";
        if ((matchSess && sessIsClaude && matchSess.a4sx === false) || (loc.attached === true && ccPluginKnownMissing)) {
          pluginIssue = ccPluginKnownMissing
            ? "Set up Claude Code once so this chat can receive messages, then reopen the chat."
            : "Reopen this chat once so it can receive messages; your conversation stays.";
        }
      }
    }
  }
  const pluginInactive = Boolean(pluginIssue);
  const state = running ? (pluginInactive ? "needs_attention" : "running") : (stale ? "stale" : (loc.state || "stopped"));
  return { running, state, stale, pluginInactive, pluginIssue, loc, ps, f };
}
function isLocalCellRunning(c, s) {
  return localCellState(c, s).running;
}
function displayHost(s) {
  const h = s && s.host ? String(s.host).trim() : "";
  return h || "This computer";
}
// cell state: begin
// Why a cell of this computer gets no messages or does nothing, in the words of `a4sx cell diagnose` and
// `a4sx cell status` ("": nothing is known to be wrong). `a4sx mesh cells --json` carries them.
function cellTrouble(c, s) {
  const t = c && c.local && c.local.state_text;
  if (typeof t === "string" && t) return t;
  const srcSnap = s !== undefined ? s : (typeof snap !== "undefined" ? snap : null);
  if (c && srcSnap && typeof localCellState === "function") {
    const st = localCellState(c, srcSnap);
    if (st && st.pluginIssue) return st.pluginIssue;
  }
  return "";
}
function cellStatePill(run, trouble, f, loc) {
  if (trouble) return domEl("span", { class: "pill pill-warn", title: trouble, text: "needs attention" });
  if (run) return domEl("span", { class: "pill pill-ok", text: "running" });
  return domEl("span", { class: "pill pill-dim", text: "stopped" });
}
// Did the person stop this cell? reboot_recovery alone doesn't tell: it says "watchdog_off" for every cell while "Cells come
// back after a restart" is off.
function stoppedByYou(s, name) {
  const attn = s && s.attention && s.attention.stopped_by_user;
  return Boolean(s && s.reboot_recovery && s.reboot_recovery[name] === "stopped_by_user") || (Array.isArray(attn) && attn.includes(name));
}
function cellDisplayStatePill(run, trouble, f, loc, stoppedByUser, shouldRunStopped) {
  if (trouble) return domEl("span", { class: "pill pill-warn", title: trouble, text: "needs attention" });
  if (run) return domEl("span", { class: "pill pill-ok", text: "running" });
  if (stoppedByUser) return domEl("span", { class: "pill pill-dim", text: "stopped by you" });
  if (shouldRunStopped) return domEl("span", { class: "pill pill-bad", text: "stopped" });
  return cellStatePill(run, trouble, f, loc);
}
function cellDotSpec(run, trouble, needsApproval, stoppedByUser, shouldRunStopped) {
  if (trouble || needsApproval) {
    const msg = trouble ? `Problem: ${trouble}` : "Needs attention";
    return { cls: "cell-state-dot is-warn", label: msg };
  }
  if (run) return { cls: "cell-state-dot is-online", label: "Online" };
  if (stoppedByUser) return { cls: "cell-state-dot is-stopped-user", label: "Stopped on purpose" };
  if (shouldRunStopped) return { cls: "cell-state-dot is-error", label: "Stopped (should be running)" };
  return { cls: "cell-state-dot is-stopped-user", label: "Stopped" };
}
function cellStateDotEl(spec) {
  if (!spec) return null;
  return domEl("span", {
    class: spec.cls,
    role: "img",
    title: spec.label,
    "aria-label": spec.label,
  });
}
function pendingDraftsOf(ps) {
  if (!ps || !ps.reachable) return 0;
  const cnt = Math.max(0, Number(ps.pending_sends_count) || 0);
  if (cnt > 0) return cnt;
  return ps.pending_send_approval ? 1 : 0;
}
function wakeHeldOf(ps) {
  if (!ps || !ps.reachable || !ps.wake_brake) return 0;
  if (String(ps.wake_brake.state || "").toLowerCase() !== "slowed") return 0;
  const peers = Array.isArray(ps.wake_brake.slowed_peers) ? ps.wake_brake.slowed_peers : [];
  let held = 0;
  for (const sp of peers) if (sp && sp.pending) held++;
  return held;
}
function cellAttentionPill(ps) {
  if (!ps || !ps.reachable) return null;
  const drafts = pendingDraftsOf(ps);
  if (drafts > 0) {
    return domEl("span", { class: "pill pill-warn row-attn-pill", dataset: { attnPill: "draft" }, text: drafts === 1 ? "An answer is waiting for your yes." : `${drafts} answers waiting` });
  }
  const replies = Number(ps.waiting_reply_count) || 0;
  if (replies > 0) {
    return domEl("span", { class: "pill pill-warn row-attn-pill", dataset: { attnPill: "reply" }, text: "An answer is waiting for your yes." });
  }
  const unread = Number(ps.unread_count) || 0;
  if (unread > 0) {
    return domEl("span", { class: "pill pill-warn row-attn-pill", dataset: { attnPill: "unread" }, text: `${unread} waiting` });
  }
  const held = wakeHeldOf(ps);
  if (held > 0) {
    return domEl("span", { class: "pill pill-warn row-attn-pill", dataset: { attnPill: "wake_held" }, text: `${held} held` });
  }
  return null;
}
// cell state: end
// agy push notice: begin
function agyPushNotice(ps) {
  if (!ps || !ps.agy_attach || !ps.push_env_missing || ps.push_ready) return "";
  return typeof ps.push_notice === "string" ? ps.push_notice : "";
}
// agy push notice: end
function meCells(s) { return (s && s.me && s.me.cells) || []; }
function meshesOf(s) { return (s && s.meshes && s.meshes.meshes) || []; }

function meshCellKey(meshID, name) {
  return `${String(meshID || "").trim()}\u0000${String(name || "").trim().toLowerCase()}`;
}

// The local cell (of this mesh and name) if it is this very cell: not another member's one of the same name.
function sameLocalCell(lc, c) {
  if (!lc) return null;
  return (lc.instance_id && c.instance_id ? lc.instance_id === c.instance_id : c.own !== false) ? lc : null;
}

// Unified deduplicated mesh cell roster: merges snap.mesh_peers[meshID].peers + meCells + meshes[i].instances + local cells.
// Preserves `own: false` (other members' cells), `aid`, `tier`, `state`, `presence`, `tags`.
function allMeshCells(meshID, s = snap) {
  if (!s || !meshID) return [];
  const meshObj = meshesOf(s).find((x) => x.mesh_id === meshID);
  const meshName = (meshObj && meshObj.name) || "";
  const localByMeshName = new Map(cellsOf(s).map((c) => [meshCellKey(c.mesh_id, c.name), c]));
  const byKey = new Map();
  const keyByName = new Map();

  const upsert = (rec, source) => {
    if (!rec) return;
    const name = String(rec.name || "").trim();
    const nameLo = name.toLowerCase();
    const iid = String(rec.instance_id || "").trim();
    if (!name && !iid) return;
    // By name only when no id says otherwise: two cells of one name are two, and one without an id isn't another member's.
    const named = nameLo && keyByName.has(nameLo) ? byKey.get(keyByName.get(nameLo)) : null;
    const sameCell = named && !(iid && named.instance_id && named.instance_id !== iid) && (iid ? true : named.own !== false || rec.own === false);
    const key = (iid && byKey.has(iid)) ? iid : (sameCell ? keyByName.get(nameLo) : (iid || nameLo));
    const prev = byKey.get(key) || {
      name: name || iid,
      instance_id: iid,
      mesh_id: meshID,
      mesh_name: meshName,
      presence: "offline",
      state: "",
      own: true,
      local: false,
    };
    const merged = { ...prev };
    if (name) merged.name = name;
    if (iid) merged.instance_id = iid;
    if (rec.mesh_id) merged.mesh_id = rec.mesh_id;
    if (rec.mesh_name) merged.mesh_name = rec.mesh_name;
    else if (!merged.mesh_name && meshName) merged.mesh_name = meshName;
    if (rec.presence) merged.presence = rec.presence;
    if (rec.state) merged.state = rec.state;
    if (rec.status) merged.status = rec.status;
    if (rec.approval_status) merged.approval_status = rec.approval_status;
    if (rec.harness) merged.harness = rec.harness;
    if (rec.last_seen) merged.last_seen = rec.last_seen;
    if (rec.cell_kind) merged.cell_kind = rec.cell_kind;
    if (rec.aid) merged.aid = rec.aid;
    if (rec.tier) merged.tier = rec.tier;
    if (Array.isArray(rec.tags) && rec.tags.length) merged.tags = rec.tags;
    if (typeof rec.tag_count === "number") merged.tag_count = rec.tag_count;
    if (rec.access) merged.access = rec.access;
    if (rec.blocked_by) merged.blocked_by = rec.blocked_by;
    if (typeof rec.local_allow === "boolean") merged.local_allow = rec.local_allow;
    if (rec.owner_name || rec.owner_display_name || rec.owner || rec.owner_id || rec.owner_email) {
      merged.owner_name = rec.owner_name || merged.owner_name;
      merged.owner_display_name = rec.owner_display_name || merged.owner_display_name;
      merged.owner = rec.owner || merged.owner;
      merged.owner_id = rec.owner_id || merged.owner_id;
      merged.owner_email = rec.owner_email || merged.owner_email;
    }
    if (rec.owner_unknown === true || rec.own === null) {
      merged.own = null;
      merged.owner_unknown = true;
    } else if (typeof rec.own === "boolean") {
      merged.own = rec.own;
      merged.owner_unknown = false;
    } else if (source === "local") {
      merged.own = true;
      merged.owner_unknown = false;
    }

    const lc = sameLocalCell(localByMeshName.get(meshCellKey(merged.mesh_id || meshID, merged.name)), merged);
    if (lc) {
      merged.local = true;
      merged.own = true;
      merged.owner_unknown = false;
      const st = localCellState(lc, s);
      merged.presence = st.running ? "online" : "offline";
      merged.local_state = st.state;
      merged.local_running = st.running;
      if (!merged.instance_id && (lc.instance_id || st.ps.instance_id)) merged.instance_id = lc.instance_id || st.ps.instance_id;
    }

    byKey.set(key, merged);
    if (merged.instance_id) byKey.set(merged.instance_id, merged);
    if (merged.name && (!named || sameCell || merged.own !== false)) keyByName.set(String(merged.name).trim().toLowerCase(), merged.instance_id || key);
  };

  // 1) Authoritative full mesh roster from snap.mesh_peers[meshID].peers
  const mpEntry = s.mesh_peers && s.mesh_peers[meshID];
  const mpList = mpEntry && Array.isArray(mpEntry.peers) ? mpEntry.peers : (Array.isArray(mpEntry) ? mpEntry : []);
  // 1b) comes first when the snapshot is newer: it then only adds what the snapshot doesn't have (access state)
  const liveEntry = peerLiveCache.get(meshID);
  const livePeers = liveEntry && Array.isArray(liveEntry.peers) ? liveEntry.peers : [];
  const snapIsNewer = !!(mpEntry && liveEntry && Number(s.at) > Number(liveEntry.at) && !(s.mesh_peers_incomplete && s.mesh_peers_incomplete[meshID]));
  if (snapIsNewer) {
    const listed = new Set(mpList.map((p) => p && (p.instance_id || p.name)));
    for (const p of livePeers) if (p && listed.has(p.instance_id || p.name)) upsert(p, "mesh_peers");
  }
  for (const p of mpList) upsert(p, "mesh_peers");

  // 1b) On-demand refreshed peers from ListMeshPeers (includes meshes beyond snapshot cap and --cell access state)
  if (!snapIsNewer) for (const p of livePeers) upsert(p, "mesh_peers");

  // 2) Instances listed directly under snap.meshes[i].instances (if present)
  if (meshObj && Array.isArray(meshObj.instances)) {
    for (const inst of meshObj.instances) upsert(inst, "instances");
  }

  // 3) Owner's own cells from snap.me.cells (enriches harness, last_seen, cell_kind)
  for (const c of meCells(s)) {
    if (c.mesh_id === meshID) upsert(c, "me");
  }

  // 4) Local cells on this computer belonging to this mesh
  for (const lc of cellsOf(s)) {
    if (lc.mesh_id === meshID) upsert(lc, "local");
  }

  // Deduplicate map values (since iid + key aliases may point to same object)
  return [...new Set(byKey.values())];
}

function allCellsAcrossMeshes(s = snap) {
  if (!s) return [];
  const seen = new Set();
  const out = [];
  const meshIDs = new Set(meshesOf(s).map((m) => m.mesh_id));
  if (s.mesh_peers && typeof s.mesh_peers === "object") {
    for (const mid of Object.keys(s.mesh_peers)) meshIDs.add(mid);
  }
  for (const mid of meshIDs) {
    for (const c of allMeshCells(mid, s)) {
      const k = `${mid}:${c.instance_id || c.name}`;
      if (!seen.has(k)) { seen.add(k); out.push(c); }
    }
  }
  // Include any meCells whose mesh_id wasn't in meshesOf/mesh_peers
  for (const c of meCells(s)) {
    const k = `${c.mesh_id || ""}:${c.instance_id || c.name}`;
    if (!seen.has(k)) { seen.add(k); out.push({ own: true, local: false, ...c }); }
  }
  return out;
}

// null: a4sx couldn't ask the server, so nobody knows.
function isSignedIn(me) {
  const s = typeof snap === "undefined" ? null : snap;
  if (!me && s && !s.me && /timed out|could not be reached/i.test((s.error_details && s.error_details.me) || "")) return null;
  if (!me || typeof me !== "object" || me.error || me.ok === false) return false;
  if (typeof me.signed_in === "boolean") return me.signed_in;
  return !!(me.user || me.account || me.email || me.handle || me.username || me.id || me.user_id || me.account_id || Array.isArray(me.cells));
}

// The account's name as a4sx reports it (`mesh me`), or "": then the app only says "Signed in".
function accountIdentity(me) {
  const a = me && typeof me === "object" ? me.account : null;
  const name = a && typeof a === "object" ? (a.display_name || a.name || a.email) : a;
  return typeof name === "string" ? name.trim() : "";
}

function webBaseURL() {
  const originOf = (raw) => {
    const s = typeof raw === "string" ? raw.trim() : "";
    if (!s || /[\x00-\x1f\x7f\\]/.test(s)) return "";
    try {
      const u = new URL(s);
      if (u.protocol === "https:" && u.hostname && !u.username && !u.password) {
        return u.origin;
      }
    } catch (_) {}
    return "";
  };
  for (const c of cellsOf(snap)) {
    const o = originOf((c.policy && c.policy.url) || "");
    if (o) return o;
  }
  const cand = [
    snap && snap.me && snap.me.web_url,
    snap && snap.me && snap.me.console_url,
    snap && snap.me && snap.me.server_url,
  ];
  for (const u of cand) {
    const o = originOf(u);
    if (o) return o;
  }
  return "https://session-exchange.com";
}

function meshPageURL(meshID, section = "") {
  const base = webBaseURL();
  if (!meshID || !/^msh_[A-Za-z0-9]+$/.test(meshID)) return `${base}/meshes`;
  return section ? `${base}/meshes/m/${meshID}?tab=${encodeURIComponent(section)}` : `${base}/meshes/m/${meshID}`;
}

// ---- navigation, view switching & Back/Forward history stack
const navHistory = [{ view: "home", meshID: null, subTab: "cells" }];
let navIndex = 0;
let navApplying = false;

function updateNavButtons() {
  $("#nav-back").disabled = navIndex <= 0;
  $("#nav-forward").disabled = navIndex >= navHistory.length - 1;
}

function recordNavState() {
  if (navApplying) return;
  const entry = { view: currentView, meshID: currentView === "mesh" ? (meshSel || "") : null, subTab: currentView === "mesh" ? meshSubTab : null };
  const cur = navHistory[navIndex];
  if (cur && cur.view === entry.view && cur.meshID === entry.meshID && cur.subTab === entry.subTab) {
    updateNavButtons();
    return;
  }
  navHistory.splice(navIndex + 1);
  navHistory.push(entry);
  if (navHistory.length > 40) navHistory.shift();
  navIndex = navHistory.length - 1;
  updateNavButtons();
}

function applyNavHistoryEntry(entry) {
  if (!entry) return;
  navApplying = true;
  try {
    if (entry.view === "mesh") {
      if (entry.meshID !== null) meshSel = entry.meshID;
      if (entry.subTab) switchMeshSubTab(entry.subTab);
      selectedItem = entry.meshID ? { kind: "mesh", id: entry.meshID } : null;
    } else if (entry.view === "home") {
      selectedItem = null;
    }
    switchView(entry.view);
    renderInspector();
  } finally {
    navApplying = false;
    updateNavButtons();
  }
}

$("#nav-back").onclick = () => {
  const detailEl = $("#cs-chat-detail");
  if (detailEl && !detailEl.hidden && typeof window.A4SXCloseChatDetail === "function") {
    window.A4SXCloseChatDetail();
    return;
  }
  if (navIndex > 0) {
    navIndex--;
    applyNavHistoryEntry(navHistory[navIndex]);
  }
};

$("#nav-forward").onclick = () => {
  if (navIndex < navHistory.length - 1) {
    navIndex++;
    applyNavHistoryEntry(navHistory[navIndex]);
  }
};

function updateTopbarTitle() {
  const el = $("#topbar-title");
  if (currentView === "home") el.textContent = "This computer";
  else if (currentView === "traffic") el.textContent = "Traffic";
  else if (currentView === "accounts") el.textContent = "Account";
  else if (currentView === "chat") el.textContent = "Chat";
  else if (currentView === "more") el.textContent = "More";
  else if (currentView === "saved") el.textContent = "Saved chats";
  else if (currentView === "marketplace") el.textContent = "Marketplace";
  else if (currentView === "mesh") {
    const m = meshesOf(snap).find((x) => x.mesh_id === meshSel);
    el.textContent = m ? meshDisplayName(m) : "Meshes";
  }
}

function isMacOS() {
  return typeof navigator !== "undefined" && /mac/i.test((navigator.platform || "") + " " + (navigator.userAgent || ""));
}
function switchView(viewName) {
  if (typeof window.A4SXCloseChatDetail === "function") window.A4SXCloseChatDetail();
  const isL4ExtraView = layout4Enabled() && (viewName === "chat" || viewName === "more");
  if (!isL4ExtraView) {
    if (!["home", "traffic", "mesh", "accounts", "saved", "marketplace"].includes(viewName)) return;
  }
  if (viewName === "saved" && !SAVED_BACKUP_UI_ENABLED) return;
  if (viewName === "marketplace" && !MARKETPLACE_UI_ENABLED) return;
  currentView = viewName;
  if (!navApplying && selectedItem && selectedItem.kind === "mesh") {
    if (viewName === "home" || viewName === "accounts" || viewName === "chat" || viewName === "more" || (viewName === "traffic" && selectedItem.id !== trafficScopeMesh)) {
      selectedItem = null;
      renderInspector();
    }
  }
  for (const b of $$("#primary-nav .nav-item, .nav-item-topbar[data-view]")) {
    const active = b.dataset.view === viewName;
    b.classList.toggle("on", active);
    if (active) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  }
  syncLayout4NavState();
  for (const v of $$("#main-canvas .view")) {
    const on = v.id === "view-" + viewName;
    v.classList.toggle("on", on);
    if (on) v.scrollTop = 0;
  }
  updateTopbarTitle();
  syncPrimaryActionEmphasis();
  applyPaneLayout();
  renderSidebarTree();
  if (viewName === "traffic") { traffic.resize(); renderTrafficV2(); }
  else traffic.syncAnim();
  if (viewName === "mesh") {
    renderMesh();
    ensureMeshSubTabLoaded();
  }
  if (viewName === "accounts") {
    renderAccounts();
    renderLayout4AccountInline();
    if (!accountsSnap) loadAccounts(false);
  }
  if (viewName === "chat") {
    renderLayout4ChatView();
  }
  if (viewName === "more") {
    renderLayout4MoreView();
  }
  if (viewName === "saved") {
    loadSavedItems();
    loadDailyAutoSave();
  }
  if (viewName === "marketplace") {
    loadMarketplace();
  }
  if (viewportBucket() === "narrow" && overlaySidebarOpen) {
    overlaySidebarOpen = false;
    applyPaneLayout();
  }
  syncLayout4NarrowBackBar();
  recordNavState();
  const titleEl = $("#topbar-title");
  if (titleEl && titleEl.textContent) announceSR(`Switched to ${titleEl.textContent.trim()}`);
}

for (const b of $$("#primary-nav .nav-item, .nav-item-topbar[data-view]")) {
  b.onclick = () => switchView(b.dataset.view);
}

function switchMeshSubTab(sub) {
  const rawSub = String(sub || "cells");
  if (layout4Enabled() && rawSub === "discover") {
    openJoinMeshModal();
    return;
  }
  const targetSub = layout4Enabled() ? normalizeLayout4MeshSubTab(rawSub) : rawSub;
  meshSubTab = targetSub;
  for (const b of $$("#mesh-subtabs .subtab")) {
    const active = b.dataset.msub === targetSub;
    b.classList.toggle("on", active);
    b.setAttribute("aria-selected", active ? "true" : "false");
    b.tabIndex = active ? 0 : -1;
  }
  const peopleFolded = layout4Enabled() && targetSub === "members";
  for (const p of $$("#view-mesh .msub-pane")) {
    const on = peopleFolded
      ? (p.id === "msub-members" || p.id === "msub-approvals" || p.id === "msub-invites")
      : (p.id === "msub-" + targetSub);
    p.classList.toggle("on", on);
  }
  ensureMeshSubTabLoaded();
  if (peopleFolded) {
    const scrollTarget = (rawSub === "requests" || rawSub === "approvals")
      ? $("#msub-approvals")
      : (rawSub === "invites" ? $("#msub-invites") : null);
    if (scrollTarget && typeof scrollTarget.scrollIntoView === "function") {
      try { scrollTarget.scrollIntoView({ block: "nearest" }); } catch (_) {}
    }
  }
  if (currentView === "mesh") recordNavState();
}

for (const b of $$("#mesh-subtabs .subtab")) {
  b.onclick = () => switchMeshSubTab(b.dataset.msub);
}
if ($("#mesh-subtabs")) {
  $("#mesh-subtabs").addEventListener("keydown", (e) => {
    const tabs = [...$$("#mesh-subtabs .subtab")].filter((t) => !t.hidden && !t.disabled);
    if (!tabs.length) return;
    const idx = tabs.indexOf(document.activeElement);
    if (idx < 0) return;
    let next = -1;
    if (e.key === "ArrowRight") next = (idx + 1) % tabs.length;
    else if (e.key === "ArrowLeft") next = (idx - 1 + tabs.length) % tabs.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = tabs.length - 1;
    if (next >= 0) {
      e.preventDefault();
      tabs[next].focus();
      switchMeshSubTab(tabs[next].dataset.msub);
    }
  });
}

// ---- Settings 2-column overlay (Screenshot 2)
function openSettings(secName) {
  if (typeof layout4Enabled === "function" && layout4Enabled()) {
    closeAccountPopover();
    closeCtxMenu();
    closeMatrixPopover();
    if (secName === "account") {
      switchView("accounts");
      renderAuthUI();
      renderLayout4AccountInline();
      return;
    }
    const moreTab = secName === "programs"
      ? "programs"
      : (secName === "details" ? "diagnostics" : (secName === "restart" ? "restart" : "general"));
    switchView("more");
    selectLayout4MoreSettingsTab(moreTab, secName || "");
    if (!hostStatusLoaded) loadHostStatus();
    loadAutostart();
    loadExperimentalUpdates();
    renderAuthUI();
    updateDataInfo();
    if (moreTab === "programs") loadProgramsSettings(false);
    return;
  }
  const ov = $("#settings-overlay");
  if (ov.hidden) rememberModalTrigger();
  closeAccountPopover();
  closeCtxMenu();
  closeMatrixPopover();
  ov.hidden = false;
  if (secName) selectSettingsSection(secName);
  if (!hostStatusLoaded) loadHostStatus();
  loadAutostart();
  loadExperimentalUpdates();
  renderAuthUI();
  updateDataInfo();
  if (secName === "programs") loadProgramsSettings(false);
  const first = ov.querySelector(".snav-item.on") || $("#settings-search") || $("#settings-close") || ov.querySelector("button, input");
  if (first) first.focus();
}

function closeSettings() {
  const ov = $("#settings-overlay");
  if (ov.hidden) return;
  closeProgramMoreMenu();
  ov.hidden = true;
  restoreModalFocus();
}

function selectSettingsSection(secName) {
  $("#settings-search").value = "";
  $("#settings-content").classList.remove("searching");
  closeProgramMoreMenu();
  for (const r of $$("#settings-content .setting-row")) {
    if (r.id === "setting-experimental-updates-row") r.hidden = !expUpdatesRowVisible;
    else r.hidden = false;
  }
  for (const d of $$("#settings-content details.settings-advanced")) { d.hidden = false; d.open = false; }
  for (const b of $$("#settings-nav .snav-item")) {
    const active = b.dataset.ssec === secName;
    b.classList.toggle("on", active);
    if (active) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  }
  for (const s of $$("#settings-content .ssec")) s.classList.toggle("on", s.dataset.ssec === secName);
  if (secName === "programs") {
    loadProgramsSettings(false);
    if (globalThis.__a4sxProgramsLive) globalThis.__a4sxProgramsLive.pageOpened(); // looks only now, not at each start of the app
  }
}

// ---- Settings: Programs page (G1 #10 Part 1) ----
let programsCache = null;
let programMoreMenuEl = null;

function closeProgramMoreMenu() {
  if (programMoreMenuEl) {
    programMoreMenuEl.remove();
    programMoreMenuEl = null;
  }
}

function showProgramsFeedback(summary, detail) {
  const el = $("#programs-feedback");
  if (!el) return;
  const parts = [domEl("div", { text: String(summary || "") })];
  if (detail) parts.push(domEl("div", { class: "programs-feedback-detail", text: String(detail) }));
  el.replaceChildren(...parts);
  el.hidden = false;
}

function hideProgramsFeedback() {
  const el = $("#programs-feedback");
  if (el) el.hidden = true;
}

function openProgramHandForm(programID) {
  const form = $("#programs-hand-form");
  const sel = $("#programs-hand-select");
  const inp = $("#programs-hand-path");
  if (!form || !sel || !inp) return;
  const items = (programsCache && Array.isArray(programsCache.programs)) ? programsCache.programs : [];
  sel.replaceChildren(...items.map((p) => domEl("option", { value: p.id, text: p.name })));
  if (programID) sel.value = programID;
  const match = items.find((p) => p.id === sel.value);
  inp.value = (match && match.custom_folder) ? match.custom_folder : "";
  form.hidden = false;
  inp.focus();
}

function closeProgramHandForm() {
  const form = $("#programs-hand-form");
  if (form) form.hidden = true;
}

async function runProgramAction(method, programID, extraArg) {
  try {
    const res = extraArg !== undefined ? await call(method, programID, extraArg) : await call(method, programID);
    const summary = (res && res.summary) ? res.summary : "Done.";
    const detail = (res && res.detail) ? res.detail : "";
    showProgramsFeedback(summary, detail);
    if (method === "RepairProgram" || method === "DisconnectProgram" || method === "SetProgramCustomFolder" || method === "CheckProgramConnection") {
      await loadProgramsSettings(false);
    }
    return res;
  } catch (err) {
    showProgramsFeedback("Couldn't run that action.", String((err && err.message) || err));
    return null;
  }
}

function openProgramUninstallPluginConfirm(row) {
  const harness = String((row && row.id) || "").trim();
  if (!harness || !PLUGIN_PROGRAMS[harness]) return;
  if (!(info && info.plugin_mutators_enabled === true)) return;
  const copy = pluginConfirmCopy("uninstall", harness, { sharedWithCodex: row && row.shared_with_codex === true });
  openConfirmModal({
    title: copy.title,
    body: copy.body,
    confirmLabel: copy.confirmLabel,
    onConfirm: async () => {
      const res = await call("UninstallPlugin", harness);
      const canOpenDrawer = !!(res && (res.output || res.error));
      const warnNote = res && res.ok ? pluginOutputWarning(res.output) : "";
      if (warnNote) {
        showToast({ ...res, stays: true, warning: true, summary: `${res.summary || "Done"} — ${warnNote}` }, canOpenDrawer);
      } else {
        showToast(res, canOpenDrawer);
      }
      await loadProgramsSettings(false);
    },
  });
}

function openProgramMoreMenu(anchorBtn, row) {
  closeProgramMoreMenu();
  const menu = domEl("div", { class: "prog-menu", role: "menu", "aria-label": row.name + " actions" });
  const addItem = (label, onClick, isDanger) => {
    const b = domEl("button", {
      type: "button",
      class: isDanger ? "prog-menu-item prog-menu-danger" : "prog-menu-item",
      role: "menuitem",
      text: label,
    });
    b.onclick = (e) => {
      e.stopPropagation();
      closeProgramMoreMenu();
      onClick();
    };
    menu.appendChild(b);
  };

  const notInstalled =
    (anchorBtn && typeof anchorBtn.notInstalled === "boolean")
      ? anchorBtn.notInstalled
      : Boolean(row && (row.installed === false || row.status === "not_installed"));
  const openDisabled =
    notInstalled ||
    (window.ALLOW_NON_CLAUDE_CELL_LAUNCH !== true &&
      ["codex", "openai-codex", "grok", "opencode"].includes(String(row.id || "").toLowerCase()));
  if (!openDisabled) {
    addItem("Open the program", () => runProgramAction("OpenProgram", row.id));
  }
  addItem("Check the connection", () => runProgramAction("CheckProgramConnection", row.id));
  addItem("Settings for new cells...", () => {
    closeSettings();
    openAddCellWizard();
  });
  addItem("Choose another folder...", () => openProgramHandForm(row.id));
  addItem("Show its settings file", () => runProgramAction("ShowProgramSettingsFile", row.id));
  const canRemovePlugin = row.plugin_installed && info && info.plugin_mutators_enabled === true && PLUGIN_PROGRAMS[row.id];
  const canDisconnectCursor = !notInstalled && String(row.id || "") === "cursor";
  if (canRemovePlugin || canDisconnectCursor) {
    menu.appendChild(domEl("div", { class: "prog-menu-sep", role: "separator" }));
  }
  if (canRemovePlugin) {
    addItem("Remove plugin", () => openProgramUninstallPluginConfirm(row), true);
  }
  if (String(row.id || "") === "cursor") {
    if (!notInstalled) {
      addItem("Disconnect from a4sx", () => runProgramAction("DisconnectProgram", row.id), true);
    }
  }

  document.body.appendChild(menu);
  const rect = (anchorBtn.shownAs || anchorBtn).getBoundingClientRect(); // shownAs: programs_live.js shows this button in its own row
  const mw = 216;
  const left = Math.max(8, Math.min(window.innerWidth - mw - 8, rect.right - mw));
  const top = Math.max(8, Math.min(window.innerHeight - 250, rect.bottom + 4));
  menu.style.left = left + "px";
  menu.style.top = top + "px";
  programMoreMenuEl = menu;
}

function appendProgramInstallUpdateActions(actions, row) {
  if (!row) return;
  if (!row.installed && row.can_install) {
    const b = domEl("button", { type: "button", class: "btn btn-sm", text: "Install..." });
    b.onclick = () => requestProgramInstallUpdatePlan(row.id, "install", "");
    actions.push(b);
  } else if (row.installed && row.can_update) {
    const b = domEl("button", { type: "button", class: "btn btn-sm", text: "Update..." });
    b.onclick = () => requestProgramInstallUpdatePlan(row.id, "update", row.update_version || "");
    actions.push(b);
  }
}

let programActionModalEl = null;

function closeProgramActionConfirmModal() {
  if (programActionModalEl) {
    programActionModalEl.remove();
    programActionModalEl = null;
  }
}

async function requestProgramInstallUpdatePlan(programID, action, targetVersion) {
  try {
    const plan = await call("PlanProgramAction", programID, action, targetVersion || "");
    if (!plan || !plan.ok) {
      showProgramsFeedback((plan && plan.error) || "Could not prepare that action.");
      return;
    }
    openProgramActionConfirmModal(plan);
  } catch (err) {
    showProgramsFeedback("Could not prepare that action.", String((err && err.message) || err));
  }
}

function openProgramActionConfirmModal(plan) {
  closeProgramActionConfirmModal();
  const titleText = (plan.action === "update" ? "Update " : "Install ") + (plan.program_name || plan.program_id);
  const body = [];
  if (plan.command) {
    body.push(domEl("div", { class: "muted", text: "Command to run in a visible terminal:" }));
    body.push(domEl("pre", { class: "prog-plan-cmd", text: plan.command }));
  } else if (plan.source_url) {
    body.push(domEl("div", { class: "muted", text: "Official download page to open in your browser:" }));
    body.push(domEl("div", { class: "prog-plan-url", text: plan.source_url }));
  }
  if (plan.verification_label) {
    body.push(domEl("div", { class: "prog-plan-note", text: plan.verification_label }));
  }
  if (plan.running_cell_warning) {
    body.push(domEl("div", { class: "prog-plan-warn", role: "alert", text: plan.running_cell_warning }));
  }
  if (plan.compatibility_warning) {
    body.push(domEl("div", { class: "prog-plan-warn", role: "alert", text: plan.compatibility_warning }));
  }
  if (plan.elevated_warning) {
    body.push(domEl("div", { class: "prog-plan-warn", role: "alert", text: plan.elevated_warning }));
  }
  if (plan.rollback_hint) {
    body.push(domEl("div", { class: "muted prog-plan-rollback", text: "Rollback (for reference): " + plan.rollback_hint }));
  }
  if (plan.elevation_terms_notice) {
    body.push(domEl("div", { class: "muted prog-plan-note", text: plan.elevation_terms_notice }));
  }

  const footBtns = [];
  const cancelBtn = domEl("button", { type: "button", class: "btn btn-sm btn-ghost", text: "Cancel" });
  cancelBtn.onclick = () => closeProgramActionConfirmModal();
  footBtns.push(cancelBtn);

  if (plan.copy_only && plan.command) {
    const copyBtn = domEl("button", { type: "button", class: "btn btn-sm btn-primary", text: "Copy command" });
    copyBtn.onclick = async () => {
      try {
        await navigator.clipboard.writeText(plan.command);
        showProgramsFeedback("Copied command. Run it in a normal terminal window.", plan.command);
      } catch (_e) {
        showProgramsFeedback("Copy this command and run it in a normal terminal window.", plan.command);
      }
      closeProgramActionConfirmModal();
    };
    footBtns.push(copyBtn);
  } else {
    const confirmLabel = plan.mode === "browser_url" ? "Open download page" : "Open in terminal";
    const confirmBtn = domEl("button", { type: "button", class: "btn btn-sm btn-primary", text: confirmLabel });
    confirmBtn.onclick = async () => {
      const tok = plan.confirmation_token || "";
      closeProgramActionConfirmModal();
      try {
        const res = await call("RunConfirmedProgramAction", tok);
        showProgramsFeedback((res && res.summary) || "Done.", (res && res.detail) || "");
      } catch (err) {
        showProgramsFeedback("Could not run that action.", String((err && err.message) || err));
      }
    };
    footBtns.push(confirmBtn);
  }

  const dialog = domEl("div", { class: "modal", role: "dialog", "aria-modal": "true", "aria-label": titleText }, [
    domEl("div", { class: "modal-head" }, [domEl("h3", { text: titleText })]),
    domEl("div", { class: "modal-body" }, body),
    domEl("div", { class: "modal-foot" }, footBtns),
  ]);
  const backdrop = domEl("div", { class: "modal-backdrop", "data-prog-modal": "1" }, [dialog]);
  backdrop.onclick = (e) => {
    if (e.target === backdrop) closeProgramActionConfirmModal();
  };
  document.body.appendChild(backdrop);
  programActionModalEl = backdrop;
  cancelBtn.focus();
}

function renderProgramsList(data) {
  const list = $("#programs-list");
  if (!list) return;
  const rows = (data && Array.isArray(data.programs)) ? data.programs : [];
  if (!rows.length) {
    list.replaceChildren(domEl("div", { class: "muted prog-sub", text: "No supported programs found yet. Try Look again." }));
    return;
  }
  const nodes = rows.map((row) => {
    const pillClass = row.status === "connected" ? "prog-pill prog-pill-ok"
      : row.status === "connection_lost" ? "prog-pill prog-pill-warn"
      : "prog-pill prog-pill-off";
    const titleChildren = [domEl("span", { class: "prog-name", text: row.name })];
    if (row.version) titleChildren.push(domEl("span", { class: "prog-version", text: row.version }));
    titleChildren.push(domEl("span", { class: pillClass, text: row.status_label || "Not installed" }));

    const actions = [];
    if (data && data.install_update_enabled) {
      appendProgramInstallUpdateActions(actions, row);
    }
    if (row.can_repair) {
      const repairBtn = domEl("button", { type: "button", class: "btn btn-sm btn-primary", text: "Repair" });
      repairBtn.onclick = () => runProgramAction("RepairProgram", row.id);
      actions.push(repairBtn);
    } else if (row.can_connect) {
      const connectBtn = domEl("button", { type: "button", class: "btn btn-sm btn-primary", text: "Connect" });
      connectBtn.onclick = () => {
        if (typeof openAddCellWizard === "function") openAddCellWizard("", "", "", row.id);
      };
      actions.push(connectBtn);
    }
    const moreBtn = domEl("button", {
      type: "button",
      class: "btn btn-sm btn-ghost prog-more-btn",
      "aria-haspopup": "menu",
      "aria-label": "More options for " + row.name,
      text: "\u2026",
    });
    moreBtn.onclick = (e) => {
      e.stopPropagation();
      if (programMoreMenuEl) closeProgramMoreMenu();
      else openProgramMoreMenu(moreBtn, row);
    };
    actions.push(moreBtn);

    const iconEl = domEl("div", { class: "prog-icon-wrap" }, [
      domEl("img", { class: "prog-icon", src: "/icons/" + row.icon, alt: row.name }),
    ]);
    const mainChildren = [
      domEl("div", { class: "prog-title-row" }, titleChildren),
      domEl("div", { class: "prog-sub", text: row.subtitle || row.hint || "" }),
    ];
    const deliveryText = row.wake_mode === "auto" ? "Gets messages at once"
      : row.wake_mode === "pull_only" ? "Reads messages when asked"
      : "";
    if (deliveryText) {
      mainChildren.push(domEl("div", { class: "prog-sub muted", text: deliveryText }));
    }
    const mainEl = domEl("div", { class: "prog-main" }, mainChildren);
    const actEl = domEl("div", { class: "prog-actions" }, actions);
    return domEl("div", { class: "prog-row", role: "listitem", "data-program-id": row.id }, [iconEl, mainEl, actEl]);
  });
  list.replaceChildren(...nodes);
}

async function loadProgramsSettings(forceRefresh) {
  const list = $("#programs-list");
  if (!list) return;
  try {
    const res = await call("GetInstalledPrograms", Boolean(forceRefresh));
    programsCache = res;
    renderProgramsList(res);
    if (forceRefresh) showProgramsFeedback("Checked programs on this computer.");
  } catch (err) {
    if (!programsCache) {
      list.replaceChildren(domEl("div", { class: "muted prog-sub", text: "Could not check installed programs right now." }));
    }
    showProgramsFeedback("Could not check installed programs.", String((err && err.message) || err));
  }
}

// More > Programs follows the cells: when the app has read other cells than before, the open page looks again on this
// computer, without a question to the server. It waits while something there is under the mouse, has the keyboard or is
// open, so that nothing moves away from under a click; the app's next reading tries again.
let programsCellsSeen = null, programsLookDue = false;
function programsCellsKey(s) {
  const raw = s && s.cells, cells = Array.isArray(raw) ? raw : raw && raw.cells;
  if (!Array.isArray(cells)) return "";
  const rows = cells.map((c) => ["cell", c.name, c.mesh_id, c.instance_id, (c.local && c.local.state) || c.state, c.harness]);
  for (const [name, p] of Object.entries(s.proxies || {})) rows.push(["proxy", name, p.mesh_id, !!p.reachable, p.mesh === "stopped", p.harness]);
  for (const c of s.sessions || []) if (c.live && c.cell) rows.push(["chat", c.cell, c.mesh, c.harness]);
  return JSON.stringify(rows.map((r) => JSON.stringify(r)).sort());
}
function programsPageHeld() {
  return !!programMoreMenuEl || !!document.querySelector(".modal-backdrop:not([hidden]), .programs-live-modal-backdrop, #programs-live-panel button:hover, #programs-live-panel button:focus-visible, #programs-list button:hover, #programs-list button:focus-visible, #programs-add-by-hand:hover, .ssec[data-ssec=\"programs\"] input:focus");
}
async function followCellsOnProgramsPage(s) {
  const key = programsCellsKey(s);
  if (programsCellsSeen !== null && key !== programsCellsSeen) programsLookDue = true;
  programsCellsSeen = key;
  if (!programsLookDue) return;
  const sec = $('section.ssec[data-ssec="programs"]');
  if (!sec || sec.offsetParent === null) { programsLookDue = false; return; } // opening the page looks anyway
  if (programsPageHeld()) return;
  programsLookDue = false;
  try {
    const res = await call("GetInstalledPrograms", true);
    if (programsPageHeld()) { programsLookDue = true; return; }
    programsCache = res;
    renderProgramsList(res);
    const live = globalThis.__a4sxProgramsLive;
    if (live && !(await live.refreshProgramsLive(() => !programsPageHeld()))) programsLookDue = true;
  } catch (_) { programsLookDue = true; }
}

if ($("#programs-look-again")) {
  $("#programs-look-again").onclick = () => {
    hideProgramsFeedback();
    loadProgramsSettings(true);
  };
}
if ($("#programs-add-by-hand")) {
  $("#programs-add-by-hand").onclick = () => openProgramHandForm("");
}
if ($("#programs-hand-cancel")) {
  $("#programs-hand-cancel").onclick = () => closeProgramHandForm();
}
if ($("#programs-hand-save")) {
  $("#programs-hand-save").onclick = async () => {
    const sel = $("#programs-hand-select");
    const inp = $("#programs-hand-path");
    const pid = sel ? sel.value : "";
    const folder = inp ? inp.value.trim() : "";
    const res = await runProgramAction("SetProgramCustomFolder", pid, folder);
    if (res && res.ok) closeProgramHandForm();
  };
}
document.addEventListener("click", (e) => {
  if (programMoreMenuEl && !programMoreMenuEl.contains(e.target)) closeProgramMoreMenu();
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && programMoreMenuEl) {
    e.stopPropagation();
    closeProgramMoreMenu();
  }
});

for (const b of $$("#settings-nav .snav-item")) {
  b.onclick = () => selectSettingsSection(b.dataset.ssec);
}

$("#settings-close").onclick = closeSettings;
$("#settings-overlay").onclick = (e) => { if (e.target === $("#settings-overlay")) closeSettings(); };
$("#settings-web-console").onclick = () => openHttpsURL(webBaseURL());
$("#settings-open-accounts").onclick = () => { closeSettings(); switchView("accounts"); };
$("#copy-details-btn").onclick = () => copyText($("#data-info").textContent, "runtime details");

function applySettingsSearch(raw) {
  const q = String(raw || "").trim().toLowerCase();
  const content = $("#settings-content");
  if (!q) {
    content.classList.remove("searching");
    for (const r of $$("#settings-content .setting-row")) {
      if (r.id === "setting-experimental-updates-row") r.hidden = !expUpdatesRowVisible;
      else r.hidden = false;
    }
    for (const d of $$("#settings-content details.settings-advanced")) { d.hidden = false; d.open = false; }
    return;
  }
  content.classList.add("searching");
  for (const r of $$("#settings-content .setting-row")) {
    if (r.id === "setting-experimental-updates-row" && !expUpdatesRowVisible) {
      r.hidden = true;
      continue;
    }
    const hay = ((r.dataset.search || "") + " " + r.textContent).toLowerCase();
    r.hidden = !hay.includes(q);
  }
  for (const d of $$("#settings-content details.settings-advanced")) {
    const anyMatch = Array.from(d.querySelectorAll(".setting-row")).some((r) => !r.hidden);
    d.hidden = !anyMatch;
    if (anyMatch) d.open = true;
  }
}

$("#settings-search").oninput = (e) => applySettingsSearch(e.target.value);
$("#settings-search").addEventListener("keydown", (e) => {
  if (e.key === "Escape" && e.target.value) {
    e.preventDefault();
    e.stopPropagation();
    e.target.value = "";
    applySettingsSearch("");
  }
});

$("#setting-show-inspector").onchange = (e) => toggleInspector(e.target.checked);
if ($("#setting-theme")) {
  $("#setting-theme").onchange = (e) => {
    userThemePref = e.target.value === "light" || e.target.value === "dark" ? e.target.value : "system";
    safeStorageSet("a4sx.theme", userThemePref);
    applyThemePref(userThemePref);
    if (snap) render();
  };
}
$("#setting-show-sidebar").onchange = (e) => {
  const bucket = viewportBucket();
  if (bucket === "narrow") {
    overlaySidebarOpen = e.target.checked;
  } else {
    userSidebarPref = e.target.checked ? "open" : "collapsed";
    safeStorageSet("a4sx.sidebar", userSidebarPref);
  }
  applyPaneLayout();
};

// ---- Account Popover (Screenshot 3)
function closeAccountPopover() {
  const pop = $("#account-popover");
  if (!pop.hidden) {
    pop.hidden = true;
    pop.style.top = "";
    pop.style.bottom = "";
    pop.style.maxHeight = "";
    $("#account-pill").setAttribute("aria-expanded", "false");
  }
}

function positionAccountPopover() {
  const pop = $("#account-popover");
  const pill = $("#account-pill");
  if (!pop || !pill || pop.hidden) return;
  pop.style.top = "";
  pop.style.bottom = "";
  pop.style.maxHeight = "";
  const pad = 8;
  const gap = 6;
  const anchor = (pill.closest && pill.closest(".sidebar-footer")) || pill;
  const anchorRect = anchor.getBoundingClientRect();
  const popRect = pop.getBoundingClientRect();
  if (popRect.top < pad) {
    const spaceAbove = anchorRect.top - gap - pad;
    const spaceBelow = window.innerHeight - anchorRect.bottom - gap - pad;
    if (spaceBelow > spaceAbove) {
      pop.style.top = `calc(100% + ${gap}px)`;
      pop.style.bottom = "auto";
      pop.style.maxHeight = `${Math.max(120, Math.floor(spaceBelow))}px`;
    } else {
      pop.style.maxHeight = `${Math.max(120, Math.floor(spaceAbove))}px`;
    }
  }
}

function toggleAccountPopover() {
  const pop = $("#account-popover");
  const open = pop.hidden;
  if (open) {
    closeCtxMenu();
    closeMatrixPopover();
  }
  pop.hidden = !open;
  $("#account-pill").setAttribute("aria-expanded", open ? "true" : "false");
  if (open) {
    positionAccountPopover();
    const first = pop.querySelector(".popover-item:not(:disabled)");
    if (first) first.focus();
  } else {
    pop.style.top = "";
    pop.style.bottom = "";
    pop.style.maxHeight = "";
  }
}

$("#account-pill").onclick = (e) => {
  e.stopPropagation();
  if (layout4Enabled()) {
    closeAccountPopover();
    switchView("accounts");
    return;
  }
  toggleAccountPopover();
};
$("#account-ring-btn").onclick = () => switchView("accounts");
$("#app-version").onclick = () => openSettings("host");

$("#account-popover").onclick = (e) => {
  const item = e.target.closest("button[data-pop]");
  if (!item) return;
  const act = item.dataset.pop;
  closeAccountPopover();
  if (act === "settings") openSettings("account");
  else if (act === "accounts") switchView("accounts");
  else if (act === "check-update") {
    openSettings("host");
    runUpdateCheck();
  } else if (act === "restart") runRestartApp();
  else if (act === "web-console") openHttpsURL(webBaseURL());
  else if (act === "auth") {
    if (snap && isSignedIn(snap.me)) {
      openConfirmModal({
        title: "Sign out of a4sx?",
        body: "This computer will disconnect from your a4sx account until you sign in again.",
        confirmLabel: "Sign out",
        onConfirm: runLogout,
      });
    } else {
      beginLogin();
    }
  }
};

// ---- data polling
// The open list of join requests: its own tab in the old view, on People in the new one.
function joinRequestsShown() {
  return meshSubTab === "approvals" || (layout4Enabled() && meshSubTab === "members");
}
function pruneStaleMeshRequestsCache(s) {
  if (!s || joinRequestsShown()) return;
  const needs = (s.me && s.me.needs_you) || {};
  const activeMeshes = new Set();
  for (const r of Array.isArray(needs.requests) ? needs.requests : []) {
    const mid = r && (r.mesh_id || r.mesh);
    if (mid) activeMeshes.add(mid);
  }
  for (const mid of [...meshRequestsCache.keys()]) {
    if (!activeMeshes.has(mid)) meshRequestsCache.delete(mid);
  }
}
async function loadSnap() {
  try {
    const s = await call("Snapshot");
    if (s && (!snap || s.at !== snap.at)) {
      snap = s;
      pruneStaleMeshRequestsCache(s);
      render();
      followCellsOnProgramsPage(s);
      loadCellsBack();
      loadMacReducedIsolationConsents();
      loadAccounts(false);
      if (cellKeyPageStatus.available) loadCellKeyPageStatus();
    }
  } catch (_) {}
  checkPendingNotice();
  checkPendingNav();
}
async function pollSnap() {
  if (snap && snap.at != null) {
    try {
      const at = await call("SnapshotAt");
      if (at != null && at !== "") {
        if (String(at) === String(snap.at)) {
          checkPendingNotice();
          checkPendingNav();
          return;
        }
      } else if (at === "") {
        checkPendingNotice();
        checkPendingNav();
        return;
      }
    } catch (_) {
      // Fall back to full Snapshot() if SnapshotAt is unavailable (e.g. older runtime/mock).
    }
  }
  return loadSnap();
}
// How each cell comes back, by instance id (cellback.go).
let cellsBack = new Map(), cellsBackAsked = false;
function cellBackOf(name, c = cellIndex.get(name)) {
  return (c && c.instance_id && cellsBack.get(c.instance_id)) || null;
}
async function loadCellsBack() {
  if (cellsBackAsked) return;
  cellsBackAsked = true;
  try {
    const rows = (await call("CellsBack")) || [], was = JSON.stringify([...cellsBack.values()]);
    cellsBack = new Map(rows.map((r) => [r.cell, r]));
    if (JSON.stringify(rows) !== was) render();
  } catch (_) {
    // what was known stays; the app itself looks again before it connects anything
  } finally { cellsBackAsked = false; }
}

// mac reduced-isolation consent: begin
const MAC_REDUCED_ISOLATION_TITLE = "Start this cell with reduced isolation?";
const MAC_REDUCED_ISOLATION_BODY = "a4sx can't sandbox an agent on macOS yet. The agent in this cell runs as you, so it could read this cell's mesh key and your files. a4sx remembers your yes for this cell. You can take it back in the cell's menu.";
let macReducedIsolationConsents = new Set();

async function loadMacReducedIsolationConsents() {
  try {
    const list = await call("ListMacReducedIsolationConsents");
    const next = new Set(Array.isArray(list) ? list : []);
    const changed = next.size !== macReducedIsolationConsents.size || [...next].some((k) => !macReducedIsolationConsents.has(k));
    macReducedIsolationConsents = next;
    if (changed) render();
  } catch (_) {}
}

function hasMacReducedIsolationConsentFor(meshID, cellName) {
  const m = String(meshID || "").trim();
  const c = String(cellName || "").trim();
  if (!m || !c) return false;
  return macReducedIsolationConsents.has(`${m}/${c}`);
}

function confirmMacReducedIsolation(meshID, cellName, onAccepted) {
  openConfirmModal({
    title: MAC_REDUCED_ISOLATION_TITLE,
    body: MAC_REDUCED_ISOLATION_BODY,
    confirmLabel: typeof onAccepted === "function" ? "Start" : "Allow",
    confirmClass: "btn-primary",
    onConfirm: async () => {
      await call("AcceptMacReducedIsolationConsent", meshID, cellName);
      await loadMacReducedIsolationConsents();
      await loadCellsBack();
      if (window.A4SXSidebarMenu && typeof window.A4SXSidebarMenu.refresh === "function") {
        window.A4SXSidebarMenu.refresh();
      }
      if (typeof onAccepted === "function") await onAccepted();
    },
  });
}

async function revokeMacReducedIsolationFor(meshID, cellName) {
  if (!meshID || !cellName) return;
  try {
    await call("RevokeMacReducedIsolationConsent", meshID, cellName);
    await loadMacReducedIsolationConsents();
    await loadCellsBack();
    if (window.A4SXSidebarMenu && typeof window.A4SXSidebarMenu.refresh === "function") {
      window.A4SXSidebarMenu.refresh();
    }
    showToast({ ok: true, status: "ok", summary: `Reduced isolation is no longer allowed for ${cellName}. If the cell is running, it keeps it until you stop it.` }, false);
  } catch (err) {
    showToast({ ok: false, status: "error", summary: `Couldn't turn off reduced isolation for ${cellName}.`, error: safeErrorText((err && err.message) || err) }, true);
  }
}

if (typeof window !== "undefined") {
  window.A4SXConfirmMacReducedIsolation = confirmMacReducedIsolation;
  window.A4SXShowToast = showToast;
}
if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
  window.addEventListener("a4sx-mac-consent-changed", () => {
    loadMacReducedIsolationConsents();
    loadCellsBack();
  });
}
// mac reduced-isolation consent: end
let lastLiveFeedSig = "";
let lastLivePollMs = 0;
let liveFetchFailed = false;
function isPresenceUnavailable(s = snap, liveSnap = live) {
  if (!s) return true;
  if (liveFetchFailed) return true;
  const hasSnapErr = Array.isArray(s.errors) && s.errors.length > 0;
  if (!liveSnap || (liveSnap.source === "none" && hasSnapErr)) return true;
  return false;
}
function presenceSnapshot(s = snap, liveSnap = live) {
  const unavailable = isPresenceUnavailable(s, liveSnap);
  const localCells = s ? cellsOf(s) : [];
  const localByMeshName = new Map(localCells.map((c) => [meshCellKey(c.mesh_id, c.name), c]));
  const localStates = new Map();
  for (const c of localCells) {
    const key = meshCellKey(c.mesh_id, c.name);
    localStates.set(key, localCellState(c, s, liveSnap));
  }
  const isCellOnline = (c, lc) => {
    if (unavailable) return null;
    if (lc) {
      const st = localStates.get(meshCellKey(lc.mesh_id, lc.name));
      return Boolean(st && st.running && !st.pluginInactive);
    }
    return Boolean(c && c.presence === "online");
  };
  return { unavailable, localCells, localByMeshName, localStates, isCellOnline };
}
async function loadLive() {
  lastLivePollMs = Date.now();
  try {
    const next = await call("Live");
    const wasUnavailable = liveFetchFailed || !live;
    liveFetchFailed = false;
    const sig = next && next.feed_rev != null
      ? `rev:${next.feed_rev}|${next.has_pending_nav ? 1 : 0}`
      : JSON.stringify(next || null);
    live = next;
    if (sig !== lastLiveFeedSig || wasUnavailable) {
      lastLiveFeedSig = sig;
      renderLive();
      updateTopbarHostSummary();
      renderSidebarTree();
      traffic.take(live);
      if (currentView === "traffic") renderTrafficV2();
    } else if (currentView === "traffic" && (!live || live.source === "none")) {
      renderTrafficV2();
    }
    if (live && live.has_pending_nav) checkPendingNav();
  } catch (_) {
    if (!liveFetchFailed) {
      liveFetchFailed = true;
      updateTopbarHostSummary();
      renderSidebarTree();
      if (currentView === "traffic") renderTrafficV2();
    }
  }
}
function refreshNow() {
  call("Refresh").catch(() => {});
  $("#updated").textContent = "refreshing…";
}
$("#refresh").onclick = refreshNow;
$("#header-website").onclick = () => {
  const url = currentView === "mesh" && meshSel ? meshPageURL(meshSel) : webBaseURL();
  openHttpsURL(url);
};

// ---- auth UI, account pill & popover summary
function primaryQuotaSummary() {
  const items = (accountsSnap && accountsSnap.accounts) || [];
  let best = null;
  for (const a of items) {
    if (Array.isArray(a.limits) && a.limits.length) {
      const w = a.limits[0];
      const pct = Math.round(Number(w.remaining_pct) || 0);
      if (!best || pct < best.pct) {
        best = { pct, reset: resetIn(w.resets_at), label: w.label || "Usage" };
      }
    }
  }
  return best;
}

// the person of the settings' Account entry (index.html)
function personSVG() {
  return svgEl("svg", { width: 15, height: 15, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 1.7, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" },
    svgEl("path", { d: "M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" }), svgEl("circle", { cx: 12, cy: 7, r: 4 }));
}

function renderAccountPill() {
  const signedIn = snap ? isSignedIn(snap.me) : null;
  const usage = (snap && snap.usage) || {};
  const plan = (usage.mesh_plan || {}).plan_name || usage.plan || "";
  const ident = snap ? accountIdentity(snap.me) : "";

  const av = $("#account-avatar");
  const nm = $("#account-pill-name");
  const pl = $("#account-pill-plan");
  const email = $("#popover-email");
  const authLbl = $("#popover-auth-label");
  const authBtn = $("#popover-auth-btn");

  if (signedIn === null) {
    av.textContent = "…";
    av.classList.add("signed-out");
    nm.textContent = "Checking…";
    pl.textContent = "";
    email.textContent = "Checking a4sx…";
  } else if (signedIn) {
    if (ident) av.textContent = [...ident][0].toUpperCase();
    else av.replaceChildren(personSVG());
    av.classList.remove("signed-out");
    nm.textContent = ident || "Signed in";
    pl.textContent = plan ? `· ${plan}` : "";
    email.textContent = ident; // without a name, "Signed in" right below says it
    authLbl.textContent = "Sign out";
    authBtn.classList.add("danger");
  } else {
    av.textContent = "?";
    av.classList.add("signed-out");
    nm.textContent = "Not signed in";
    pl.textContent = "";
    email.textContent = "Not signed in";
    authLbl.textContent = "Sign in to a4sx";
    authBtn.classList.remove("danger");
  }

  email.hidden = !email.textContent;

  const pillBtn = $("#account-pill");
  if (pillBtn && pillBtn.setAttribute) {
    if (signedIn === null) {
      pillBtn.setAttribute("aria-label", "Account menu");
      pillBtn.title = "";
      nm.title = "";
    } else if (signedIn) {
      const fullLabel = ident ? `${ident}${plan ? ` · ${plan}` : ""}` : "Signed in";
      pillBtn.setAttribute("aria-label", ident ? `Account menu — ${ident}${plan ? ` (${plan})` : ""}` : "Account menu — Signed in");
      pillBtn.title = fullLabel;
      nm.title = ident || "Signed in";
    } else {
      pillBtn.setAttribute("aria-label", "Account menu — Not signed in");
      pillBtn.title = "Not signed in";
      nm.title = "Not signed in";
    }
  }

  const q = primaryQuotaSummary();
  const ringEl = $("#account-pill-ring");
  const hintEl = $("#popover-usage-hint");
  $("#account-ring-btn").hidden = !q; // Accounts & Usage stays in the menu and in the list above
  if (q) {
    ringEl.replaceChildren(ringSVG(q.pct, 22, C.accent));
    const ringLabel = `${q.label}: ${q.pct}% left${q.reset ? " · " + q.reset : ""}`;
    $("#account-ring-btn").title = ringLabel;
    $("#account-ring-btn").setAttribute("aria-label", `AI usage — ${ringLabel}`);
    hintEl.textContent = `${q.pct}% left${q.reset ? " · " + q.reset.replace(/^Resets in /i, "") : ""}`;
  } else {
    $("#account-ring-btn").setAttribute("aria-label", "AI usage");
    ringEl.replaceChildren();
    hintEl.textContent = "";
  }
}

function syncPrimaryActionEmphasis() {
  const signedIn = snap ? isSignedIn(snap.me) : null;
  const showSignIn = signedIn === false;
  const signInBannerVisible = showSignIn && (currentView === "home" || currentView === "mesh");
  const headerSignIn = $("#header-signin");
  if (headerSignIn) {
    headerSignIn.hidden = !showSignIn || signInBannerVisible;
    headerSignIn.classList.toggle("btn-primary", showSignIn && !signInBannerVisible);
  }
  const homeAddChat = $("#home-add-chat");
  if (homeAddChat) homeAddChat.classList.toggle("btn-primary", !showSignIn);
  const meshAddChat = $("#mesh-btn-add-chat");
  const meshNewCell = $("#mesh-btn-new-cell");
  if (layout4Enabled()) {
    // Layout 4 calmer header: ONLY "+ Add cell" is primary filled; "+ Add a chat" is secondary outline.
    if (meshAddChat) meshAddChat.classList.remove("btn-primary");
    if (meshNewCell) meshNewCell.classList.toggle("btn-primary", !showSignIn);
  } else {
    if (meshAddChat) meshAddChat.classList.add("btn-primary");
    if (meshNewCell) meshNewCell.classList.toggle("btn-primary", !showSignIn && meshesOf(snap).length > 0);
  }
}

function renderAuthUI() {
  const signedIn = snap ? isSignedIn(snap.me) : null;
  const inProg = !!(loginState && loginState.in_progress);

  const showSignIn = signedIn === false;
  $("#header-signin").hidden = !showSignIn || (currentView === "home" || currentView === "mesh");
  $("#home-signin-card").hidden = !showSignIn;
  $("#mesh-signin-card").hidden = !showSignIn;
  const homeTermsGlossary = $("#home-terms-glossary");
  if (homeTermsGlossary) homeTermsGlossary.hidden = showSignIn;
  // First-minute signed-out state: keep Chats usable, show plain sign-in note on Cells.
  applySidebarListVisibility(!showSignIn);
  for (const navBtn of $$("#primary-nav .nav-item")) {
    navBtn.hidden = showSignIn && navBtn.dataset.view !== "home";
  }
  syncPrimaryActionEmphasis();
  for (const btn of $$("[data-signin]")) {
    btn.disabled = inProg;
    btn.textContent = inProg ? "Signing in…" : (btn.id === "header-signin" ? "Sign in" : "Sign in to a4sx");
  }

  const banner = $("#login-banner");
  banner.hidden = !inProg;
  if (inProg) {
    $("#login-banner-msg").textContent = loginState.summary || "Waiting for you to approve sign-in in your browser…";
    const code = loginState.pairing_code || "";
    $("#login-code").textContent = code;
    $("#login-code-wrap").hidden = !code;
  }

  renderAccountPill();
  renderLayout4AccountInline();

  // Settings -> Account section
  const pill = $("#settings-account-pill");
  const lbl = $("#settings-account-label");
  const sub = $("#settings-account-sub");
  const act = $("#settings-account-actions");
  const logoutAllBtn = $("#settings-logout-all-btn");
  if (logoutAllBtn) logoutAllBtn.disabled = !!logoutBusy;
  lbl.hidden = false;
  if (signedIn === null) {
    pill.textContent = "Checking…";
    pill.className = "pill pill-dim";
    lbl.textContent = "Checking a4sx…";
    sub.textContent = "";
    act.replaceChildren();
    return;
  }
  if (signedIn) {
    const usage = (snap && snap.usage) || {};
    const plan = (usage.mesh_plan || {}).plan_name || usage.plan || "";
    const ident = accountIdentity(snap.me);
    pill.textContent = "Signed in";
    pill.className = "pill pill-ok";
    lbl.textContent = ident; // without a name, the pill next to it says it
    lbl.hidden = !ident;
    sub.textContent = plan ? `Plan: ${plan}` : "Connected to your a4sx account";
    if (logoutBusy) {
      act.replaceChildren(domEl("span", { class: "act-busy", text: "Signing out…" }));
    } else {
      act.replaceChildren(domEl("button", { class: "btn btn-sm btn-danger-outline", dataset: { acct: "logout" }, type: "button", text: "Sign out" }));
    }
  } else {
    pill.textContent = inProg ? "Signing in" : "Signed out";
    pill.className = "pill " + (inProg ? "pill-accent" : "pill-warn");
    lbl.textContent = inProg ? "Waiting for browser approval" : "Not signed in";
    sub.textContent = inProg && loginState.pairing_code
      ? `Confirmation code: ${loginState.pairing_code}`
      : "Sign in via your browser to sync meshes, traffic rules, invites, and cells.";
    if (inProg) {
      act.replaceChildren(domEl("button", { class: "btn btn-sm", dataset: { acct: "cancel-login" }, type: "button", text: "Cancel sign-in" }));
    } else {
      act.replaceChildren(domEl("button", { class: "btn btn-primary btn-sm", "data-signin": true, type: "button", text: "Sign in to a4sx" }));
    }
  }
}

function statusPillMeta(res) {
  const st = (res && res.status) || (res && res.ok ? "ok" : "error");
  switch (st) {
    case "ok": return ["OK", "pill-ok", "toast-ok"];
    case "partial": return ["Partial", "pill-warn", "toast-warn"];
    case "approve_in_browser": return ["Approve in browser", "pill-accent", "toast-warn"];
    case "not_live": return ["Not yet live", "pill-warn", "toast-warn"];
    case "held_by_host": return ["Attached: messages won't arrive", "pill-warn", "toast-warn"];
    case "refused_by_host": return ["Not delivered: refused", "pill-warn", "toast-warn"];
    case "up_to_date": return ["Up to date", "pill-ok", "toast-ok"];
    case "unchanged": return ["Nothing changed", "pill-dim", "toast-warn"];
    case "pending": return ["In progress", "pill-dim", "toast-warn"];
    case "not_served": return ["Not served", "pill-warn", "toast-warn"];
    case "not_set_up": return ["Not set up", "pill-dim", "toast-ok"];
    case "unavailable": return ["Unavailable", "pill-warn", "toast-warn"];
    case "timeout": return ["Timed out", "pill-warn", "toast-warn"];
    case "cancelled": return ["Cancelled", "pill-dim", "toast-warn"];
    default: return ["Failed", "pill-bad", "toast-bad"];
  }
}

// ---- G1 grouped mesh cell helpers
const MESH_CELL_GROUPS = [
  { key: "this_computer", label: "This computer", cls: "is-this" },
  { key: "my_other", label: "My other computers", cls: "is-other-own" },
  { key: "other_members", label: "Other people", cls: "is-other-member" },
  { key: "owner_unknown", label: "Owner unknown", cls: "is-owner-unknown" },
];

function meshCellGroupKey(item) {
  if (item && item.local) return "this_computer";
  if (item && (item.owner_unknown === true || item.own === null || (item.rec && (item.rec.owner_unknown === true || item.rec.own === null)))) {
    return "owner_unknown";
  }
  if (item && item.own === false) return "other_members";
  if (item && item.own === true) return "my_other";
  return "owner_unknown";
}

function meshCellStatus(item) {
  if (item && item.presenceUnavailable) {
    return { kind: "unknown", label: "Status unavailable", dotClass: "cell-dot is-unknown" };
  }
  if (item && (item.trouble || item.needsApproval)) {
    const msg = item.trouble ? `Problem: ${item.trouble}` : "Needs attention";
    return { kind: "unknown", label: msg, dotClass: "cell-dot is-unknown" };
  }
  if (item && item.online) {
    return { kind: "online", label: "Online", dotClass: "cell-dot is-online" };
  }
  if (item && item.shouldRunStopped) {
    return { kind: "error", label: "Stopped (should be running)", dotClass: "cell-dot is-error" };
  }
  if (item && item.stoppedByUser) {
    return { kind: "offline", label: "Stopped on purpose", dotClass: "cell-dot is-offline" };
  }
  if (item && item.local) {
    return { kind: "offline", label: "Offline", dotClass: "cell-dot is-offline" };
  }
  const pres = item && item.rec ? String(item.rec.presence || "").toLowerCase() : "";
  if (item && item.rec && item.rec.should_run === true) {
    return { kind: "error", label: "Stopped (should be running)", dotClass: "cell-dot is-error" };
  }
  if (pres === "away") {
    return { kind: "away", label: "Away", dotClass: "cell-dot is-offline" };
  }
  if (pres === "offline") {
    return { kind: "offline", label: "Offline", dotClass: "cell-dot is-offline" };
  }
  if (pres === "stopped") {
    return { kind: "offline", label: "Stopped", dotClass: "cell-dot is-offline" };
  }
  return { kind: "unknown", label: "Unknown", dotClass: "cell-dot is-unknown" };
}

function meshCellGroupIconSVG(groupKey) {
  const base = {
    width: "13",
    height: "13",
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    "stroke-width": "2",
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    class: "tree-subgroup-icon",
    "aria-hidden": "true",
  };
  if (groupKey === "this_computer") {
    return svgEl("svg", base,
      svgEl("rect", { x: "3", y: "4", width: "18", height: "12", rx: "2" }),
      svgEl("line", { x1: "2", y1: "20", x2: "22", y2: "20" }));
  }
  if (groupKey === "my_other") {
    return svgEl("svg", base,
      svgEl("rect", { x: "2", y: "4", width: "14", height: "10", rx: "2" }),
      svgEl("rect", { x: "8", y: "10", width: "14", height: "10", rx: "2" }));
  }
  if (groupKey === "owner_unknown") {
    return svgEl("svg", base,
      svgEl("circle", { cx: "12", cy: "12", r: "9" }),
      svgEl("path", { d: "M9.5 9.5a2.5 2.5 0 0 1 4.9.7c0 1.7-2.4 2.3-2.4 3.8" }),
      svgEl("circle", { cx: "12", cy: "17.5", r: "0.75", fill: "currentColor", stroke: "none" }));
  }
  return svgEl("svg", base,
    svgEl("path", { d: "M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" }),
    svgEl("circle", { cx: "9", cy: "7", r: "3.5" }),
    svgEl("path", { d: "M22 21v-2a4 4 0 0 0-3-3.87" }),
    svgEl("path", { d: "M16 3.13a3.5 3.5 0 0 1 0 6.75" }));
}

// ---- sidebar collapsible tree (scope-filtered: chosen mesh or This computer)
function currentSidebarScopeMesh() {
  if (typeof currentView === "string") {
    if (currentView === "traffic") return typeof trafficScopeMesh === "string" && trafficScopeMesh ? trafficScopeMesh : null;
    if (currentView === "mesh") return meshSel || null;
  }
  return null;
}

function updateSidebarCellsTabCount(count) {
  const tab = $("#sidebar-tab-cells");
  if (!tab) return;
  tab.textContent = typeof count === "number" ? `Cells · ${count}` : "Cells";
}

function renderSidebarTree() {
  const renderSidebarMeshCellRow = (item, mid, s, groupMeta) => {
    const displayName = item.name;
    const st = meshCellStatus(item);
    const kind = item.local ? "cell" : "peer";
    const trouble = item.local ? cellTrouble(item.rec) : "";
    const isSel = selectedItem && (selectedItem.kind === "cell" || selectedItem.kind === "peer") && selectedItem.id === item.name;
    const desc = `${displayName} — ${groupMeta.label} · ${st.label}${trouble ? ` · ${trouble}` : ""}`;
    return domEl("div", {
      class: "tree-row child-row" + (st.kind === "online" ? "" : " dim") + (isSel ? " selected" : ""),
      tabindex: "0",
      role: "treeitem",
      title: desc,
      "aria-label": desc,
      dataset: {
        selectKind: kind,
        selectId: item.name,
        ctxKind: kind,
        ctxId: item.name,
        meshId: mid,
        instanceId: (item.rec && item.rec.instance_id) || "",
        host: item.local ? (s.host || "") : ((item.rec && item.rec.host) || ""),
        cellGroup: groupMeta.key,
        cellStatus: st.kind,
      },
    },
      domEl("span", { class: st.dotClass, "aria-hidden": "true" }),
      ...(trouble ? [domEl("span", { class: "dot warn", title: trouble, "aria-label": trouble })] : []),
      domEl("span", { class: "tree-label", text: displayName }),
      st.kind === "unknown" ? domEl("span", { class: "tree-unknown-tag", text: "Unknown" }) : null,
      domEl("button", { type: "button", class: "tree-more", dataset: { ctxKind: kind, ctxId: item.name }, title: "Cell actions", "aria-label": `Cell actions for ${displayName}`, text: "⋯" })
    );
  };
  const el = $("#sidebar-tree");
  const presSnap = presenceSnapshot(snap, live);
  renderSidebarScopes(presSnap);
  if (snap && isSignedIn(snap.me) === false) {
    updateSidebarCellsTabCount(null);
    syncLayout4RailCellsHeader(null, "");
    applySidebarListVisibility(false);
    return;
  }
  if (!snap) {
    updateSidebarCellsTabCount(null);
    syncLayout4RailCellsHeader(null, "");
    el.replaceChildren(domEl("div", { class: "tree-empty", text: "Loading meshes…" }));
    return;
  }
  const s = snap;
  const meshes = meshesOf(s);
  const meshByID = new Map(meshes.map((m) => [m.mesh_id, m]));
  const localCells = presSnap.localCells;
  const localByMeshName = presSnap.localByMeshName;
  const q = sidebarFilter.trim().toLowerCase();
  const activeMesh = currentSidebarScopeMesh();

  const nodes = [];
  const attn = computeAttention(s);
  const attnStoppedSet = new Set(
    (attn && attn.items ? attn.items : [])
      .filter((it) => it && it.kind === "stopped" && it.cell)
      .map((it) => String(it.cell).toLowerCase())
  );
  const selIsCell = !!(selectedItem && (selectedItem.kind === "cell" || selectedItem.kind === "peer") && selectedItem.id);
  const selCellKey = selIsCell ? `${selectedItem.kind}:${selectedItem.meshID || ""}:${selectedItem.id}` : "";

  if (activeMesh) {
    const mid = activeMesh;
    const mObj = meshByID.get(mid) || null;
    const mName = mObj ? meshDisplayName(mObj) : mid;
    const roster = allMeshCells(mid, s).map((c) => {
      const lc = sameLocalCell(localByMeshName.get(meshCellKey(c.mesh_id || mid, c.name)), c);
      const isLocal = !!c.local || !!lc;
      const isOwnerUnknown = !isLocal && (c.owner_unknown === true || c.own === null);
      const isOwn = isOwnerUnknown ? null : c.own !== false;
      const st = isLocal
        ? (lc ? (presSnap.localStates.get(meshCellKey(lc.mesh_id, lc.name)) || localCellState(lc, s)) : localCellState(null, s))
        : null;
      const isOnline = presSnap.unavailable ? false : (presSnap.isCellOnline(c, lc) === true);
      const isStale = !presSnap.unavailable && isLocal && Boolean(st && !st.running && st.stale);
      const lcName = (lc && lc.name) || c.name || "";
      const stoppedByUser = isLocal && stoppedByYou(s, lcName);
      const lcFlow = (isLocal && s.flows && s.flows[lcName]) || {};
      const lcPS = (isLocal && ((live && live.proxies && live.proxies[lcName]) || (s.proxies && s.proxies[lcName]))) || null;
      const shouldRunStopped = !presSnap.unavailable && isLocal && !isOnline && !stoppedByUser && (
        attnStoppedSet.has(lcName.toLowerCase()) ||
        String(lcFlow.state || "").toLowerCase() === "stale" ||
        Boolean(lcPS && !lcPS.reachable && isDeadProxyError(lcPS.error))
      );
      const trouble = isLocal ? cellTrouble(lc || c) : "";
      const needsApproval = isLocal && Boolean(lc && lc.needs_approval);
      return { name: c.name, local: isLocal, own: isOwn, owner_unknown: isOwnerUnknown, online: isOnline, presenceUnavailable: presSnap.unavailable, stale: isStale, stoppedByUser, shouldRunStopped, trouble, needsApproval, mesh_id: mid, rec: c };
    });
    updateSidebarCellsTabCount(roster.length);

    let members = roster.sort((a, b) => (b.local - a.local) || (b.online - a.online) || ((b.own === true ? 1 : 0) - (a.own === true ? 1 : 0)) || a.name.localeCompare(b.name));
    if (q) {
      members = members.filter((x) => x.name.toLowerCase().includes(q));
    }

    const onlineTotal = presSnap.unavailable ? 0 : roster.filter((x) => x.online).length;
    const onlineHeadText = presSnap.unavailable ? "Status unavailable" : `${onlineTotal} online`;
    syncLayout4RailCellsHeader(members.length, onlineHeadText);
    nodes.push(
      domEl("div", { class: "tree-section-label" },
        domEl("span", { class: "tree-section-title", text: `Cells · ${members.length}` }),
        domEl("span", { class: "tree-sec-right" },
          domEl("span", { text: onlineHeadText }),
          domEl("button", {
            type: "button",
            class: "tree-add-btn",
            dataset: { act: "sidebar-add-cell", meshId: mid, meshName: mName },
            title: `Add cell to ${mName}`,
            "aria-label": `Add cell to ${mName}`,
          }, plusSVG())
        )
      )
    );

    const isDeferred = isMeshPeersDeferred(mid, s);
    if (isDeferred && roster.length === 0) {
      nodes.push(domEl("div", { class: "tree-deferred-note", text: "Open to load its cells." }));
    } else if (!members.length) {
      nodes.push(domEl("div", { class: "tree-empty", text: q ? "No matching cells in this mesh." : "No cells in this mesh yet." }));
    } else {
      const grouped = new Map(MESH_CELL_GROUPS.map((g) => [g.key, []]));
      for (const item of members) {
        grouped.get(meshCellGroupKey(item)).push(item);
      }
      if (selCellKey !== lastAutoOpenedSelKey) {
        lastAutoOpenedSelKey = selCellKey;
        if (selCellKey) {
          for (const groupMeta of MESH_CELL_GROUPS) {
            const gItems = grouped.get(groupMeta.key) || [];
            if (gItems.some((it) => it.name === selectedItem.id)) {
              if (collapsedTreeGroups.delete("group:" + groupMeta.key)) saveCollapsedTreeGroups();
            }
          }
        }
      }
      for (const groupMeta of MESH_CELL_GROUPS) {
        const items = grouped.get(groupMeta.key);
        if (!items || !items.length) continue;
        const groupKey = "group:" + groupMeta.key;
        const collapsed = !q && collapsedTreeGroups.has(groupKey);
        const onlineItems = [];
        const unknownItems = [];
        const offlineItems = [];
        for (const item of items) {
          const st = meshCellStatus(item);
          if (st.kind === "online") onlineItems.push(item);
          else if (st.kind === "unknown" || st.kind === "error") unknownItems.push(item);
          else offlineItems.push(item);
        }
        onlineItems.sort((a, b) => a.name.localeCompare(b.name));
        unknownItems.sort((a, b) => a.name.localeCompare(b.name));
        offlineItems.sort((a, b) => a.name.localeCompare(b.name));
        const groupCountText = presSnap.unavailable ? "Status unavailable" : `${onlineItems.length} online`;
        const headDesc = presSnap.unavailable
          ? `${groupMeta.label}: Status unavailable, ${items.length} total`
          : `${groupMeta.label}: ${onlineItems.length} online, ${items.length} total`;
        const groupChildren = [
          domEl("button", {
            type: "button",
            class: `tree-subgroup-head ${groupMeta.cls}`,
            title: headDesc,
            "aria-label": headDesc,
            "aria-expanded": collapsed ? "false" : "true",
            dataset: { toggleGroup: groupKey, cellGroupHead: groupMeta.key, meshId: mid },
          },
            domEl("span", { class: "tree-subgroup-chev", "aria-hidden": "true" }, chevSVG()),
            meshCellGroupIconSVG(groupMeta.key),
            domEl("span", { class: "tree-subgroup-label", text: `${groupMeta.label} · ${items.length}` }),
            domEl("span", { class: "tree-subgroup-count", text: groupCountText })
          ),
        ];
        if (!collapsed) {
          for (const item of onlineItems) {
            groupChildren.push(renderSidebarMeshCellRow(item, mid, s, groupMeta));
          }
          for (const item of unknownItems) {
            groupChildren.push(renderSidebarMeshCellRow(item, mid, s, groupMeta));
          }
          if (offlineItems.length > 0) {
            const autoExpanded = !!q;
            const offlineExpanded = autoExpanded || isOfflineFoldExpanded(mid, groupMeta.key);
            const offLabel = `${offlineItems.length} offline`;
            groupChildren.push(
              domEl("button", {
                type: "button",
                class: "tree-offline-fold",
                "aria-expanded": offlineExpanded ? "true" : "false",
                "aria-label": `${offlineExpanded ? "Hide" : "Show"} ${offLabel} in ${groupMeta.label}`,
                title: `${offlineExpanded ? "Hide" : "Show"} ${offLabel}`,
                dataset: {
                  toggleOfflineMesh: mid,
                  toggleOfflineGroup: groupMeta.key,
                },
              },
                domEl("span", { class: "tree-offline-chev" + (offlineExpanded ? " expanded" : ""), "aria-hidden": "true" }, chevSVG()),
                domEl("span", { class: "tree-offline-text", text: offLabel })
              )
            );
            if (offlineExpanded) {
              for (const item of offlineItems) {
                groupChildren.push(renderSidebarMeshCellRow(item, mid, s, groupMeta));
              }
            }
          }
        }
        nodes.push(domEl("div", { class: "tree-group", dataset: { treeGroup: groupMeta.key, treeMesh: mid } }, ...groupChildren));
      }
    }
  } else {
    // Standalone local cells and mesh-attached local cells on This computer
    updateSidebarCellsTabCount(localCells.length);
    const selCellOnThis = selIsCell && selectedItem.kind === "cell" && localCells.some((c) => c.name === selectedItem.id);
    if (selCellKey !== lastAutoOpenedSelKey) {
      lastAutoOpenedSelKey = selCellKey;
      if (selCellOnThis && collapsedTreeGroups.delete("group:this_computer")) saveCollapsedTreeGroups();
    }
    const filtered = localCells
      .filter((c) => {
        if (!q) return true;
        const mObj = c.mesh_id ? meshByID.get(c.mesh_id) : null;
        const mName = mObj ? meshDisplayName(mObj) : String(c.mesh_id || "");
        return String(c.name || "").toLowerCase().includes(q) || mName.toLowerCase().includes(q);
      })
      .sort((a, b) => String(a.name || "").localeCompare(String(b.name || "")));
    const onlineCnt = presSnap.unavailable ? 0 : filtered.filter((c) => presSnap.isCellOnline(c, c) === true).length;
    const localHeadCountText = presSnap.unavailable ? "Status unavailable" : `${onlineCnt} online`;
    syncLayout4RailCellsHeader(filtered.length, localHeadCountText);
    const collapsed = !layout4Enabled() && !q && collapsedTreeGroups.has("group:this_computer");

    nodes.push(
      domEl("div", { class: "tree-section-label" },
        domEl("button", {
          type: "button",
          class: "cs-group-toggle",
          dataset: { toggleGroup: "group:this_computer" },
          "aria-expanded": collapsed ? "false" : "true",
        },
          domEl("span", { class: "cs-chev", "aria-hidden": "true" }, chevSVG()),
          domEl("span", { text: `This computer · ${filtered.length}` })
        ),
        domEl("span", { class: "tree-sec-right" },
          domEl("span", { text: localHeadCountText }),
          domEl("button", { type: "button", class: "tree-add-btn", dataset: { act: "sidebar-new-mesh" }, title: "Create mesh", "aria-label": "Create mesh" }, plusSVG())
        )
      )
    );

    if (!collapsed) {
      if (!filtered.length) {
        nodes.push(domEl("div", { class: "tree-empty", text: q ? "No matching cells on this computer." : "No local cells yet." }));
      } else {
        const localChildren = filtered.map((c) => {
          const stLocal = presSnap.localStates.get(meshCellKey(c.mesh_id, c.name)) || localCellState(c, s);
          const isOnline = presSnap.unavailable ? false : (presSnap.isCellOnline(c, c) === true);
          const stoppedByUser = stoppedByYou(s, c.name);
          const lcFlow = (s.flows && s.flows[c.name]) || {};
          const lcPS = ((live && live.proxies && live.proxies[c.name]) || (s.proxies && s.proxies[c.name])) || null;
          const shouldRunStopped = !presSnap.unavailable && !isOnline && !stoppedByUser && (
            attnStoppedSet.has(String(c.name || "").toLowerCase()) ||
            String(lcFlow.state || "").toLowerCase() === "stale" ||
            Boolean(lcPS && !lcPS.reachable && isDeadProxyError(lcPS.error))
          );
          const trouble = cellTrouble(c);
          const st = meshCellStatus({
            name: c.name,
            local: true,
            own: true,
            owner_unknown: false,
            online: isOnline,
            presenceUnavailable: presSnap.unavailable,
            stale: !presSnap.unavailable && !isOnline && stLocal.stale,
            stoppedByUser,
            shouldRunStopped,
            trouble,
            needsApproval: Boolean(c.needs_approval),
            rec: c,
          });
          const mObj = c.mesh_id ? meshByID.get(c.mesh_id) : null;
          const mLabel = mObj ? meshDisplayName(mObj) : String(c.mesh_id || "");
          const isSel = selectedItem && selectedItem.kind === "cell" && selectedItem.id === c.name;
          const desc = `${c.name}${mLabel ? ` (${mLabel})` : ""} — This computer · ${st.label}${trouble ? ` · ${trouble}` : ""}`;
          return domEl("div", {
            class: "tree-row child-row" + (st.kind === "online" ? "" : " dim") + (isSel ? " selected" : ""),
            tabindex: "0",
            role: "treeitem",
            title: desc,
            "aria-label": desc,
            dataset: {
              selectKind: "cell",
              selectId: c.name,
              meshId: c.mesh_id || "",
              instanceId: c.instance_id || "",
              host: s.host || "",
              cellGroup: "this_computer",
              cellStatus: st.kind,
            },
          },
            domEl("span", { class: st.dotClass, "aria-hidden": "true" }),
            ...(trouble ? [domEl("span", { class: "dot warn", title: trouble, "aria-label": trouble })] : []),
            domEl("span", { class: "tree-label", text: c.name }),
            mLabel ? domEl("span", { class: "tree-cell-mesh", text: mLabel }) : null,
            domEl("button", { type: "button", class: "tree-more", dataset: { ctxKind: "cell", ctxId: c.name }, title: "Cell actions", "aria-label": `Cell actions for ${c.name}`, text: "⋯" })
          );
        });
        nodes.push(domEl("div", { class: "tree-group", dataset: { treeGroup: "this_computer" } }, ...localChildren));
      }
    }
  }
  // Unattached is a filter on Chats below (#chat-sidebar-tree), never a third list.

  if (!nodes.length) {
    nodes.push(domEl("div", { class: "tree-empty", text: q ? "No matching meshes or cells." : "No meshes or local cells yet." }));
  }
  el.replaceChildren(...nodes);
  if (typeof window !== "undefined" && window.A4SXSidebarMenu && typeof window.A4SXSidebarMenu.syncStatus === "function") {
    window.A4SXSidebarMenu.syncStatus();
  }
}

$("#sidebar-search").oninput = (e) => {
  sidebarFilter = e.target.value;
  renderSidebarTree();
};
$("#sidebar-search").addEventListener("keydown", (e) => {
  if (e.key === "Escape" && e.target.value) {
    e.preventDefault();
    e.stopPropagation();
    e.target.value = "";
    sidebarFilter = "";
    e.target.dispatchEvent(new Event("input", { bubbles: true }));
    renderSidebarTree();
  }
});

$("#sidebar-tree").onclick = (e) => {
  const addCellBtn = e.target.closest("button[data-act='sidebar-add-cell']");
  if (addCellBtn) {
    e.stopPropagation();
    openAddCellWizard(addCellBtn.dataset.meshId || "", addCellBtn.dataset.meshName || "");
    return;
  }
  const newMeshBtn = e.target.closest("button[data-act='sidebar-new-mesh']");
  if (newMeshBtn) { e.stopPropagation(); openCreateMeshModal(); return; }
  const moreBtn = e.target.closest("button[data-ctx-kind]");
  if (moreBtn) return; // handled by global click listener
  const offTog = e.target.closest("[data-toggle-offline-group]");
  if (offTog) {
    e.stopPropagation();
    const mid = offTog.dataset.toggleOfflineMesh || "";
    const gk = offTog.dataset.toggleOfflineGroup || "";
    if (mid && gk) {
      deferRedraw(() => {
        toggleOfflineFold(mid, gk);
        renderSidebarTree();
      }, {
        key: `offline-fold:${mid}:${gk}`,
        focusAfter: () =>
          [...$$("#sidebar-tree [data-toggle-offline-group]")].find(
            (b) => b.dataset.toggleOfflineMesh === mid && b.dataset.toggleOfflineGroup === gk
          ),
      });
    }
    return;
  }
  const tog = e.target.closest("[data-toggle-group]");
  if (tog && (e.target.closest(".tree-chev") || !e.target.closest("[data-select-kind]"))) {
    e.stopPropagation();
    const key = tog.dataset.toggleGroup;
    deferRedraw(() => {
      if (collapsedTreeGroups.has(key)) collapsedTreeGroups.delete(key);
      else collapsedTreeGroups.add(key);
      saveCollapsedTreeGroups();
      renderSidebarTree();
    }, {
      key: `group-fold:${key}`,
      focusAfter: () =>
        [...$$("#sidebar-tree [data-toggle-group]")].find((b) => b.dataset.toggleGroup === key),
    });
    return;
  }
  const row = e.target.closest("[data-select-kind]");
  if (!row) return;
  const kind = row.dataset.selectKind;
  const id = row.dataset.selectId;
  const meshID = row.dataset.meshId || "";
  if (kind === "mesh") {
    meshSel = id;
    closeMatrixPopover();
    selectEntity({ kind: "mesh", id });
    if (currentView === "traffic") {
      if (typeof window.A4SXCloseChatDetail === "function") window.A4SXCloseChatDetail();
      pushTrafficNavState(row.textContent || id);
      trafficScopeMesh = id;
      trafficScopeCell = "";
      trafficMapPinned = -1;
      trafficMapHover = -1;
      trafficFrozenOrder = [];
      renderSidebarScopes();
      renderTrafficV2();
      announceSR(`${meshDisplayName(meshesOf(snap).find((m) => m.mesh_id === id) || { mesh_id: id })} Traffic`);
    } else {
      switchMeshSubTab("cells");
      switchView("mesh");
    }
  } else {
    selectEntity({ kind, id, meshID, instanceID: row.dataset.instanceId || "" }, true);
    let matchedOwnChat = null;
    if (kind === "cell" && window.A4SXSidebarMenu && typeof window.A4SXSidebarMenu.findChatByBinding === "function") {
      const cRec = localCellAt(id, meshID, row.dataset.instanceId);
      const localHost = (snap && snap.host) ? String(snap.host).trim() : "";
      const liveSess = cRec && cRec.sessions && cRec.sessions.find((r) => r.session_id);
      matchedOwnChat = window.A4SXSidebarMenu.findChatByBinding({
        host: localHost,
        meshID: meshID || (cRec && cRec.mesh_id) || "",
        instanceID: (cRec && cRec.instance_id) || "",
        cellName: id,
        sessionID: (liveSess && liveSess.session_id) || "",
      });
    }
    if ((kind === "cell" || kind === "peer") && !matchedOwnChat && typeof window.A4SXCloseChatDetail === "function") {
      window.A4SXCloseChatDetail();
    }
    if (currentView === "traffic" && (kind === "cell" || kind === "peer")) {
      const cRec = cellIndex.get(id);
      const nextMesh = meshID || (cRec && cRec.mesh_id) || trafficScopeMesh;
      pushTrafficNavState(row.textContent || id);
      trafficScopeMesh = nextMesh || null;
      trafficScopeCell = id;
      trafficMapPinned = -1;
      trafficMapHover = -1;
      trafficFrozenOrder = [];
      renderSidebarScopes();
      renderTrafficV2();
      announceSR(`${id} Traffic`);
    }
    if (kind === "cell" && window.A4SXSidebarMenu && typeof window.A4SXSidebarMenu.applyCounterpartHighlight === "function") {
      window.A4SXSidebarMenu.applyCounterpartHighlight(matchedOwnChat ? matchedOwnChat.id : "");
    }
  }
  if (viewportBucket() === "narrow" && overlaySidebarOpen) {
    overlaySidebarOpen = false;
    applyPaneLayout();
  }
};

$("#sidebar-tree").addEventListener("keydown", (e) => {
  const rows = [...$$("#sidebar-tree .tree-row[role='treeitem']")].filter((r) => !r.hidden && !r.closest("[hidden]"));
  if (!rows.length) return;
  const active = document.activeElement;
  const idx = rows.indexOf(active);
  if (idx < 0) return;
  if (e.key === "ContextMenu" || (e.shiftKey && e.key === "F10")) {
    const row = active.closest("#sidebar-tree [data-select-kind]");
    if (row) {
      e.preventDefault();
      e.stopPropagation();
      const moreBtn = row.querySelector(".tree-more");
      const rect = (moreBtn || row).getBoundingClientRect();
      openSidebarTreeRowMenu(row, rect.right - 8, rect.bottom + 2, row);
      return;
    }
  }
  if (e.key === "ArrowDown") {
    e.preventDefault();
    rows[Math.min(rows.length - 1, idx + 1)].focus();
    return;
  }
  if (e.key === "ArrowUp") {
    e.preventDefault();
    rows[Math.max(0, idx - 1)].focus();
    return;
  }
  if (e.key === "Home") {
    e.preventDefault();
    rows[0].focus();
    return;
  }
  if (e.key === "End") {
    e.preventDefault();
    rows[rows.length - 1].focus();
    return;
  }
  const togKey = active.dataset.toggleGroup || (active.querySelector("[data-toggle-group]") && active.querySelector("[data-toggle-group]").dataset.toggleGroup) || "";
  if (e.key === "ArrowRight" && togKey && active.getAttribute("aria-expanded") === "false") {
    e.preventDefault();
    collapsedTreeGroups.delete(togKey);
    saveCollapsedTreeGroups();
    renderSidebarTree();
    const next = [...$$("#sidebar-tree .tree-row[role='treeitem']")].find((r) => r.dataset.toggleGroup === togKey || (r.querySelector("[data-toggle-group]") && r.querySelector("[data-toggle-group]").dataset.toggleGroup === togKey));
    if (next) next.focus();
    return;
  }
  if (e.key === "ArrowLeft") {
    if (togKey && active.getAttribute("aria-expanded") === "true") {
      e.preventDefault();
      collapsedTreeGroups.add(togKey);
      saveCollapsedTreeGroups();
      renderSidebarTree();
      const next = [...$$("#sidebar-tree .tree-row[role='treeitem']")].find((r) => r.dataset.toggleGroup === togKey || (r.querySelector("[data-toggle-group]") && r.querySelector("[data-toggle-group]").dataset.toggleGroup === togKey));
      if (next) next.focus();
      return;
    }
    if (active.classList.contains("child-row")) {
      const grp = active.closest(".tree-group");
      const head = grp && grp.querySelector(".tree-row.mesh-row[role='treeitem']");
      if (head) {
        e.preventDefault();
        head.focus();
      }
    }
  }
});

// ---- Home View rendering
function actionsCellEl(cellName, key) {
  const busy = (key && busyCellKeys.get(key)) || busyCells.get(cellName);
  if (busy) {
    return domEl("span", { class: "act-busy", text: busy });
  }
  return domEl("span", { class: "home-row-actions" },
    SAVED_BACKUP_UI_ENABLED ? domEl("button", {
      class: "btn btn-xs home-row-save-btn",
      dataset: { act: "save-cell", cell: cellName },
      type: "button",
      title: `Save ${cellName} privately`,
      "aria-label": `Save ${cellName}`,
      text: "Save",
    }) : null,
    domEl("button", {
      class: "home-row-conv-btn",
      dataset: { act: "conversation", cell: cellName },
      type: "button",
      title: `View conversation for ${cellName}`,
      "aria-label": `View conversation for ${cellName}`,
      text: "⇄",
    }),
    domEl("button", { class: "ctx-trigger", dataset: { ctxKind: "cell", ctxId: cellName }, type: "button", title: "More actions", "aria-label": "More actions", text: "⋯" })
  );
}

function renderRollbackNoticeBanner(notice) {
  const existing = document.getElementById("rollback-notice-banner");
  if (!notice || !notice.message) {
    if (existing) existing.remove();
    return;
  }
  const key = `${notice.target_version || ""}|${notice.rolled_back_at || ""}`;
  if (existing && existing.dataset.noticeKey === key) {
    const msgEl = existing.querySelector(".rollback-banner-msg");
    if (msgEl) msgEl.textContent = notice.message;
    return;
  }
  if (existing) existing.remove();
  const anchor = document.getElementById("login-banner");
  if (!anchor || !anchor.parentNode) return;
  const dismissBtn = domEl("button", {
    id: "rollback-notice-dismiss",
    class: "btn btn-sm",
    type: "button",
    "aria-label": "Dismiss",
    text: "Dismiss",
  });
  const banner = domEl(
    "div",
    { id: "rollback-notice-banner", class: "rollback-banner", role: "status", dataset: { noticeKey: key } },
    domEl("div", { class: "rollback-banner-main" }, domEl("span", { class: "rollback-banner-msg", text: notice.message })),
    dismissBtn
  );
  dismissBtn.onclick = async () => {
    dismissBtn.disabled = true;
    banner.remove();
    if (snap && snap.rollback_notice) snap.rollback_notice = null;
    try {
      await call("DismissRollbackNotice", notice.target_version || "", notice.rolled_back_at || "");
    } catch (_) {}
  };
  anchor.insertAdjacentElement("afterend", banner);
}

function renderUpdatedNoticeBanner(notice) {
  const existing = document.getElementById("updated-notice-banner");
  if (!notice || !notice.message) {
    if (existing) existing.remove();
    return;
  }
  const key = `${notice.version || ""}|${notice.prev_version || ""}|${notice.can_rollback ? "1" : "0"}`;
  if (existing && existing.dataset.noticeKey === key) {
    const msgEl = existing.querySelector(".rollback-banner-msg");
    if (msgEl) msgEl.textContent = notice.message;
    return;
  }
  if (existing) existing.remove();
  const anchor = document.getElementById("rollback-notice-banner") || document.getElementById("login-banner");
  if (!anchor || !anchor.parentNode) return;
  const actions = [];
  if (notice.can_rollback) {
    const rbBtn = domEl("button", {
      id: "updated-notice-rollback",
      class: "btn btn-sm",
      type: "button",
      text: "Back to previous version",
    });
    rbBtn.onclick = () => {
      openConfirmModal({
        title: "Back to previous version?",
        body: `Go back from ${notice.version || "this version"} to ${notice.prev_version || "the previous version"} and restart a4sx Mesh. Your cells keep running while the app restarts.`,
        confirmLabel: "Back to previous version",
        confirmClass: "btn-primary",
        onConfirm: async () => {
          rbBtn.disabled = true;
          try {
            const res = await call("RollbackToPrevious");
            if (res && !res.ok) {
              showToast(res, false);
              rbBtn.disabled = false;
            } else if (res) {
              showToast(res, false);
            }
          } catch (err) {
            showToast({ ok: false, status: "error", summary: "Couldn't go back to the previous version", error: String((err && err.message) || err) }, false);
            rbBtn.disabled = false;
          }
        },
      });
    };
    actions.push(rbBtn);
  }
  const dismissBtn = domEl("button", {
    id: "updated-notice-dismiss",
    class: "btn btn-sm",
    type: "button",
    "aria-label": "Dismiss",
    text: "Dismiss",
  });
  dismissBtn.onclick = async () => {
    dismissBtn.disabled = true;
    banner.remove();
    if (snap && snap.updated_notice) snap.updated_notice = null;
    try {
      await call("DismissUpdatedNotice", notice.version || "", notice.prev_version || "");
    } catch (_) {}
  };
  actions.push(dismissBtn);
  const banner = domEl(
    "div",
    { id: "updated-notice-banner", class: "rollback-banner", role: "status", dataset: { noticeKey: key } },
    domEl("div", { class: "rollback-banner-main" }, domEl("span", { class: "rollback-banner-msg", text: notice.message })),
    domEl("div", { class: "btn-group" }, ...actions)
  );
  anchor.insertAdjacentElement("afterend", banner);
}

// missing a4sx.exe notice: begin
function renderMissingCLINoticeBanner(notice) {
  const existing = document.getElementById("missing-cli-notice-banner");
  if (!notice || !notice.message) {
    if (existing) existing.remove();
    return;
  }
  const canInstall = !!notice.can_install_from_self;
  const btnLabel = notice.button_label || (canInstall ? "Install again" : "Open the download page");
  const dlURL = notice.download_url || "https://session-exchange.com";
  const key = `${notice.install_dir || ""}|${canInstall ? "1" : "0"}|${notice.message}|${btnLabel}|${dlURL}`;
  if (existing && existing.dataset.noticeKey === key) {
    const msgEl = existing.querySelector(".rollback-banner-msg");
    if (msgEl) msgEl.textContent = notice.message;
    return;
  }
  if (existing) existing.remove();
  const anchor = document.getElementById("login-banner");
  if (!anchor || !anchor.parentNode) return;
  const actionBtn = domEl("button", {
    id: "missing-cli-install-again",
    class: "btn btn-sm btn-primary",
    type: "button",
    "aria-label": btnLabel,
    text: btnLabel,
  });
  const banner = domEl(
    "div",
    { id: "missing-cli-notice-banner", class: "rollback-banner", role: "alert", dataset: { noticeKey: key } },
    domEl("div", { class: "rollback-banner-main" }, domEl("span", { class: "rollback-banner-msg", text: notice.message })),
    actionBtn
  );
  actionBtn.onclick = async () => {
    if (actionBtn.disabled) return;
    actionBtn.disabled = true;
    try {
      if (canInstall) {
        await runInstallA4SX();
      } else {
        await openHttpsURL(safeSessionExchangeURL(dlURL) || "https://session-exchange.com");
      }
    } finally {
      actionBtn.disabled = false;
    }
  };
  anchor.insertAdjacentElement("afterend", banner);
}
// missing a4sx.exe notice: end
// The cells that were open before the last sign-in and aren't now (cellsopen.go).
function cellsBeforeEl(rows) {
  const cells = rows.filter((r) => r.before);
  if (!cells.length) return null;
  const how = (r) => r.open ? domEl("button", { class: "btn btn-xs", type: "button", dataset: { beforeOpen: r.name }, "aria-label": `Open «${r.name}»`, text: "Open" })
    : domEl("button", { class: "btn btn-xs", type: "button", dataset: { beforeCell: r.name }, "aria-label": `How to open «${r.name}»`, text: "How to open" });
  return domEl("div", { id: "cells-before", class: "rollback-banner", role: "status" },
    domEl("div", { class: "rollback-banner-main cells-before-main" },
      domEl("span", { class: "rollback-banner-msg", text: cells.length > 1 ? "These cells were open before you last signed in and aren't open now:" : "This cell was open before you last signed in and isn't open now:" }),
      ...cells.map((r, i) => domEl("span", { class: "cells-before-cell" }, `«${r.name}»${i < cells.length - 1 ? "," : ""}`, how(r)))),
    domEl("button", { class: "btn btn-sm", type: "button", dataset: { beforeClose: "1" }, text: "Close" }));
}
let cellsBeforeKey = "";
function renderCellsBefore() {
  const rows = [...cellsBack.values()], key = JSON.stringify(rows.filter((r) => r.before).map((r) => [r.name, r.open]));
  if (key === cellsBeforeKey) return; // a button that has the focus keeps it
  cellsBeforeKey = key;
  const old = $("#cells-before"), el = cellsBeforeEl(rows);
  if (old) old.remove();
  if (!el) return;
  el.onclick = (e) => {
    const cell = e.target.closest("[data-before-cell]"), open = e.target.closest("[data-before-open]");
    if (open) runCellAction("open", open.dataset.beforeOpen);
    if (cell) selectEntity({ kind: "cell", id: cell.dataset.beforeCell }, true);
    if (!e.target.closest("[data-before-close]")) return;
    for (const r of cellsBack.values()) r.before = false;
    renderCellsBefore();
    call("CloseCellsBefore").catch(() => {});
  };
  $("#login-banner").insertAdjacentElement("afterend", el);
}

function updateTopbarHostSummary(s = snap) {
  if (!s) return;
  const cells = cellsOf(s);
  const signedIn = isSignedIn(s.me);
  const hostName = displayHost(s);
  const allAcross = allCellsAcrossMeshes(s);
  const online = allAcross.filter((c) => c.presence === "online").length;
  const localOnline = cells.filter((c) => localCellState(c, s).running).length;
  const hostDot = $("#topbar-host-dot");
  const summaryEl = $("#topbar-host-summary");
  if (!hostDot || !summaryEl) return;
  if (isPresenceUnavailable(s, live)) {
    hostDot.className = "dot";
    summaryEl.textContent = signedIn !== false
      ? `${hostName} · status unavailable`
      : `${hostName} · Not signed in`;
    return;
  }
  hostDot.className = "dot " + (signedIn ? (online > 0 ? "good" : "accent") : "");
  const onlineSummary = online !== localOnline
    ? `${online} online across all meshes`
    : `${online} online`;
  summaryEl.textContent = signedIn !== false
    ? `${hostName} · ${onlineSummary}`
    : `${hostName} · Not signed in`;
}

function render() {
  if (!snap) return;
  const s = snap;
  renderRollbackNoticeBanner(s.rollback_notice || null);
  renderUpdatedNoticeBanner(s.updated_notice || null);
  renderMissingCLINoticeBanner(s.missing_cli_notice || null);
  renderCellsBefore();
  const cells = cellsOf(s);
  const meshes = meshesOf(s);
  const signedIn = isSignedIn(s.me);

  peerNames.clear();
  for (const c of allCellsAcrossMeshes(s)) if (c.instance_id) peerNames.set(c.instance_id, c.name);
  for (const c of cells) if (c.instance_id) peerNames.set(c.instance_id, c.name);

  // Topbar host summary
  updateTopbarHostSummary(s);
  const updatedDate = (s && typeof s.at === "number" && Number.isFinite(s.at) && s.at > 0) ? new Date(s.at * 1000) : null;
  $("#updated").textContent = (updatedDate && !isNaN(updatedDate.getTime()))
    ? updatedDate.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })
    : "";
  updateTopbarTitle();

  // Build indexes
  sessionIndex.clear();
  cellIndex.clear();
  const byCell = new Map();
  for (const r of s.sessions || []) {
    if (r.session_id) sessionIndex.set(r.session_id, r);
    if (r.cell) (byCell.get(r.cell) || byCell.set(r.cell, []).get(r.cell)).push(r);
  }
  const serverHarness = new Map(meCells(s).map((c) => [c.name, c.harness]));

  const sorted = [...cells].sort((a, b) => localCellSortRank(a, s) - localCellSortRank(b, s) || a.name.localeCompare(b.name));
  const showSelect = cellsLifecycleEnabled();
  const validKeys = new Set(cells.map((c) => cellKey(c.mesh_id || "", c.name)));
  for (const k of [...selectedCellKeys]) {
    if (!validKeys.has(k)) selectedCellKeys.delete(k);
  }
  const q = homeFilter.trim().toLowerCase();
  const statusCounts = { all: 0, online: 0, attention: 0, offline: 0 };
  const attnNow = computeAttention(s);
  const attnStoppedSet = new Set((attnNow.stoppedCells || []).map((x) => String(x.cell || "").toLowerCase()));
  const attnWaitingSet = new Set((attnNow.waitingCells || []).map((x) => String(x.name || "").toLowerCase()));
  const groupBuckets = new Map();
  for (const g of PROGRAM_GROUPS) groupBuckets.set(g.id, { id: g.id, label: g.label, cells: [], free: [] });
  const otherBucket = { id: PROGRAM_GROUP_OTHER.id, label: PROGRAM_GROUP_OTHER.label, cells: [], free: [] };
  const bucketFor = (gid) => groupBuckets.get(gid) || otherBucket;

  for (const c of sorted) {
    const st = localCellState(c, s);
    const loc = st.loc, f = st.f, ps = st.ps;
    const trouble = cellTrouble(c, s);
    const pushNotice = agyPushNotice(ps);
    const run = st.running;
    const effectiveOnline = run && !st.pluginInactive && !trouble;
    const canStop = run || f.state === "stale" || !!(f.pid || ps.pid);
    const k = cellHarnessKind(c.name, s, byCell, serverHarness);
    const cursorNotice = cursorAppOnlyNotice(k, harnessLabel(k, ps.harness || serverHarness.get(c.name)));
    const cellSess = byCell.get(c.name) || [];
    const activeSess = cellSess.find((r) => r.live && r.cwd) || cellSess.find((r) => r.cwd);
    const liveSess = cellSess.find((r) => r.live && r.pid) || cellSess.find((r) => r.pid);
    const policyURL = (c.policy && typeof c.policy.url === "string" && c.policy.url.startsWith("https://")) ? c.policy.url : "";
    const meshName = c.mesh_name || ps.mesh_name || (c.standalone ? "standalone" : "");
    cellIndex.set(c.name, {
      name: c.name,
      mesh_id: c.mesh_id || ps.mesh_id || "",
      mesh_name: meshName,
      instance_id: c.instance_id || ps.instance_id || "",
      pid: f.pid || ps.pid || 0,
      session_pid: (liveSess && liveSess.pid) || 0,
      session_harness: (liveSess && (liveSess.harness || liveSess.entrypoint)) || "",
      running: run,
      trouble,
      state: loc.state || (ps.reachable ? "running" : "stopped"),
      stale: f.state === "stale",
      canStop,
      harness_kind: k,
      harness_label: harnessLabel(k, ps.harness || serverHarness.get(c.name)),
      wake_mode: (ps && (ps.delivery_mode === "push" || ps.auto_wake === true))
        ? "auto"
        : ((ps && ps.delivery_mode === "pull" && ps.mcp_attach)
          ? "pull_only"
          : ((ps && ps.wake_mode) || (f && f.wake_mode) || wakeModeForKind(k) || ((ps && ps.mcp_attach) || (f && f.mcp_attach) ? "pull_only" : ""))),
      policy_url: policyURL,
      auto_allow_warning: c.auto_allow_warning || "",
      cwd: (activeSess && activeSess.cwd) || "",
      cwd_shown: (activeSess && activeSess.cwd_shown) || "",
      reboot_recovery: (s.reboot_recovery && s.reboot_recovery[c.name]) || "",
      needs_approval: !!c.needs_approval,
      registry_state: (c.registry && c.registry.state) || "",
      moved_away: c.moved_away || null,
      sessions: cellSess,
    });

    const livePSForStatus = ps;
    const stoppedByUserForStatus = stoppedByYou(s, c.name);
    const shouldRunStopped = !run && !stoppedByUserForStatus && (
      attnStoppedSet.has(c.name.toLowerCase()) ||
      String(f.state || "").toLowerCase() === "stale" ||
      Boolean(livePSForStatus && !livePSForStatus.reachable && isDeadProxyError(livePSForStatus.error))
    );
    const hasAttnItem = attnWaitingSet.has(c.name.toLowerCase()) || attnStoppedSet.has(c.name.toLowerCase());
    const needsAttn = Boolean(trouble || c.needs_approval || shouldRunStopped || hasAttnItem || (livePSForStatus && livePSForStatus.attention));
    statusCounts.all++;
    if (effectiveOnline) statusCounts.online++;
    else statusCounts.offline++;
    if (needsAttn) statusCounts.attention++;

    if (homeStatusFilter === "online" && !effectiveOnline) continue;
    if (homeStatusFilter === "offline" && effectiveOnline) continue;
    if (homeStatusFilter === "attention" && !needsAttn) continue;

    if (q) {
      const grpLabel = (groupBuckets.get(programGroupForKind(k)) || otherBucket).label;
      const stateWord = trouble ? "needs attention" : (run ? "running" : (stoppedByUserForStatus ? "stopped by you" : "stopped"));
      const hay = `${c.name} ${meshName} ${stateWord} ${trouble} ${harnessLabel(k, ps.harness || serverHarness.get(c.name))} ${grpLabel} ${cellSess.map((r) => displaySessionTitle(r) + " " + (r.name || "") + " " + (r.cwd || "")).join(" ")}`.toLowerCase();
      if (!hay.includes(q)) continue;
    }

    const det = [];
    if (ps.impl) det.push(ps.impl + (ps.version ? " " + ps.version : ""));
    if (ps.agy_attach) det.push(ps.push_ready && ps.inbox ? "agy push" : "agy pull");
    else if (ps.inbox) det.push("inbox");
    cellIndex.get(c.name).details = det.join(" · ");
    cellIndex.set(meshCellKey(c.mesh_id || ps.mesh_id, c.name), cellIndex.get(c.name));

    const wp = (s.wake_prompts && s.wake_prompts[c.name]) || null;
    const wakePromptEl = canShowExistingWakePrompt(c, ps, wp, k)
      ? existingWakePromptEl(c, ps, k)
      : null;
    bucketFor(programGroupForKind(k)).cells.push({ c, loc, f, ps, trouble, pushNotice, run, k, cursorNotice, meshName, cellSess, wakePromptEl, shouldRunStopped, stoppedByUser: stoppedByUserForStatus, key: cellKey(c.mesh_id || "", c.name) });
  }

  // First-minute visibility:
  // - Signed out: show ONLY 1 sentence + "Sign in to a4sx". Hide KPIs, tables, hints, secondary chrome.
  // - Signed in with 0 cells: show ONE focused "+ Add a chat" card listing detected programs; hide KPIs until first cell.
  const firstCellMode = signedIn && cells.length === 0;
  const showFullHome = signedIn && cells.length > 0;

  // Unattached open chats (not in a mesh yet) stand in their program's group below its cells with "Add".
  const allLiveFree = (s.sessions || []).filter((r) => r.live && !r.cell);
  const free = allLiveFree
    .filter((r) => {
      if (!q) return true;
      const hk = kindOf(r.harness || r.entrypoint, r.name, true);
      const hLbl = harnessLabel(hk, r.harness || r.entrypoint);
      const grpLabel = (groupBuckets.get(programGroupForKind(hk)) || otherBucket).label;
      return `${r.name || ""} ${r.cwd || ""} ${r.harness || ""} ${hLbl} ${grpLabel}`.toLowerCase().includes(q);
    })
    .sort((a, b) => (a.name || a.session_id || "").localeCompare(b.name || b.session_id || ""));
  if (showFullHome) {
    for (const r of free) {
      const hk = kindOf(r.harness || r.entrypoint, r.name, true);
      bucketFor(programGroupForKind(hk)).free.push({ r, hk });
    }
  }

  const orderedGroups = [...PROGRAM_GROUPS.map((g) => groupBuckets.get(g.id)), otherBucket]
    .filter((g) => g.cells.length > 0 || g.free.length > 0);
  const statusBar = $("#home-status-bar");
  if (statusBar) {
    statusBar.hidden = !showFullHome || cells.length < 2;
    const scAll = $("#home-sc-all"), scOn = $("#home-sc-online"), scAtt = $("#home-sc-attention"), scOff = $("#home-sc-offline");
    if (scAll) scAll.textContent = String(statusCounts.all);
    if (scOn) scOn.textContent = String(statusCounts.online);
    if (scAtt) scAtt.textContent = String(statusCounts.attention);
    if (scOff) scOff.textContent = String(statusCounts.offline);
    for (const b of $$("#home-status-bar .status-chip")) {
      const on = b.dataset.hstatus === homeStatusFilter;
      b.classList.toggle("on", on);
      b.setAttribute("aria-pressed", on ? "true" : "false");
    }
  }
  const hasHomeFilter = Boolean(q || homeStatusFilter !== "all");
  const filterCountEl = $("#home-filter-count");
  if (filterCountEl) {
    const matchedCells = orderedGroups.reduce((n, g) => n + g.cells.length, 0);
    const totalCount = cells.length + (showFullHome ? allLiveFree.length : 0);
    const matchedCount = matchedCells + (showFullHome ? free.length : 0);
    filterCountEl.hidden = !hasHomeFilter;
    filterCountEl.textContent = hasHomeFilter ? `Showing ${matchedCount} of ${totalCount}` : "";
  }
  const groupBodies = [];
  for (let gi = 0; gi < orderedGroups.length; gi++) {
    const g = orderedGroups[gi];
    const gRows = [];
    const headingId = `home-group-${g.id}`;
    gRows.push(
      domEl("tr", { class: "home-group-head", dataset: { groupHead: g.id } },
        showSelect && g.cells.length > 0
          ? domEl("th", { scope: "col", class: "col-select" },
              domEl("input", {
                type: "checkbox",
                class: "home-group-check",
                dataset: { groupCheck: g.id },
                "aria-label": `Select all cells in ${g.label}`,
              }))
          : (showSelect ? domEl("th", { scope: "col", class: "col-select" }) : null),
        domEl("th", { scope: "colgroup", colSpan: 6, class: "home-group-head-cell" },
          domEl("div", { class: "home-group-head-inner" },
            domEl("h3", { class: "home-group-title", id: headingId, text: g.label }),
            g.cells.length > 0
              ? domEl("span", {
                  class: "home-group-count",
                  text: (() => {
                    const runningN = g.cells.filter((item) => item.run).length;
                    return runningN > 0 ? `${runningN}/${g.cells.length} running` : String(g.cells.length);
                  })(),
                })
              : null
          )
        )
      )
    );

    const dataRows = [];
    for (const item of g.cells) {
      const { c, loc, f, ps, trouble, pushNotice, run, k, cursorNotice, meshName, cellSess, wakePromptEl, shouldRunStopped, stoppedByUser, key } = item;
      const livePS = ps;
      const statePill = cellStatePill(run, trouble, f, loc);
      const shownStatePill = cellDisplayStatePill(run, trouble, f, loc, stoppedByUser, shouldRunStopped);
      const dotSpec = cellDotSpec(run, trouble, c.needs_approval, stoppedByUser, shouldRunStopped);
      const attnPill = cellAttentionPill(livePS);
      const isSel = selectedItem && selectedItem.kind === "cell" && selectedItem.id === c.name;
      const actLabel = run ? "quiet" : "–";

      dataRows.push(
        domEl("tr", {
          tabindex: "0",
          dataset: { cell: c.name, cellKey: key, meshId: c.mesh_id || "", instanceId: c.instance_id || "" },
          class: (run ? "" : "dim") + (isSel ? " selected" : "") + (highlightCell === c.name ? " highlight" : ""),
        },
          showSelect
            ? domEl("td", { class: "col-select" },
                domEl("input", {
                  type: "checkbox",
                  class: "home-cell-check",
                  checked: selectedCellKeys.has(key),
                  disabled: bulkInFlight,
                  dataset: { cellKey: key, groupId: g.id },
                  "aria-label": `Select cell ${c.name}${meshName ? ` in ${meshName}` : ""}`,
                }))
            : null,
          domEl("td", { class: "col-name" },
            domEl("span", { class: "cell-name-wrap" }, badgeEl(k), domEl("span", { class: "cell-name-text", title: c.name, text: c.name }), attnPill),
            meshName ? domEl("div", { class: "mesh-under-name", title: meshName, text: meshName }) : null,
            cellSubInlineEl(c.name, true),
            trouble ? domEl("div", { class: "muted cell-trouble", title: trouble, text: trouble }) : null,
            pushNotice ? domEl("div", { class: "muted cell-trouble cell-push-notice", title: pushNotice, text: pushNotice }) : null,
            pushNotice ? domEl("button", {
              class: "btn btn-xs btn-ghost cell-push-copy",
              type: "button",
              text: "Copy command",
              onclick: (ev) => { ev.stopPropagation(); copyText(`a4sx cell attach --as ${c.name}`, "command"); },
            }) : null,
            cursorNotice ? domEl("div", { class: "muted cell-trouble cell-cursor-note", title: cursorNotice, text: cursorNotice }) : null,
            wakePromptEl),
          domEl("td", { class: "act" },
            domEl("span", { class: "cell-act-wrap" },
              cellStateDotEl(dotSpec),
              domEl("span", { class: "cell-act-text", text: actLabel }))),
          domEl("td", { class: "col-state" }, shownStatePill),
          domEl("td", { class: "col-mesh", title: meshName, text: meshName }),
          domEl("td", { class: "col-sub" }, cellSubscriptionEl(c.name, true)),
          domEl("td", { class: "actions" }, actionsCellEl(c.name, key))
        )
      );

      for (const r of cellSess) {
        const hk = kindOf(r.harness || r.entrypoint, r.cell || r.name, true);
        const sid = r.session_id || "";
        const chatName = displaySessionTitle(r);
        const sessSel = selectedItem && selectedItem.kind === "session" && selectedItem.id === sid;
        const actText = r.live ? (r.status === "busy" ? "working" : (r.status || "idle")) : "—";
        const statePill = r.live
          ? domEl("span", { class: "pill pill-dim", text: "session" })
          : domEl("span", { class: "pill pill-dim", text: "not running" });
        dataRows.push(
          domEl("tr", {
            tabindex: "0",
            dataset: { session: sid },
            class: "child" + (r.live ? "" : " dim") + (sessSel ? " selected" : ""),
          },
            showSelect ? domEl("td", { class: "col-select" }) : null,
            domEl("td", { class: "col-name" },
              domEl("span", { class: "cell-name-wrap" },
                domEl("span", { class: "cell-child-branch", "aria-hidden": "true", text: "└" }),
                badgeEl(hk),
                domEl("span", { class: "cell-name-text", title: chatName, text: chatName }))),
            domEl("td", { class: "act" }, domEl("span", { class: "cell-act-text", text: actText })),
            domEl("td", { class: "col-state" }, statePill),
            domEl("td", { class: "col-mesh" }),
            domEl("td", { class: "col-sub" }, domEl("span", { class: "muted sub-empty", text: "–" })),
            domEl("td", { class: "actions" },
              domEl("span", { class: "home-row-actions" },
                SAVED_BACKUP_UI_ENABLED ? domEl("button", {
                  class: "btn btn-xs home-row-save-btn",
                  dataset: { act: "save-chat", sid },
                  type: "button",
                  title: `Save ${chatName} privately`,
                  "aria-label": `Save ${chatName}`,
                  text: "Save",
                }) : null,
                domEl("span", { class: "home-row-action-slot", "aria-hidden": "true" }),
                domEl("button", { class: "ctx-trigger", dataset: { ctxKind: "session", ctxId: sid }, type: "button", title: "More actions", "aria-label": "More actions", text: "⋯" })
              )
            )
          )
        );
      }
    }

    if (g.free.length > 0) {
      const isFreeOpen = Boolean(q) || expandedFreeGroups.has(g.id);
      const freeLabel = g.free.length === 1
        ? "1 chat not in a mesh"
        : `${g.free.length} chats not in a mesh`;
      dataRows.push(
        domEl("tr", { class: "home-free-toggle-row" },
          showSelect ? domEl("td", { class: "col-select" }) : null,
          domEl("td", { colSpan: 6, class: "home-free-toggle-cell" },
            domEl("button", {
              type: "button",
              class: "home-free-toggle-btn",
              dataset: { freeToggle: g.id },
              "aria-expanded": isFreeOpen ? "true" : "false",
            },
              domEl("span", { class: "home-free-chevron", "aria-hidden": "true", text: isFreeOpen ? "▾" : "▸" }),
              domEl("span", { text: freeLabel })
            )
          )
        )
      );
      if (isFreeOpen) {
        for (const item of g.free) {
          const { r, hk } = item;
          const sid = r.session_id || "";
          const sessSel = selectedItem && selectedItem.kind === "session" && selectedItem.id === sid;
          const chatName = displaySessionTitle(r);
          dataRows.push(
            domEl("tr", {
              tabindex: "0",
              dataset: { session: sid, unattached: "1" },
              class: "unattached-row" + (sessSel ? " selected" : ""),
            },
              showSelect ? domEl("td", { class: "col-select" }) : null,
              domEl("td", { class: "col-name" }, domEl("span", { class: "cell-name-wrap" }, badgeEl(hk), domEl("span", { class: "cell-name-text", title: chatName, text: chatName }))),
              domEl("td", { class: "act", text: r.status === "busy" ? "working" : (r.status || "idle") }),
              domEl("td", { class: "col-state" },
                domEl("button", {
                  class: "btn btn-xs btn-primary home-unatt-add-btn",
                  dataset: { act: "convert-session", sid },
                  type: "button",
                  "aria-label": `Add ${chatName} to a mesh`,
                  text: "Add",
                })
              ),
              domEl("td", { class: "col-mesh" }),
              domEl("td", { class: "col-sub" }, domEl("span", { class: "muted sub-empty", text: "–" })),
              domEl("td", { class: "actions" },
                domEl("span", { class: "home-row-actions" },
                  SAVED_BACKUP_UI_ENABLED ? domEl("button", {
                    class: "btn btn-xs home-row-save-btn",
                    dataset: { act: "save-chat", sid },
                    type: "button",
                    title: `Save ${chatName} privately`,
                    "aria-label": `Save ${chatName}`,
                    text: "Save",
                  }) : null,
                  domEl("span", { class: "home-row-action-slot", "aria-hidden": "true" }),
                  domEl("button", { class: "ctx-trigger", dataset: { ctxKind: "session", ctxId: sid }, type: "button", title: "More actions", "aria-label": "More actions", text: "⋯" })
                )
              )
            )
          );
        }
      }
    }

    if (dataRows.length) dataRows[dataRows.length - 1].classList.add("home-group-last");
    gRows.push(...dataRows);
    const bodyEl = domEl("tbody", {
      class: "home-group" + (gi > 0 ? " has-gap" : ""),
      role: "rowgroup",
      "aria-labelledby": headingId,
      dataset: { group: g.id },
    }, ...gRows);
    groupBodies.push(bodyEl);
  }

  if (!groupBodies.length) {
    const queryLabel = homeFilter.trim();
    groupBodies.push(
      domEl("tbody", { class: "home-group-empty" },
        domEl("tr", null,
          domEl("td", { colSpan: showSelect ? 7 : 6, class: "table-empty-cell" },
            domEl("div", { text: hasHomeFilter ? (q ? `No matching local cells for “${queryLabel}”.` : `No local cells in status “${homeStatusFilter}”.`) : "No cells configured on this computer yet." }),
            hasHomeFilter ? domEl("div", { class: "table-empty-sub" },
                  domEl("button", {
                    id: "home-search-clear",
                    class: "btn btn-sm btn-ghost table-empty-clear",
                    type: "button",
                    text: "Clear filter",
                    onclick: () => {
                      const sEl = $("#home-search");
                      if (sEl) sEl.value = "";
                      homeFilter = "";
                      homeStatusFilter = "all";
                      render();
                      if (sEl) sEl.focus();
                    },
                  })
                )
              : domEl("div", { class: "table-empty-sub", text: "Click + Add a chat to connect a local chat, or + Add cell." })
          )
        )
      )
    );
  }
  const homeTableEl = $("#home-table");
  const selectAllTh = $("#home-select-all-th");
  if (selectAllTh) selectAllTh.hidden = !showSelect;
  if (homeTableEl) {
    homeTableEl.classList.toggle("home-table-selectable", showSelect);
    for (const old of [...homeTableEl.querySelectorAll("tbody")]) old.remove();
    homeTableEl.append(...groupBodies);
  }
  syncSelectCheckboxes();
  syncBulkToolbar();

  const cardsEl = $("#cards");
  const secBarEl = $("#home-section-bar");
  const tableWrapEl = $("#home-table-wrap");
  const hostSetupEl = $("#host-setup-section");
  const firstCellCard = $("#home-first-cell-card");
  const unattSec = $("#unattached-section");
  if (cardsEl) cardsEl.hidden = !showFullHome;
  if (secBarEl) secBarEl.hidden = !showFullHome;
  if (tableWrapEl) tableWrapEl.hidden = !showFullHome;
  if (hostSetupEl) hostSetupEl.hidden = !showFullHome;
  if (firstCellCard) firstCellCard.hidden = !firstCellMode;
  if (firstCellMode) updateFirstCellProgramsText();

  // Unattached sessions are now rendered inside their program's group in #home-table when showFullHome is true,
  // and inside #home-first-cell-card (with a single "Add" button each, no jargon) when firstCellMode is true.
  const firstChatsWrap = $("#home-first-chats-wrap");
  const firstChatsList = $("#home-first-chats-list");
  const firstChatsCount = $("#home-first-chats-count");
  const firstEmptyWrap = $("#home-first-empty");
  const firstEmptySteps = $("#home-first-empty-steps");
  const firstEmptyLead = $("#home-first-empty-lead");
  if (firstChatsWrap) firstChatsWrap.hidden = !firstCellMode || free.length === 0;
  if (firstChatsCount) firstChatsCount.textContent = String(free.length);
  if (firstEmptyWrap) firstEmptyWrap.hidden = !firstCellMode || free.length > 0;
  if (firstCellMode && free.length === 0) {
    renderEmptyChatSteps(firstEmptySteps, firstEmptyLead);
  }
  if (firstChatsList) {
    if (firstCellMode && free.length) {
      firstChatsList.replaceChildren(...free.map((r) => {
        const hk = kindOf(r.harness || r.entrypoint, r.name, true);
        const sid = r.session_id || "";
        const chatName = displaySessionTitle(r);
        const hLbl = harnessLabel(hk, r.harness || r.entrypoint);
        const subText = (hLbl !== "—" ? hLbl : "Open chat") + (r.cwd ? ` · ${folderShown(r)}` : "");
        return domEl("div", { class: "first-chat-row", dataset: { session: sid } },
          domEl("div", { class: "first-chat-main" },
            badgeEl(hk),
            domEl("div", { class: "first-chat-info" },
              domEl("div", { class: "first-chat-name", text: chatName }),
              domEl("div", { class: "first-chat-sub muted", text: subText })
            )
          ),
          domEl("div", { class: "btn-group" },
            SAVED_BACKUP_UI_ENABLED ? domEl("button", {
              class: "btn btn-sm home-row-save-btn",
              dataset: { act: "save-chat", sid },
              type: "button",
              "aria-label": `Save ${chatName}`,
              text: "Save",
            }) : null,
            domEl("button", {
              class: "btn btn-sm btn-primary first-chat-add-btn",
              dataset: {
                act: "add-first-chat",
                sid,
                harness: r.harness || r.entrypoint || "",
                program: hLbl !== "—" ? hLbl : "",
                title: chatName,
                folder: r.cwd || "",
                pid: r.pid ? String(r.pid) : "",
                live: "1",
              },
              type: "button",
              "aria-label": `Add ${chatName}`,
              text: "Add",
            })
          )
        );
      }));
    } else {
      firstChatsList.replaceChildren();
    }
  }

  // After adding 1st chat, prompt user clearly to add a 2nd chat (or invite a teammate) and try the first message.
  const secondChatCard = $("#home-second-chat-card");
  const showSecondChat = signedIn && cells.length === 1;
  if (secondChatCard) {
    secondChatCard.hidden = !showSecondChat;
    if (showSecondChat) {
      const firstCell = cells[0];
      const firstName = (firstCell && firstCell.name) || "";
      const titleEl = $("#home-second-chat-title");
      const subEl = $("#home-second-chat-sub");
      const tryEl = $("#home-second-chat-try");
      if (titleEl) {
        titleEl.textContent = firstName
          ? `Nice — “${firstName}” is added.`
          : "Nice — your first chat is added.";
      }
      if (subEl) {
        subEl.textContent = free.length > 0
          ? (free.length === 1
            ? "1 more open chat is ready to add — add it so they can send each other messages, or invite a teammate."
            : `${free.length} more open chats are ready to add — add a second chat so they can send each other messages, or invite a teammate.`)
          : "Add a second chat so they can send each other messages, or invite a teammate.";
      }
      if (tryEl) {
        tryEl.textContent = firstName
          ? `Once a second chat is added, ask “${firstName}” to say hello to it.`
          : "Once a second chat is added, ask one to say hello to the other.";
      }
    }
  }

  // On Home view, once 2+ chats exist and no messages have flowed in the last hour, show a plain first-message prompt.
  const homeMsgTip = $("#home-first-message-tip");
  const homeMsgTipText = $("#home-first-message-tip-text");
  if (homeMsgTip && homeMsgTipText) {
    const msgs1hHome = ((live && live.hour && ((live.hour.delivered || 0) + (live.hour.sent || 0))) || 0);
    if (signedIn && cells.length >= 2 && msgs1hHome === 0) {
      const pair = helloPair(cells, s);
      if (pair) {
        homeMsgTipText.replaceChildren(
          domEl("strong", { text: `Ready to test: ask “${pair[0]}” to say hello to “${pair[1]}”.` })
        );
        homeMsgTip.hidden = false;
      } else {
        homeMsgTip.hidden = true;
      }
    } else {
      homeMsgTip.hidden = true;
    }
  }

  renderFirstRunChecklist(s, live);

  unattSec.hidden = showFullHome || firstCellMode || !signedIn || free.length === 0;
  $("#unattached-count").textContent = String(free.length);
  if (!showFullHome && free.length) {
    $("#unattached-list").replaceChildren(...free.map((r) => {
      const hk = kindOf(r.harness || r.entrypoint, r.name, true);
      const sid = r.session_id || "";
      const isSel = selectedItem && selectedItem.kind === "session" && selectedItem.id === sid;
      const hLbl = harnessLabel(hk, r.harness || r.entrypoint);
      const subText = (hLbl !== "—" ? hLbl : "Local session") + (r.pid ? ` · PID ${r.pid}` : "") + (r.cwd ? ` · ${folderShown(r)}` : "");
      return domEl("div", { class: "session-card" + (isSel ? " selected" : ""), tabindex: "0", role: "button", dataset: { session: sid } },
        domEl("div", { class: "session-card-main" },
          badgeEl(hk),
          domEl("div", { class: "session-card-info" },
            domEl("div", { class: "session-card-name", text: displaySessionTitle(r) }),
            domEl("div", { class: "session-card-sub", text: subText })
          )
        ),
        domEl("div", { class: "btn-group" },
          focusSupported ? domEl("button", { class: "btn btn-xs", dataset: { act: "focus-session", sid, pid: r.pid || 0 }, type: "button", text: "Bring to front" }) : null,
          SAVED_BACKUP_UI_ENABLED ? domEl("button", { class: "btn btn-xs home-row-save-btn", dataset: { act: "save-chat", sid }, type: "button", "aria-label": `Save ${displaySessionTitle(r)}`, text: "Save" }) : null,
          domEl("button", { class: "btn btn-xs btn-primary", dataset: { act: "convert-session", sid }, type: "button", text: "Add" }),
          domEl("button", { class: "ctx-trigger", dataset: { ctxKind: "session", ctxId: sid }, type: "button", title: "More actions", "aria-label": "More actions", text: "⋯" })
        )
      );
    }));
  }

  const errEntries = Object.entries(s.errors || {}).filter(([k, v]) => safeErrorText(k) || safeErrorText(v));
  const prob = $("#problems");
  if (signedIn === false || errEntries.length === 0) {
    prob.hidden = true;
    prob.replaceChildren();
  } else {
    const errDetailsMap = (s.error_details && typeof s.error_details === "object") ? s.error_details : {};
    const mapped = errEntries.map(([k, v]) => {
      const item = friendlyProblemEntry(k, v);
      const rawDet = safeErrorText(errDetailsMap[k]);
      if (isPlainErrorSentence(v)) item.message = safeErrorText(v);
      if (rawDet) {
        item.detail = `${item.key || "error"}: ${rawDet}`;
        item.hasRawDetail = rawDet !== item.message;
      }
      return item;
    });
    const uniqueMsgs = [];
    const seenMsgs = new Set();
    let needSignIn = false;
    let needSettings = false;
    const rawDetails = [];
    for (const item of mapped) {
      if (item.action === "signin") needSignIn = true;
      if (item.action === "settings") needSettings = true;
      if (!seenMsgs.has(item.message)) {
        seenMsgs.add(item.message);
        uniqueMsgs.push(item.message);
      }
      if (item.hasRawDetail) rawDetails.push(item.detail);
    }
    const probActions = [];
    if (needSignIn) {
      probActions.push(makeActionBtn("Sign in", () => beginLogin(), { primary: true }));
    }
    probActions.push(makeActionBtn("Retry", () => refreshNow()));
    if (needSettings) {
      probActions.push(makeActionBtn("Open Settings", () => openSettings("host")));
    }
    if (rawDetails.length) {
      probActions.push(makeActionBtn("Copy details", () => copyText(rawDetails.join("\n"), "error details"), { ghost: true }));
    }
    const probChildren = [
      ...uniqueMsgs.map((msg) => domEl("div", { text: msg })),
      domEl("div", { class: "btn-group", style: { marginTop: "8px", flexWrap: "wrap" } }, ...probActions),
    ];
    if (rawDetails.length) {
      probChildren.push(
        domEl("details", { style: { marginTop: "6px" } },
          domEl("summary", { class: "muted", text: "Details" }),
          domEl("div", { class: "mono muted", style: { marginTop: "4px", whiteSpace: "pre-wrap", fontSize: "11.5px" }, text: rawDetails.join("\n") })
        )
      );
    }
    prob.replaceChildren(...probChildren);
    prob.hidden = false;
  }

  renderCards();
  renderLive();
  renderHostSetup();
  renderAttentionUI();
  renderSidebarTree();
  renderMesh();
  renderAccounts();
  renderAuthUI();
  renderInspector();
  if (layout4Enabled()) {
    if (currentView === "chat") renderLayout4ChatView();
    if (currentView === "more" && l4MoreSettingsTab === "restart") renderLayout4MoreRestartPanel();
  }
  traffic.layout();
  updateDataInfo();
}

$("#home-search").oninput = (e) => {
  homeFilter = e.target.value;
  render();
};
$("#home-search").addEventListener("keydown", (e) => {
  if (e.key === "Escape" && e.target.value) {
    e.preventDefault();
    e.stopPropagation();
    e.target.value = "";
    homeFilter = "";
    render();
  }
});

let lastCardsSig = "";
function renderCards() {
  if (!snap) return;
  const s = snap, cells = cellsOf(s), meshes = meshesOf(s);
  const running = cells.filter((c) => isLocalCellRunning(c, s)).length;
  const signedIn = isSignedIn(s.me);
  const attn = computeAttention(s);
  const waitingSub = signedIn && attn.total ? attn.parts.join(" · ") : "all clear";
  const sig = `${running}|${cells.length}|${signedIn ? 1 : 0}|${attn.total}|${waitingSub}|${meshes.length}`;
  if (sig === lastCardsSig) return;
  lastCardsSig = sig;
  const card = (h, v, col, sub) => domEl("div", { class: "kpi-card" },
    domEl("div", { class: "h", text: h }),
    domEl("div", { class: "v", style: { color: col }, text: String(v) }),
    domEl("div", { class: "s", text: sub })
  );
  const waitingCard = domEl("button", {
    type: "button",
    class: "kpi-card kpi-card-btn",
    title: waitingSub,
    onclick: reviewAttention,
  },
    domEl("div", { class: "h", text: "Waiting for you" }),
    domEl("div", { class: "v", style: { color: signedIn && attn.total ? "var(--warn-fg)" : "var(--muted)" }, text: String(signedIn ? attn.total : "–") }),
    domEl("div", { class: "s", text: waitingSub })
  );
  $("#cards").replaceChildren(
    card("Cells running", running, "var(--accent)", `of ${cells.length} on this ${isMacOS() ? "Mac" : "PC"}`),
    waitingCard,
    card("Meshes", meshes.length, "var(--fg-strong)", meshes.length === 1 ? "1 connected" : `${meshes.length} connected`)
  );
}

function liveCellStats(cellName) {
  const f = (snap && snap.flows && snap.flows[cellName]) || {};
  const ps = (live && live.proxies && live.proxies[cellName]) || (snap && snap.proxies && snap.proxies[cellName]);
  const conn = new Map();
  for (const x of (live && live.seen) || []) if (x.cell === cellName) conn.set(label(x.peer), "");
  for (const x of (live && live.links) || []) if (x.cell === cellName) conn.set(label(x.peer), x.transport);
  const peers = [...conn].sort();
  const linkTotal = ps && ps.reachable ? ps.links : f.links;
  const relayTotal = ps && ps.reachable && ps.has_links
    ? (ps.link_list || []).filter((l) => l.state === "up" && (l.transport === "relay" || l.via === "relay")).length
    : (f.relay || 0);
  const count = linkTotal != null ? `${plural(linkTotal, "link")} (${relayTotal} relay)` : (peers.length ? plural(peers.length, "peer") : "");
  const connected = peers.length ? `${count}: ${peers.map(([p, t]) => p + (t === "relay" ? "·r" : "")).join(", ")}` : count;
  const h = (live && live.cell_hour && live.cell_hour[cellName]) || {};
  const h1Parts = [];
  if (h.in) h1Parts.push(`▼${h.in}`);
  if (h.out) h1Parts.push(`▲${h.out}`);
  if (h.dropped) h1Parts.push(`✕${h.dropped}`);
  const pc = (live && live.per_cell && live.per_cell[cellName]) || null;
  const rate = pc ? `${pc.hot ? "●" : "◐"} ▼${pc.in || 0} ▲${pc.out || 0}/m` : "";
  return { connected, hour1h: h1Parts.join(" "), rate };
}

function computeFirstRunChecklist(s, liveData, dismissed) {
  const signedIn = isSignedIn(s && s.me);
  const meshList = meshesOf(s);
  const localCells = cellsOf(s);
  const accountCells = meCells(s);
  const peerMap = (s && s.mesh_peers && typeof s.mesh_peers === "object") ? s.mesh_peers : {};
  const hasMesh = signedIn && (
    meshList.length > 0 ||
    Object.keys(peerMap).length > 0 ||
    localCells.some((c) => c && c.mesh_id && c.mesh_id !== "standalone") ||
    accountCells.some((c) => c && c.mesh_id && c.mesh_id !== "standalone")
  );

  const seenCells = new Set();
  const addCell = (c, fallbackMesh) => {
    if (!c || typeof c !== "object") return;
    const name = typeof c.name === "string" ? c.name.trim() : "";
    const iid = typeof c.instance_id === "string" ? c.instance_id.trim() : "";
    if (!name && !iid) return;
    const mid = (typeof c.mesh_id === "string" && c.mesh_id.trim()) || fallbackMesh || "";
    seenCells.add(`${mid}:${name || iid}`);
  };
  for (const c of localCells) addCell(c, "");
  for (const c of accountCells) addCell(c, "");
  for (const [mid, entry] of Object.entries(peerMap)) {
    const list = (entry && (entry.peers || entry.cells)) || [];
    if (Array.isArray(list)) {
      for (const p of list) addCell(p, mid);
    }
  }
  const twoCells = hasMesh && seenCells.size >= 2;

  let hasReply = false;
  let hasSent = false;
  if (twoCells) {
    if (liveData && liveData.hour && ((liveData.hour.delivered || 0) > 0 || (liveData.hour.in || 0) > 0)) {
      hasReply = true;
    }
    if (!hasReply && liveData && Array.isArray(liveData.recent)) {
      hasReply = liveData.recent.some((ev) => ev && (ev.kind === "delivered" || ev.kind === "in"));
    }
    if (!hasReply && liveData && liveData.proxies && typeof liveData.proxies === "object") {
      hasReply = Object.values(liveData.proxies).some((ps) => ps && ps.counters && (ps.counters.msgs_in || 0) > 0);
    }
    if (!hasReply && liveData && liveData.cell_hour && typeof liveData.cell_hour === "object") {
      hasReply = Object.values(liveData.cell_hour).some((ch) => ch && ((ch.delivered || 0) > 0 || (ch.in || 0) > 0));
    }
    if (!hasReply && s && s.proxies && typeof s.proxies === "object") {
      hasReply = Object.values(s.proxies).some((ps) => ps && ps.counters && (ps.counters.msgs_in || 0) > 0);
    }
    hasSent = hasReply;
    if (!hasSent && liveData && liveData.hour && ((liveData.hour.sent || 0) > 0 || (liveData.hour.out || 0) > 0)) {
      hasSent = true;
    }
    if (!hasSent && liveData && Array.isArray(liveData.recent)) {
      hasSent = liveData.recent.some((ev) => ev && (ev.kind === "sent" || ev.kind === "out"));
    }
    if (!hasSent && liveData && liveData.proxies && typeof liveData.proxies === "object") {
      hasSent = Object.values(liveData.proxies).some((ps) => ps && ps.counters && (ps.counters.msgs_out || 0) > 0);
    }
    if (!hasSent && liveData && liveData.cell_hour && typeof liveData.cell_hour === "object") {
      hasSent = Object.values(liveData.cell_hour).some((ch) => ch && ((ch.sent || 0) > 0 || (ch.out || 0) > 0));
    }
    if (!hasSent && s && s.proxies && typeof s.proxies === "object") {
      hasSent = Object.values(s.proxies).some((ps) => ps && ps.counters && (ps.counters.msgs_out || 0) > 0);
    }
  }

  const steps = [
    { id: "signed_in", label: "Sign in", done: signedIn },
    { id: "mesh_created", label: "Create a mesh", done: hasMesh },
    { id: "two_cells_connected", label: "Add 2 chats & send first hello", done: twoCells && hasSent },
    { id: "first_reply_received", label: "First reply received", done: hasReply },
  ];
  let doneCount = 0;
  let nextStep = "";
  for (const st of steps) {
    if (st.done) doneCount++;
    else if (!nextStep) nextStep = st.id;
  }
  const complete = doneCount === steps.length;
  const effectiveDismissed = complete && Boolean(dismissed);
  return {
    steps,
    done_count: doneCount,
    total: steps.length,
    next_step: nextStep,
    two_cells_ready: twoCells,
    complete,
    dismissed: effectiveDismissed,
    dismissible: complete,
    visible: !effectiveDismissed,
  };
}

function renderFirstRunChecklist(s, liveData) {
  const wrap = $("#home-first-run-checklist");
  const stepsEl = $("#home-first-run-steps");
  const progressEl = $("#home-first-run-progress");
  const doneRow = $("#home-first-run-done-row");
  const toggleBtn = $("#home-first-run-toggle");
  const chevEl = $("#home-first-run-chevron");
  const foldNote = $("#home-first-run-fold-note");
  if (!wrap || !stepsEl) return;

  const state = computeFirstRunChecklist(s, liveData, firstRunChecklistDismissed);
  if (state.complete) firstRunReplySeen = true;
  if (!state.complete && firstRunReplySeen && state.done_count === 3) {
    state.steps[3].done = true;
    state.done_count = 4;
    state.next_step = "";
    state.complete = true;
    state.dismissible = true;
    state.dismissed = Boolean(firstRunChecklistDismissed);
    state.visible = !state.dismissed;
  }

  wrap.hidden = !state.visible;
  if (!state.visible) return;

  // Auto-fold away once 4 of 4 are complete; user can click header to collapse/expand.
  const isFolded = state.complete ? !firstRunChecklistExpanded : firstRunChecklistCollapsed;
  wrap.classList.toggle("is-folded", isFolded);
  stepsEl.hidden = isFolded;
  if (toggleBtn) toggleBtn.setAttribute("aria-expanded", isFolded ? "false" : "true");
  if (chevEl) chevEl.textContent = isFolded ? "▸" : "▾";
  if (foldNote) foldNote.hidden = !isFolded || !state.complete;

  if (progressEl) {
    progressEl.textContent = `${state.done_count} of ${state.total}`;
    progressEl.className = state.complete ? "pill pill-good" : "pill pill-dim";
  }
  if (doneRow) doneRow.hidden = !state.complete || isFolded;

  stepsEl.replaceChildren(...state.steps.map((st, idx) => {
    const isCurrent = !st.done && state.next_step === st.id;
    let foot = null;
    if (isCurrent) {
      if (st.id === "signed_in") {
        foot = domEl("button", { class: "btn btn-xs btn-primary", "data-signin": true, type: "button", text: "Sign in" });
      } else if (st.id === "mesh_created") {
        foot = domEl("button", {
          class: "btn btn-xs btn-primary",
          type: "button",
          text: "Create mesh",
          onclick: () => openCreateMeshModal(),
        });
      } else if (st.id === "two_cells_connected") {
        foot = state.two_cells_ready
          ? domEl("span", { class: "first-run-step-hint", text: "Ask one chat to say hello to the other." })
          : domEl("button", {
              class: "btn btn-xs btn-primary",
              type: "button",
              text: "+ Add a chat",
              onclick: () => openAddChatModal(meshSel || ""),
            });
      } else if (st.id === "first_reply_received") {
        foot = domEl("span", { class: "first-run-step-hint", text: "Ask one chat to say hello to the other." });
      }
    } else if (st.done) {
      foot = domEl("span", { class: "first-run-step-hint", text: "Done" });
    }
    return domEl("li", {
      class: "first-run-step" + (st.done ? " is-done" : (isCurrent ? " is-current" : "")),
      dataset: { step: st.id },
      "aria-current": isCurrent ? "step" : null,
    },
      domEl("div", { class: "first-run-step-top" },
        domEl("span", { class: "first-run-step-mark", "aria-hidden": "true", text: st.done ? "✓" : String(idx + 1) }),
        domEl("span", { class: "first-run-step-label", text: st.label })
      ),
      foot ? domEl("div", { class: "first-run-step-foot" }, foot) : null
    );
  }));
}

if ($("#home-first-run-toggle")) {
  $("#home-first-run-toggle").onclick = () => {
    const state = computeFirstRunChecklist(snap, live, firstRunChecklistDismissed);
    const effectiveComplete = state.complete || (firstRunReplySeen && state.done_count === 3);
    if (effectiveComplete) {
      firstRunChecklistExpanded = !firstRunChecklistExpanded;
    } else {
      firstRunChecklistCollapsed = !firstRunChecklistCollapsed;
      safeStorageSet("a4sx.firstRunChecklistCollapsed", firstRunChecklistCollapsed ? "1" : "0");
    }
    renderFirstRunChecklist(snap, live);
  };
}
if ($("#home-first-run-dismiss")) {
  $("#home-first-run-dismiss").onclick = () => {
    firstRunChecklistDismissed = true;
    safeStorageSet("a4sx.firstRunChecklistDismissed", "1");
    renderFirstRunChecklist(snap, live);
    announceSR("Getting started checklist dismissed");
  };
}

function renderLive() {
  if (!live || !snap) return;
  renderCards();
  renderAttentionUI();
  const convModal = $("#modal-conversation");
  if (convModal && !convModal.hidden) loadConversation(true);
  updateDataInfo();
  const allLocalCells = cellsOf(snap);
  const findRowCell = (tr, cellName) => {
    const rowIID = String((tr && tr.dataset && tr.dataset.instanceId) || "").trim();
    const rowMesh = String((tr && tr.dataset && tr.dataset.meshId) || "").trim();
    if (rowIID) {
      const byIID = allLocalCells.find((x) => x && x.instance_id === rowIID);
      if (byIID) return byIID;
    }
    if (rowMesh) {
      const byMesh = allLocalCells.find((x) => x && x.name === cellName && x.mesh_id === rowMesh);
      if (byMesh) return byMesh;
    }
    return allLocalCells.find((x) => x && x.name === cellName) || null;
  };
  const liveAttnStopped = new Set((computeAttention(snap).stoppedCells || []).map((x) => String(x.cell || "").toLowerCase()));
  for (const tr of $$("#home-table tr[data-cell]")) {
    const cell = tr.dataset.cell, act = tr.querySelector(".act");
    const c = findRowCell(tr, cell);
    const st = c ? localCellState(c, snap, live) : null;
    const livePS = (st && st.ps && (st.ps.cell || st.ps.instance_id || st.ps.reachable || st.ps.error)) ? st.ps : null;
    const nameWrap = tr.querySelector(".cell-name-wrap");
    if (nameWrap && livePS) {
      const replies = livePS.reachable ? (Number(livePS.waiting_reply_count) || 0) : 0;
      const unread = livePS.reachable ? (Number(livePS.unread_count) || 0) : 0;
      const nextAttnSig = replies > 0 ? "reply" : (unread > 0 ? `unread:${unread}` : "");
      const oldPill = nameWrap.querySelector("[data-attn-pill]");
      const oldSig = oldPill ? (oldPill.dataset.attnSig || "") : "";
      if (oldSig !== nextAttnSig) {
        if (oldPill) oldPill.remove();
        const newPill = cellAttentionPill(livePS);
        if (newPill) {
          newPill.dataset.attnSig = nextAttnSig;
          nameWrap.appendChild(newPill);
        }
      }
    }
    if (c && st) {
      const stateIdx = tr.querySelector(".col-select") ? 3 : 2;
      const stateCell = tr.children && tr.children[stateIdx];
      const loc = st.loc || {};
      const f = st.f || {};
      const err = String((livePS && livePS.error) || "");
      const proxyDead = Boolean(livePS && !livePS.reachable && (err === "stale" || err === "unreachable" || err.startsWith("http ")));
      const run = Boolean(st.running && !proxyDead);
      const stoppedByUser = stoppedByYou(snap, cell);
      const shouldRunStopped = !run && !stoppedByUser && (liveAttnStopped.has(cell.toLowerCase()) || String(f.state || "").toLowerCase() === "stale" || proxyDead);
      const effF = proxyDead && !run ? Object.assign({}, f, { state: "stale" }) : f;
      const trouble = cellTrouble(c, snap);
      if (stateCell) {
        const nextStateSig = `${run ? 1 : 0}|${stoppedByUser ? 1 : 0}|${shouldRunStopped ? 1 : 0}|${trouble}|${effF.state || ""}|${loc.state || ""}`;
        if (stateCell.dataset.stateSig !== nextStateSig) {
          stateCell.dataset.stateSig = nextStateSig;
          stateCell.replaceChildren(cellDisplayStatePill(run, trouble, effF, loc, stoppedByUser, shouldRunStopped));
        }
        tr.classList.toggle("dim", !run || Boolean(trouble));
      }
      if (act) {
        const pc = run ? (live.per_cell || {})[cell] : null;
        const nextActText = run ? (pc ? `▼${pc.in || 0} ▲${pc.out || 0}/m` : "quiet") : "–";
        const dotSpec = cellDotSpec(run, trouble, c.needs_approval, stoppedByUser, shouldRunStopped);
        const actTextEl = act.querySelector(".cell-act-text");
        const dotEl = act.querySelector(".cell-state-dot");
        if (actTextEl && dotEl) {
          if (actTextEl.textContent !== nextActText) actTextEl.textContent = nextActText;
          if (dotEl.className !== dotSpec.cls) dotEl.className = dotSpec.cls;
          if (dotEl.title !== dotSpec.label) dotEl.title = dotSpec.label;
          if (dotEl.getAttribute("aria-label") !== dotSpec.label) dotEl.setAttribute("aria-label", dotSpec.label);
        } else {
          act.replaceChildren(domEl("span", { class: "cell-act-wrap" }, cellStateDotEl(dotSpec), domEl("span", { class: "cell-act-text", text: nextActText })));
        }
        tr.classList.toggle("active", !!pc);
      }
    }
  }
  // Softly update live fields in Right Inspector if a local cell is selected
  if (selectedItem && selectedItem.kind === "cell") {
    const st = liveCellStats(selectedItem.id);
    const rEl = $("#inspector-body [data-live-field='rate']");
    const cEl = $("#inspector-body [data-live-field='connected']");
    const hEl = $("#inspector-body [data-live-field='hour1h']");
    const nextRate = st.rate || "○ quiet";
    const nextConn = st.connected || "—";
    const nextHour = st.hour1h || "—";
    if (rEl && rEl.textContent !== nextRate) rEl.textContent = nextRate;
    if (cEl && cEl.textContent !== nextConn) { cEl.textContent = nextConn; cEl.title = st.connected || ""; }
    if (hEl && hEl.textContent !== nextHour) hEl.textContent = nextHour;
  }
}

// ---- Meshes View (Full In-App Mesh Control Center)
function renderMesh() {
  if (!snap) return;
  const s = snap, meshes = meshesOf(s), cells = cellsOf(s);

  if (pendingCreatedMeshID && meshes.some((x) => x.mesh_id === pendingCreatedMeshID)) {
    meshSel = pendingCreatedMeshID;
    pendingCreatedMeshID = "";
    pendingCreatedMeshUntil = 0;
  } else if (pendingCreatedMeshID && Date.now() < pendingCreatedMeshUntil) {
    meshSel = pendingCreatedMeshID;
  } else {
    pendingCreatedMeshID = "";
    if (meshSel === null && meshes.length) meshSel = meshes[0].mesh_id;
    const listRead = !(s.errors && s.errors.meshes); // else nobody knows whether the mesh is gone
    if (meshSel && listRead && !meshes.some((m) => m.mesh_id === meshSel)) meshSel = meshes.length ? meshes[0].mesh_id : "";
  }

  const m = meshes.find((x) => x.mesh_id === meshSel);
  const idChip = $("#mesh-id-chip");
  const polBadge = $("#mesh-policy-badge");
  const invHeaderBtn = $("#mesh-btn-invite");
  if (invHeaderBtn) invHeaderBtn.hidden = (meshSubTab === "invites") || !meshes.length;
  const ovInviteBtn = $("#l4-mesh-ov-invite");
  if (ovInviteBtn) ovInviteBtn.hidden = !meshes.length;
  const meshSwitch = $("#l4-mesh-switch");
  if (meshSwitch) { // the narrow window has no list on the left; app.css shows this only there
    meshSwitch.hidden = !layout4Enabled() || meshes.length < 2;
    const opts = meshes.map((x) => [x.mesh_id, formatMeshOptionLabel(x, meshes)]);
    if (meshSwitch.dataset.opts !== JSON.stringify(opts)) { // an open list stays open while nothing changes
      meshSwitch.dataset.opts = JSON.stringify(opts);
      meshSwitch.replaceChildren(...opts.map(([value, text]) => domEl("option", { value, text })));
    }
    meshSwitch.value = meshSel || "";
    meshSwitch.onchange = () => { meshSel = meshSwitch.value; selectEntity({ kind: "mesh", id: meshSel }); render(); };
  }
  $("#mesh-title").textContent = m ? meshDisplayName(m) : (pendingCreatedMeshID ? (meshNameById(pendingCreatedMeshID) || "Loading new mesh…") : "Meshes");
  if (m) {
    idChip.hidden = true;
    polBadge.hidden = !m.traffic_policy;
    polBadge.textContent = m.traffic_policy ? `${m.traffic_policy.charAt(0).toUpperCase() + m.traffic_policy.slice(1)}` : "";
    const localCnt = cells.filter((c) => c.mesh_id === m.mesh_id).length;
    const parts = [formatLayout4MeshMemberCount(m.member_count || 0)];
    if (localCnt > 0) parts.push(`${localCnt} on this computer`);
    if (m.role && m.role !== "member") parts.push(m.role);
    $("#mesh-info").textContent = parts.join(" · ");
  } else {
    idChip.hidden = true;
    polBadge.hidden = true;
    $("#mesh-info").textContent = pendingCreatedMeshID ? "" : plural(meshes.length, "mesh", "meshes");
  }
  updateTopbarTitle();
  syncPrimaryActionEmphasis();

  // #16: if opened mesh was deferred beyond snapshot cap (16 meshes), fetch its peers on demand once.
  if (m && isMeshPeersDeferred(m.mesh_id, s) && !peerLoadingSet.has(m.mesh_id) && !peerLoadFailedSet.has(m.mesh_id)) {
    refreshMeshPeers(m.mesh_id, "");
  }

  // Roster table (Cells & Peers)
  const byCell = new Map();
  for (const r of s.sessions || []) if (r.cell) (byCell.get(r.cell) || byCell.set(r.cell, []).get(r.cell)).push(r);
  const serverHarness = new Map(meCells(s).map((c) => [c.name, c.harness]));
  peerIndex.clear();

  // Feature-flagged peer filter/access controls
  syncPeerFromCellMesh(meshSel);
  const lcWrap = $("#peer-lifecycle-controls");
  if (lcWrap) {
    lcWrap.hidden = !cellsLifecycleEnabled() || !meshSel;
    if (!lcWrap.hidden) {
      for (const b of $$("#peer-owner-seg .seg-btn")) {
        const on = b.dataset.powner === peerOwnerFilter;
        b.classList.toggle("on", on);
        b.setAttribute("aria-pressed", on ? "true" : "false");
      }
      const fromSel = $("#peer-from-cell");
      if (fromSel) {
        const ownNames = allMeshCells(meshSel, s).filter((c) => c.own !== false && c.name).map((c) => c.name).sort();
        const prev = peerFromCell;
        fromSel.replaceChildren(
          domEl("option", { value: "", text: "Access: default" }),
          ...ownNames.map((n) => domEl("option", { value: n, text: `Access from ${n}` }))
        );
        fromSel.value = ownNames.includes(prev) ? prev : "";
      }
    }
  }

  // A name alone doesn't make a cell this computer's: another member may use the same one.
  const isHere = (c) => c.own !== false && !!localCellAt(c.name, c.mesh_id || meshSel, c.instance_id);
  const q = peerFilter.trim().toLowerCase();
  const rawPeers = meshSel ? allMeshCells(meshSel, s) : allCellsAcrossMeshes(s);
  const filteredPeers = rawPeers
    .sort((a, b) => (!isHere(a)) - (!isHere(b)) || (a.presence !== "online") - (b.presence !== "online") || ((b.own !== false) - (a.own !== false)) || a.name.localeCompare(b.name));
  syncLayout4PeerFilterBar(filteredPeers.length, meshSel || "");

  // Update datalist for Traffic Rules editor
  const dlNames = new Set(["*"]);
  for (const c of filteredPeers) dlNames.add(c.name);
  $("#mesh-cells-datalist").replaceChildren(...[...dlNames].map((n) => domEl("option", { value: n })));

  const localPeerInfo = (c) => {
    const lc = c.own !== false ? localCellAt(c.name, c.mesh_id || meshSel, c.instance_id) : null;
    if (!lc) return { lc: null, trouble: "", online: c.presence === "online" };
    const st = localCellState(lc, s);
    const trouble = cellTrouble(lc, s);
    const online = Boolean(st.running && !st.pluginInactive && !trouble);
    return { lc, trouble, online };
  };
  const peerCounts = { all: filteredPeers.length, online: 0, offline: 0 };
  for (const c of filteredPeers) {
    if (localPeerInfo(c).online) peerCounts.online++;
    else peerCounts.offline++;
  }
  for (const b of $$("#peer-status-seg .seg-btn")) {
    const st = b.dataset.pstatus;
    const on = st === peerStatusFilter;
    b.classList.toggle("on", on);
    b.setAttribute("aria-pressed", on ? "true" : "false");
    const lbl = st === "online" ? `Online (${peerCounts.online})` : (st === "offline" ? `Offline (${peerCounts.offline})` : `All (${peerCounts.all})`);
    b.textContent = lbl;
  }

  const rows = [];
  for (const c of filteredPeers) {
    peerIndex.set(c.name, c);
    const lp = localPeerInfo(c);
    if (peerStatusFilter === "online" && !lp.online) continue;
    if (peerStatusFilter === "offline" && lp.online) continue;
    if (cellsLifecycleEnabled()) {
      const isMine = c.own !== false;
      if (peerOwnerFilter === "mine" && !isMine) continue;
      if (peerOwnerFilter === "others" && isMine) continue;
    }
    if (q) {
      const ownerStr = typeof c.owner === "string" ? c.owner : (c.owner_display_name || c.owner_name || "");
      const hay = `${c.name} ${c.mesh_name || ""} ${c.harness || ""} ${c.presence || ""} ${c.own === false ? "member" : "own"} ${ownerStr}`.toLowerCase();
      if (!hay.includes(q)) continue;
    }
    const isLocal = Boolean(lp.lc);
    const isMember = !isLocal && c.own === false;
    const k = isLocal ? cellHarnessKind(c.name, s, byCell, serverHarness) : kindOf(c.harness, c.name, false);
    const hLbl = harnessLabel(k, isLocal ? c.harness : (k === "unknown" ? "" : c.harness));
    const isOnline = lp.online;
    const localTrouble = lp.trouble;
    const isSel = selectedItem && (selectedItem.kind === "peer" || selectedItem.kind === "cell") && selectedItem.id === c.name;

    const ownerName = ownerDisplayOf(c, isLocal);
    const memberText = (ownerName && ownerName !== "Member" && ownerName !== "Remote") ? `Member · ${ownerName}` : "Member";
    const locBadge = isLocal
      ? domEl("span", { class: "badge-local", text: "This computer" })
      : (isMember ? domEl("span", { class: "badge-member", text: memberText }) : domEl("span", { class: "muted", text: "Remote" }));
    const accessPill = (cellsLifecycleEnabled() && c.access)
      ? domEl("span", { class: "pill ml-6 " + (c.access === "allowed" ? "pill-ok" : (c.access === "blocked" ? "pill-bad" : "pill-dim")), text: c.access })
      : null;

    const cursorNotice = cursorAppOnlyNotice(k, hLbl);
    const narrowLocText = isLocal ? "This computer" : (isMember ? memberText : "Remote");
    const narrowMetaText = [hLbl && hLbl !== "—" ? hLbl : "", narrowLocText].filter(Boolean).join(" · ");
    const statusPill = localTrouble
      ? domEl("span", { class: "pill pill-warn", title: localTrouble, text: "needs attention" })
      : domEl("span", { class: "pill " + (isOnline ? "pill-ok" : "pill-dim"), text: isLocal ? (isOnline ? "online" : "offline") : (c.presence || c.state || "offline") });
    rows.push(
      domEl("tr", { tabindex: "0", dataset: { peer: c.name, meshId: c.mesh_id || "", instanceId: c.instance_id || "" }, class: (isOnline ? "" : "dim") + (isSel ? " selected" : "") },
        domEl("td", null, domEl("span", { class: "cell-name-wrap" }, badgeEl(k), domEl("span", { class: "cell-name-text", title: c.name, text: c.name })),
          narrowMetaText ? domEl("div", { class: "muted l4-cell-narrow-meta", text: narrowMetaText }) : null,
          localTrouble ? domEl("div", { class: "muted cell-trouble", title: localTrouble, text: localTrouble }) : null,
          cursorNotice ? domEl("div", { class: "muted cell-trouble cell-cursor-note", title: cursorNotice, text: cursorNotice }) : null),
        domEl("td", null, statusPill, accessPill),
        domEl("td", { class: "col-harness" }, hLbl === "—" ? domEl("span", { class: "muted", text: "—" }) : hLbl),
        domEl("td", { class: "col-location" }, locBadge),
        domEl("td", { class: "col-sub" }, cellSubscriptionEl(c.name, isLocal)),
        domEl("td", { class: "actions" },
          domEl("button", { class: "ctx-trigger", dataset: { ctxKind: "peer", ctxId: c.name }, type: "button", title: "More actions", "aria-label": "More actions", text: "⋯" })
        )
      )
    );
  }

  const incMap = (s && s.mesh_peers_incomplete) || {};
  const memIncMap = (s && s.mesh_members_incomplete) || {};
  const mDeferred = m ? isMeshPeersDeferred(m.mesh_id, s) : false;
  const mLoading = m ? peerLoadingSet.has(m.mesh_id) : false;
  const peersIncomplete = m
    ? (!peerLiveCache.has(m.mesh_id) && Boolean(incMap[m.mesh_id]) && !mDeferred)
    : Object.keys(incMap).some((mid) => !peerLiveCache.has(mid) && !isMeshPeersDeferred(mid, s));
  const membersOnlyIncomplete = !peersIncomplete && !mDeferred && (m
    ? Boolean(memIncMap[m.mesh_id])
    : Object.keys(memIncMap).length > 0);
  $("#peer-count-meta").textContent = mLoading
    ? "Loading cells…"
    : (mDeferred
      ? "Open to load its cells."
      : (peersIncomplete
        ? `${rows.length} shown — other people's cells couldn't be loaded`
        : (membersOnlyIncomplete
          ? `${rows.length} of ${filteredPeers.length} shown — owner names couldn't be loaded`
          : `${rows.length} of ${filteredPeers.length} shown`)));
  // #14 + Layout 4 polish: First-message tip shows ONLY while the mesh has never carried a message
  // and has not been dismissed by the user.
  renderFirstMessageTip(meshSel || "__all__", m, filteredPeers, s, live);
  if (mLoading && !rows.length) {
    rows.push(domEl("tr", null, domEl("td", { colSpan: 6, class: "table-empty-cell", text: "Loading cells…" })));
  } else if (mDeferred && !rows.length) {
    rows.push(domEl("tr", null, domEl("td", { colSpan: 6, class: "table-empty-cell", text: "Open to load its cells." })));
  } else if (peersIncomplete) {
    const incMsg = rows.length
      ? "Other people's cells could not be loaded, so the last known list is shown."
      : "Other people's cells could not be loaded.";
    const retryBtn = makeActionBtn("Retry", () => {
      if (m && m.mesh_id) refreshMeshPeers(m.mesh_id, peerFromCellMesh === m.mesh_id ? peerFromCell : "");
      else refreshNow();
    });
    rows.unshift(
      domEl("tr", { class: "mesh-peers-incomplete-row" },
        domEl("td", { colSpan: 6, class: "muted peers-incomplete-cell" },
          domEl("span", { text: incMsg + " " }),
          retryBtn
        )
      )
    );
  } else if (membersOnlyIncomplete) {
    const retryBtn = makeActionBtn("Retry", () => {
      if (m && m.mesh_id) { loadMeshMembers(m.mesh_id); refreshNow(); }
      else refreshNow();
    });
    rows.unshift(
      domEl("tr", { class: "mesh-peers-incomplete-row" },
        domEl("td", { colSpan: 6, class: "muted", style: { padding: "10px 12px" } },
          domEl("span", { text: "The names of these cells' owners could not be loaded. " }),
          retryBtn
        )
      )
    );
  } else if (!rows.length) {
    rows.push(
      domEl("tr", null,
        domEl("td", { colSpan: 6, class: "table-empty-cell", text: q ? "No matching cells or peers." : "No cells in this mesh yet." })
      )
    );
  }
  $("#peer-table tbody").replaceChildren(...rows);

  // Toggle "select a mesh" notices for sub-tabs
  const hasMesh = !!m;
  $("#members-select-mesh-notice").hidden = hasMesh;
  $("#members-content").hidden = !hasMesh;
  $("#rules-select-mesh-notice").hidden = hasMesh;
  $("#rules-content").hidden = !hasMesh;
  $("#approvals-select-mesh-notice").hidden = hasMesh;
  $("#approvals-content").hidden = !hasMesh;
  $("#invites-select-mesh-notice").hidden = hasMesh;
  if (!hasMesh) {
    const notice = $("#invites-select-mesh-notice");
    if (!meshes.length) {
      notice.replaceChildren(
        domEl("div", { text: "You're not in a mesh yet. Create one or join with an invite to invite teammates." }),
        domEl("div", { class: "invite-empty-actions" },
          makeActionBtn("Create mesh", () => openCreateMeshModal(), { primary: true }),
          makeActionBtn("Join mesh", () => openJoinMeshModal("invite"))
        )
      );
    } else {
      notice.textContent = "Select a specific mesh from the sidebar to create and manage invites.";
    }
    clearInviteCreatedBox();
  }
  $("#invites-content").hidden = !hasMesh;
  $("#mset-select-mesh-notice").hidden = hasMesh;
  $("#mset-content").hidden = !hasMesh;

  updateApprovalsBadge();
  if (meshSubTab === "discover") renderMeshDiscover();
  if (hasMesh) {
    renderMeshMembersView(m.mesh_id);
    renderMeshPolicyView(m.mesh_id);
    renderMeshApprovalsView(m.mesh_id);
    renderMeshInvitesView(m.mesh_id);
    renderMeshSettingsView(m.mesh_id);
    renderMeshShowView(m.mesh_id);
  }
}

$("#mesh-id-chip").onclick = () => { if (meshSel) copyText(meshSel, "mesh ID"); };
$("#peer-search").oninput = (e) => { peerFilter = e.target.value; renderMesh(); };
$("#peer-search").addEventListener("keydown", (e) => {
  if (e.key === "Escape" && e.target.value) {
    e.preventDefault();
    e.stopPropagation();
    e.target.value = "";
    peerFilter = "";
    renderMesh();
  }
});
$("#mesh-btn-join").onclick = () => openJoinMeshModal();
let peerCacheGen = 0;
async function refreshMeshPeers(meshID, fromCell) {
  if (!meshID) return;
  const gen = peerCacheGen;
  peerLoadingSet.add(meshID);
  peerLoadFailedSet.delete(meshID);
  if (meshSel === meshID) {
    const meta = $("#peer-count-meta");
    if (meta) meta.textContent = "Loading cells…";
  }
  let res;
  const askedAt = Math.floor(Date.now() / 1000); // like the snapshot's "at"
  try { res = await call("ListMeshPeers", meshID, fromCell || ""); }
  catch (err) {
    res = {
      ok: false,
      status: "error",
      summary: "Could not load the cells in this mesh.",
      error: safeErrorText((err && err.message) || err),
    };
  } finally {
    if (gen === peerCacheGen) peerLoadingSet.delete(meshID);
  }
  if (gen !== peerCacheGen) return;
  if (res && res.ok && res.data && Array.isArray(res.data.peers)) {
    peerLiveCache.set(meshID, { at: askedAt, peers: res.data.peers, fromCell: fromCell || "" });
    peerLoadFailedSet.delete(meshID);
    if (meshSel === meshID) renderMesh();
    renderSidebarTree();
  } else {
    peerLoadFailedSet.add(meshID);
    if (meshSel === meshID) renderMesh();
    showToast(res, false);
  }
}
if ($("#peer-owner-seg")) {
  $("#peer-owner-seg").onclick = (e) => {
    const b = e.target.closest("button[data-powner]");
    if (!b) return;
    peerOwnerFilter = b.dataset.powner;
    renderMesh();
  };
}
if ($("#peer-from-cell")) {
  $("#peer-from-cell").onchange = (e) => {
    syncPeerFromCellMesh(meshSel);
    peerFromCell = e.target.value || "";
    if (meshSel) refreshMeshPeers(meshSel, peerFromCell);
  };
}
if ($("#peer-refresh-btn")) {
  $("#peer-refresh-btn").onclick = () => {
    syncPeerFromCellMesh(meshSel);
    if (meshSel) refreshMeshPeers(meshSel, peerFromCell);
  };
}
if ($("#mesh-btn-add-chat")) $("#mesh-btn-add-chat").onclick = () => openAddChatModal(meshSel || "");
$("#mesh-btn-new-cell").onclick = () => openCreateCellModal(meshSel || "");
$("#mesh-btn-invite").onclick = () => {
  if (!meshSel && meshesOf(snap).length) meshSel = meshesOf(snap)[0].mesh_id;
  switchMeshSubTab("invites");
  renderMesh();
  $("#invite-email").focus();
};
$("#mesh-btn-web").onclick = () => openHttpsURL(meshPageURL(meshSel));
$("#rules-open-web").onclick = () => openHttpsURL(meshPageURL(meshSel, "policy"));
$("#approvals-open-web").onclick = () => openHttpsURL(meshPageURL(meshSel, "requests"));
$("#invites-open-web").onclick = () => openHttpsURL(meshPageURL(meshSel, "invites"));
$("#mset-open-web").onclick = () => openHttpsURL(meshPageURL(meshSel, "settings"));

function ensureMeshSubTabLoaded() {
  if (currentView !== "mesh") return;
  if (meshSubTab === "discover") {
    if (!meshDiscoverLoaded) runMeshDiscover();
    return;
  }
  if (!meshSel) return;
  if (meshSubTab === "members" && !meshMembersCache.has(`${meshSel}|${meshMembersFilter}`)) loadMeshMembers(meshSel, meshMembersFilter);
  if (meshSubTab === "rules" && !meshPolicyCache.has(meshSel)) loadMeshPolicy(meshSel);
  if (joinRequestsShown()) {
    const loaded = meshRequestsCache.get(meshSel);
    if (!loaded || (loaded.data && !meshRequestsLoading.has(meshSel) && requestCountForMesh(meshSel) !== pendingRequestsForMesh(meshSel).length)) loadMeshRequests(meshSel); // the server counts others by now
    else if (meshRequestsFilter !== "pending" && !meshRequestsFilterCache.has(`${meshSel}|${meshRequestsFilter}`)) loadMeshRequestsFiltered(meshSel, meshRequestsFilter);
  }
  if ((meshSubTab === "invites" || (layout4Enabled() && meshSubTab === "members")) && !meshInvitesCache.has(meshSel)) loadMeshInvites(meshSel);
  if (meshSubTab === "settings") {
    if (!meshSettingsCache.has(meshSel)) loadMeshSettings(meshSel);
    if (!meshShowCache.has(meshSel)) loadMeshShow(meshSel);
  }
}

// ---- Mesh Sub-tab: Members
function renderMeshMembersView(meshID) {
  const tbody = $("#members-table tbody");
  const key = `${meshID}|${meshMembersFilter}`;
  const cached = meshMembersCache.get(key);
  const emptyRow = (msg) => domEl("tr", null, domEl("td", { colSpan: 5, class: "table-empty-cell", text: msg }));
  if (!cached) {
    $("#members-count").textContent = "…";
    tbody.replaceChildren(emptyRow("Loading people…"));
    return;
  }
  if (cached.error) {
    $("#members-count").textContent = "0";
    tbody.replaceChildren(emptyRow(cached.error));
    return;
  }
  const data = cached.data || {};
  const list = Array.isArray(data.members) ? data.members : [];
  $("#members-count").textContent = String(list.length);
  if (!list.length) {
    tbody.replaceChildren(emptyRow(meshMembersFilter ? `No ${meshMembersFilter} people in this mesh.` : "No people found in this mesh."));
    return;
  }
  tbody.replaceChildren(...list.map((mem) => {
    const disp = mem.display_name || mem.name || mem.handle || mem.email || mem.member_id || "Member";
    const sub = mem.email && mem.email !== disp ? mem.email : (mem.member_id && mem.member_id !== disp ? mem.member_id : "");
    const role = mem.role || "member";
    const status = mem.status || "active";
    const isActive = String(status).toLowerCase() === "active";
    const cellCount = Array.isArray(mem.instances) ? mem.instances.length : (typeof mem.instance_count === "number" ? mem.instance_count : 0);
    const joined = mem.joined_at || mem.created_at || "";
    const joinedText = joined ? `${ago(joined)} ago` : "—";
    return domEl("tr", { class: isActive ? "" : "dim" },
      domEl("td", null,
        domEl("div", null, disp),
        sub ? domEl("div", { class: "muted fact-text selectable", text: sub }) : null
      ),
      domEl("td", null, domEl("span", { class: "pill pill-dim", text: role })),
      domEl("td", null, domEl("span", { class: "pill " + (isActive ? "pill-ok" : "pill-dim"), text: status })),
      domEl("td", { text: String(cellCount) }),
      domEl("td", { text: joinedText, title: joined })
    );
  }));
}

async function loadMeshMembers(meshID, statusFilter = meshMembersFilter) {
  if (!meshID) return;
  const st = statusFilter || "";
  const key = `${meshID}|${st}`;
  try {
    const res = await call("ListMeshMembers", meshID, st);
    if (res && res.ok) meshMembersCache.set(key, { data: res.data || {} });
    else meshMembersCache.set(key, { error: (res && (res.error || res.summary)) || "Could not load people" });
  } catch (err) {
    meshMembersCache.set(key, { error: String((err && err.message) || err) });
  }
  if (meshSel === meshID && meshMembersFilter === st) renderMeshMembersView(meshID);
}

$("#members-status-filter").onchange = (e) => {
  meshMembersFilter = e.target.value || "";
  if (meshSel) {
    renderMeshMembersView(meshSel);
    loadMeshMembers(meshSel, meshMembersFilter);
  }
};
$("#members-reload").onclick = () => { if (meshSel) loadMeshMembers(meshSel, meshMembersFilter); };

// ---- Mesh Sub-tab: Discover
function renderMeshDiscover() {
  const tbody = $("#discover-table tbody");
  const countEl = $("#discover-count");
  const statusEl = $("#discover-status");
  if (!tbody) return;
  const emptyRow = (msg) => domEl("tr", null, domEl("td", { colSpan: 5, class: "table-empty-cell", text: msg }));
  if (meshDiscoverBusy) {
    statusEl.textContent = "Searching…";
    if (!meshDiscoverResults) tbody.replaceChildren(emptyRow("Searching meshes…"));
    return;
  }
  if (meshDiscoverError) {
    countEl.textContent = "0";
    statusEl.textContent = "";
    tbody.replaceChildren(emptyRow(meshDiscoverError));
    return;
  }
  if (!meshDiscoverLoaded) {
    countEl.textContent = "0";
    statusEl.textContent = "";
    tbody.replaceChildren(emptyRow("Use Search to discover meshes."));
    return;
  }
  const list = Array.isArray(meshDiscoverResults) ? meshDiscoverResults : [];
  const knownIDs = new Set(meshesOf(snap).map((x) => x.mesh_id));
  countEl.textContent = String(list.length);
  statusEl.textContent = list.length ? `${list.length} found` : "";
  if (!list.length) {
    tbody.replaceChildren(emptyRow("No matching meshes found."));
    return;
  }
  tbody.replaceChildren(...list.map((dm) => {
    const id = dm.mesh_id || "";
    const name = dm.name || id || "Mesh";
    const isMine = knownIDs.has(id);
    const jp = dm.join_policy || "—";
    const vis = dm.visibility || "—";
    const memCount = typeof dm.member_count === "number" ? String(dm.member_count) : "—";
    const actions = [];
    if (isMine && id) {
      actions.push(domEl("button", { class: "btn btn-sm", type: "button", dataset: { discAct: "open", discMesh: id }, text: "Open" }));
    } else if (id) {
      const mode = jp === "request" ? "request" : (jp === "invite" ? "invite" : "workspace");
      actions.push(domEl("button", { class: "btn btn-sm btn-primary", type: "button", dataset: { discAct: mode, discMesh: id }, text: jp === "request" ? "Request" : "Join" }));
    }
    return domEl("tr", null,
      domEl("td", null,
        domEl("div", null, name),
        id ? domEl("div", { class: "muted hint-text selectable", text: id }) : null
      ),
      domEl("td", null, domEl("span", { class: "pill pill-dim", text: jp })),
      domEl("td", null, domEl("span", { class: "pill pill-dim", text: vis })),
      domEl("td", { text: memCount }),
      domEl("td", { class: "actions" }, domEl("div", { class: "btn-group" }, ...actions))
    );
  }));
}

$("#discover-table tbody").onclick = (e) => {
  const btn = e.target.closest("button[data-disc-act]");
  if (!btn) return;
  const act = btn.dataset.discAct;
  const id = btn.dataset.discMesh || "";
  if (!id) return;
  if (act === "open") {
    meshSel = id;
    selectEntity({ kind: "mesh", id });
    switchMeshSubTab("cells");
    renderMesh();
    return;
  }
  const joinMode = act === "request" ? "request" : (act === "invite" ? "invite" : "workspace");
  openJoinMeshModal(joinMode, { meshRef: id });
};

async function runMeshDiscover() {
  if (meshDiscoverBusy) { meshDiscoverPending = true; return; }
  const query = ($("#discover-query") && $("#discover-query").value.trim()) || "";
  const ws = ($("#discover-workspace") && $("#discover-workspace").value.trim()) || "";
  const proto = ($("#discover-protocol") && $("#discover-protocol").value.trim()) || "";
  const joinable = Boolean($("#discover-joinable") && $("#discover-joinable").checked);
  const mine = Boolean($("#discover-mine") && $("#discover-mine").checked);
  meshDiscoverBusy = true;
  meshDiscoverPending = false;
  meshDiscoverError = "";
  const btn = $("#discover-search-btn");
  if (btn) btn.disabled = true;
  renderMeshDiscover();
  let res;
  try {
    res = await call("ListMeshes", query, proto, "", ws, mine, joinable);
  } catch (err) {
    res = { ok: false, status: "error", summary: "Couldn't load meshes", error: String((err && err.message) || err) };
  } finally {
    meshDiscoverBusy = false;
    if (btn) btn.disabled = false;
  }
  meshDiscoverLoaded = true;
  if (!res || !res.ok) {
    meshDiscoverResults = [];
    meshDiscoverError = (res && (res.error || res.summary)) || "Couldn't load meshes.";
  } else {
    meshDiscoverResults = (res.data && Array.isArray(res.data.meshes)) ? res.data.meshes : [];
    meshDiscoverError = "";
  }
  renderMeshDiscover();
  if (meshDiscoverPending) {
    meshDiscoverPending = false;
    runMeshDiscover();
  }
}

$("#discover-search-btn").onclick = () => runMeshDiscover();
for (const id of ["discover-query", "discover-workspace", "discover-protocol"]) {
  const el = $("#" + id);
  if (el) el.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); runMeshDiscover(); } });
}
$("#discover-joinable").onchange = () => runMeshDiscover();
$("#discover-mine").onchange = () => runMeshDiscover();

// ---- Mesh Sub-tab: Traffic Rules
function normalizeRuleEntry(item) {
  if (typeof item === "string") {
    const m = item.match(/^(.+?)\s*(<->|->|→|↔)\s*(.+)$/);
    if (m) return { from: m[1].trim(), to: m[3].trim(), dir: m[2], raw: item };
    return { from: item, to: "", dir: "", raw: item };
  }
  if (!item || typeof item !== "object") return { from: String(item || ""), to: "", dir: "", raw: "" };
  const from = item.from || item.source || item.src || item.a || item.sender || "";
  const to = item.to || item.target || item.dst || item.b || item.recipient || "";
  const dir = item.direction || item.mode || (item.bidirectional || item.bidir || item.both_ways ? "both" : (item.one_way ? "one_way" : ""));
  return { from: String(from), to: String(to), dir: String(dir), raw: "" };
}

// What other people chose or wrote, in quotes that only the app can end.
function quoteOf(raw) {
  return `“${String(raw || "").replace(/["“”„‟«»＂]/g, "'").replace(/\s+/g, " ").trim()}”`;
}

function foreignLine(label, raw) {
  return domEl("div", { class: "approval-meta" }, domEl("span", { text: label }), domEl("div", { class: "approval-msg", text: quoteOf(raw) }));
}

function ownerDisplayOf(cellObj, isLocal) {
  if (!cellObj) return isLocal ? "This computer" : "";
  const raw = cellObj.owner_display_name || cellObj.owner_name || (typeof cellObj.owner === "string" ? cellObj.owner : (cellObj.owner && (cellObj.owner.display_name || cellObj.owner.name))) || "";
  if (raw) return isLocal || cellObj.own === true ? String(raw) : `Name they use: ${quoteOf(raw)}`;
  if (isLocal) return "This computer";
  if (cellObj.own === false) return "Member";
  return "Remote";
}

// traffic pairs: begin
const MATRIX_MAX_CELLS = 100;   // 150 cells held up the page for almost a second

const PAIR_LABELS = {
  both: ["allowed", "Allowed ↔", ""],
  one_way: ["allowed", "Allowed →", ""],
  one_way_in: ["allowed", "Allowed ←", ""],
  blocked: ["blocked", "Blocked ✕", "This pair is blocked in the mesh's rules."],
  none: ["none", "None", "The mesh's rules don't let the first cell message the second."],
  unknown: ["none", "Unknown", "a4sx doesn't say whether these two cells can talk. Only an owner or admin sees every pair."],
};

function trafficPreset(data, mesh) {
  const p = data.preset || data.traffic_policy || (data.matrix && data.matrix.preset) || (mesh && mesh.traffic_policy) || "";
  return ["open", "own", "closed"].includes(p) ? p : "";
}

// a4sx's own table (`mesh policy --show-matrix`): its cells, and what it says about a pair of them. Nothing is worked
// out here: a pair a4sx says nothing about is "unknown".
function trafficTable(matrix) {
  const byId = (list, key) => new Map((list || []).filter((x) => x && x[key]).map((x) => [x[key], x]));
  const named = byId(matrix.cells, "instance_id"), rows = new Map();
  for (const r of matrix.rows || []) rows.set(r.src, { out: byId(r.out, "dst"), blocked: r.blocked ? byId(r.blocked, "dst") : null });
  const cells = [...rows.keys()].map((id) => {
    const c = named.get(id) || {};
    return { instance_id: id, name: c.name || id, own: c.own === true };
  });
  const own = new Set(cells.filter((c) => c.own).map((c) => c.instance_id));
  const can = (e, cap) => !!(e && (e.caps || []).includes(cap));
  // a right the app doesn't know, or none named: it can't say what the pair may do
  const unclear = (e) => !!e && !((e.caps || []).length && e.caps.every((c) => c === "message" || c === "reply"));
  const setBy = (e) => (e.set_by === "admin" ? "set by admin" : (e.set_by === "default" ? "preset" : ""));
  const pair = (from, to) => {
    const row = rows.get(from), back = rows.get(to);
    if (!row) return { state: "unknown", origin: "" };
    const fwd = row.out.get(to), rev = back && back.out.get(from);
    if (can(fwd, "message")) return { state: fwd.both ? "both" : "one_way", origin: setBy(fwd), replies: !fwd.both && can(rev, "reply") };
    if (unclear(fwd)) return { state: "unknown", origin: "" };
    if (can(rev, "message") && can(fwd, "reply")) return { state: "one_way_in", origin: setBy(rev), replies: true };
    const stop = row.blocked && row.blocked.get(to);
    if (stop && stop.set_by === "admin") return { state: "blocked", origin: "set by admin" };
    // only owners and admins get `blocked`, and all pairs; a member gets the pairs with a cell of their own
    return { state: row.blocked || own.has(from) || own.has(to) ? "none" : "unknown", origin: "" };
  };
  // a4sx names only the first 100 cells, and stops at 5,000 rows without saying so
  const partial = rows.size >= 5000 || cells.some((c) => !named.has(c.instance_id));
  return { cells, pair, partial };
}

// An end of a rule as a4sx writes it (cell:ins_…), with the cell's name where there is one.
function ruleEndName(ref, cells) {
  const id = String(ref || "").replace(/^cell:/, "");
  const c = (cells || []).find((x) => x.instance_id === id);
  return (c && c.name) || String(ref || "");
}
// traffic pairs: end

let matrixShown = null;   // the table and the cells' heads on the page: it is built again only when they change
function matrixNote(title, sub) {
  matrixShown = null;
  $("#matrix-partial").hidden = true;
  $("#matrix-local").hidden = true;
  $("#traffic-matrix").replaceChildren(
    domEl("tbody", null, domEl("tr", null, domEl("td", { class: "table-empty-cell" },
      domEl("div", { text: title }), sub ? domEl("div", { text: sub }) : null)))
  );
}

// traffic table: begin
function renderTrafficMatrix(meshID, data) {
  if (!data.matrix) { matrixNote(data.matrix_fault || "Couldn't load the traffic rules table.", data.matrix_reason); return; }
  const { cells: all, pair, partial } = trafficTable(data.matrix);
  const localNames = new Set(cellsOf(snap).map((c) => c.name));
  const known = new Map(allMeshCells(meshID, snap).filter((c) => c.instance_id).map((c) => [c.instance_id, c]));
  const q = matrixFilter.trim().toLowerCase();
  const found = all.map((c) => ({ ...known.get(c.instance_id), ...c }))
    .map((c) => {
      const isLocal = c.own && localNames.has(c.name);
      const isOnline = c.presence === "online" || !!(isLocal && cellIndex.get(c.name) && cellIndex.get(c.name).running);
      return { ...c, isLocal, isOnline, ownerText: ownerDisplayOf(c, isLocal) };
    })
    .filter((c) => !q || c.name.toLowerCase().includes(q) || c.ownerText.toLowerCase().includes(q))
    .sort((a, b) => (b.isLocal - a.isLocal) || (b.isOnline - a.isOnline) || (b.own - a.own) || a.name.localeCompare(b.name));
  if (!found.length) {
    const hasMeshCells = allMeshCells(meshID, snap).length > 0;
    matrixNote(q ? "No matching cells in this mesh." : (hasMeshCells ? "The traffic rules overview isn't there yet." : "No cells in this mesh yet."));
    return;
  }
  const cells = found.slice(0, MATRIX_MAX_CELLS);
  $("#matrix-partial").hidden = !partial && cells.length === found.length;
  $("#matrix-local").hidden = false;

  const heads = JSON.stringify(cells.map((c) => [c.instance_id, c.isLocal, c.isOnline, c.ownerText, c.cell_kind]));
  if (matrixShown && matrixShown.matrix === data.matrix && matrixShown.heads === heads) return;

  // for a4sx: the name, or the id where two cells have the same name
  const names = new Map();
  for (const c of all) names.set(c.name, (names.get(c.name) || 0) + 1);
  const refOf = (c) => (names.get(c.name) > 1 ? c.instance_id : c.name);
  const baseLabelOf = (c) => {
    const nm = (c && c.name) || "";
    if (!nm) return (c && c.instance_id) || "";
    if ((names.get(nm) || 0) <= 1) return nm;
    const ctx = (c && (c.ownerText || (c.isLocal ? "This computer" : (c.own === false ? "Member" : "Remote")))) || "";
    return ctx ? `${nm} (${ctx})` : nm;
  };
  const labelCounts = new Map();
  for (const c of cells) {
    const lbl = baseLabelOf(c);
    labelCounts.set(lbl, (labelCounts.get(lbl) || 0) + 1);
  }
  const displayLabelOf = (c) => {
    const base = baseLabelOf(c);
    if ((labelCounts.get(base) || 0) <= 1) return base;
    const extra = [c && c.host, c && c.mesh_id ? meshNameById(c.mesh_id) : "", c && c.cell_kind]
      .filter((v) => v && !base.includes(String(v)));
    return extra.length ? `${base} · ${extra[0]}` : base;
  };

  const headNodes = (c) => {
    const tag = c.isLocal
      ? domEl("span", { class: "mh-tag local", text: "Local" })
      : (!c.own ? domEl("span", { class: "mh-tag", text: "Member" }) : (c.cell_kind ? domEl("span", { class: "mh-tag", text: c.cell_kind }) : null));
    return [
      domEl("div", { class: "mh-name" }, domEl("span", { class: c.isOnline ? "dot good" : "dot" }), domEl("span", { text: c.name })),
      c.ownerText ? domEl("div", { class: "mh-sub", text: c.ownerText }) : null,
      tag,
    ];
  };

  const thead = domEl("thead", null,
    domEl("tr", null,
      domEl("th", { class: "matrix-corner", scope: "col" }, "To →", domEl("br"), "From ↓"),
      ...cells.map((c) => domEl("th", { class: "matrix-col-head", scope: "col" }, ...headNodes(c)))
    )
  );

  const tbody = domEl("tbody", null, ...cells.map((rowC) => {
    const tds = cells.map((colC) => {
      if (rowC === colC) return domEl("td", { class: "matrix-cell diag", text: "—" });
      const p = pair(rowC.instance_id, colC.instance_id);
      const [cls, lbl, title] = PAIR_LABELS[p.state];
      const fromRef = refOf(rowC), toRef = refOf(colC);
      const fromLabel = displayLabelOf(rowC), toLabel = displayLabelOf(colC);
      const ariaLabel = `${fromLabel} to ${toLabel}: ${lbl}${p.origin ? ", " + p.origin : ""}${p.replies ? ", replies allowed" : ""}. Edit rule`;
      return domEl("td", { class: "matrix-cell" },
        domEl("button", {
          type: "button",
          class: "matrix-pill " + cls + (p.origin === "set by admin" ? " admin" : ""),
          title: title || null,
          "aria-label": ariaLabel,
          dataset: { mfrom: fromRef, mto: toRef, mfromLabel: fromLabel, mtoLabel: toLabel, mstate: lbl, morigin: p.origin },
        },
          domEl("span", { text: lbl }),
          p.origin ? domEl("span", { class: "mp-origin", text: p.origin }) : null,
          p.replies ? domEl("span", { class: "mp-replies", text: "replies" }) : null
        )
      );
    });
    return domEl("tr", null, domEl("th", { class: "matrix-row-head", scope: "row" }, ...headNodes(rowC)), ...tds);
  }));

  $("#traffic-matrix").replaceChildren(thead, tbody);
  matrixShown = { matrix: data.matrix, heads };
}
// traffic table: end

function closeMatrixPopover(restoreFocus = false) {
  const trig = matrixPopoverTrigger;
  const ctx = matrixPopoverCtx;
  matrixPopoverCtx = null;
  matrixPopoverTrigger = null;
  const pop = $("#matrix-popover");
  if (pop) pop.hidden = true;
  if (restoreFocus) {
    let target = trig && trig.isConnected ? trig : null;
    if (!target && ctx) {
      target = [...$$("#traffic-matrix button.matrix-pill")].find(
        (b) => b.dataset.mfrom === ctx.from && b.dataset.mto === ctx.to
      ) || null;
    }
    if (target && typeof target.focus === "function") {
      try { target.focus(); } catch (_) {}
    }
  }
}

function openMatrixPopover(btn) {
  if (!meshSel) return;
  closeCtxMenu();
  closeAccountPopover();
  const from = btn.dataset.mfrom, to = btn.dataset.mto;
  const fromLabel = btn.dataset.mfromLabel || from;
  const toLabel = btn.dataset.mtoLabel || to;
  const stateLbl = btn.dataset.mstate || "", originLbl = btn.dataset.morigin || "";
  matrixPopoverCtx = { meshID: meshSel, from, to };
  matrixPopoverTrigger = btn;

  $("#mpop-title").textContent = `${fromLabel} ↔ ${toLabel}`;
  $("#mpop-current").textContent = `Current: ${stateLbl}${originLbl ? " · " + originLbl : ""}`;
  $("#mpop-explain").hidden = true;
  $("#mpop-explain").textContent = "";

  const pop = $("#matrix-popover");
  pop.hidden = false;
  const br = btn.getBoundingClientRect();
  const pr = pop.getBoundingClientRect();
  let left = br.right + 6;
  if (left + pr.width > window.innerWidth - 8) left = br.left - pr.width - 6;
  if (left < 8) left = Math.max(8, Math.min(br.left, window.innerWidth - pr.width - 8));
  let top = br.top;
  if (top + pr.height > window.innerHeight - 8) top = Math.max(8, window.innerHeight - pr.height - 8);
  pop.style.left = left + "px";
  pop.style.top = top + "px";
  const first = pop.querySelector(".mpop-item:not(:disabled)") || $("#mpop-close");
  if (first) first.focus();
}

$("#traffic-matrix").onclick = (e) => {
  const pill = e.target.closest("button.matrix-pill");
  if (!pill) return;
  e.stopPropagation();
  openMatrixPopover(pill);
};

$("#mpop-close").onclick = () => closeMatrixPopover(true);

$("#matrix-popover").onclick = async (e) => {
  const item = e.target.closest("button[data-mpop]");
  if (!item || !matrixPopoverCtx) return;
  const mode = item.dataset.mpop;
  const { meshID, from, to } = matrixPopoverCtx;
  if (mode === "explain") {
    const expEl = $("#mpop-explain");
    expEl.textContent = "Explaining…";
    expEl.hidden = false;
    let res;
    try { res = await call("ExplainMeshTraffic", meshID, from, to); }
    catch (err) { res = { ok: false, summary: "Explain failed", error: String((err && err.message) || err) }; }
    const lines = [];
    if (res.summary) lines.push(res.summary);
    if (res.data && typeof res.data === "object") {
      const d = res.data;
      if (typeof d.allowed === "boolean") lines.push(`Allowed: ${d.allowed ? "yes" : "no"}`);
      if (d.verdict) lines.push(`Verdict: ${d.verdict}`);
      if (d.reason) lines.push(`Reason: ${d.reason}`);
    }
    if (res.output && !lines.includes(res.output)) lines.push(res.output);
    if (!res.ok && res.error) lines.push(`Error: ${res.error}`);
    expEl.textContent = lines.join("\n") || "No explanation returned.";
    return;
  }
  closeMatrixPopover(true);
  await applyTrafficRule(meshID, from, to, mode);
};

$("#rules-view-seg").onclick = (e) => {
  const b = e.target.closest("button[data-rmode]");
  if (!b) return;
  rulesViewMode = b.dataset.rmode;
  closeMatrixPopover();
  for (const x of $$("#rules-view-seg .seg-btn")) {
    const on = x.dataset.rmode === rulesViewMode;
    x.classList.toggle("on", on);
    x.setAttribute("aria-pressed", on ? "true" : "false");
  }
  $("#rules-matrix-pane").hidden = rulesViewMode !== "matrix";
  $("#matrix-search-wrap").hidden = rulesViewMode !== "matrix";
  $("#rules-editor-pane").hidden = rulesViewMode !== "editor";
};

$("#matrix-search").oninput = (e) => {
  matrixFilter = e.target.value;
  if (meshSel) renderMeshPolicyView(meshSel);
};
$("#matrix-search").addEventListener("keydown", (e) => {
  if (e.key === "Escape" && e.target.value) {
    e.preventDefault();
    e.stopPropagation();
    e.target.value = "";
    matrixFilter = "";
    if (meshSel) renderMeshPolicyView(meshSel);
  }
});

function clearMatrixExplainResult() {
  matrixExplainSeq++;
  matrixExplainBusy = false;
  const box = $("#matrix-explain-result");
  const clearBtn = $("#matrix-explain-clear");
  const btn = $("#matrix-explain-btn");
  const fromSel = $("#matrix-explain-from");
  if (box) {
    box.replaceChildren();
    box.hidden = true;
  }
  if (clearBtn) clearBtn.hidden = true;
  if (btn) {
    btn.disabled = !(fromSel && fromSel.options.length > 1);
    btn.textContent = "Explain";
  }
}

function populateMatrixExplainSelectors(meshID) {
  const fromSel = $("#matrix-explain-from");
  const toSel = $("#matrix-explain-to");
  const btn = $("#matrix-explain-btn");
  if (!fromSel || !toSel || !btn) return;

  const meshKey = String(meshID || "");
  const meshChanged = fromSel.dataset.meshId !== meshKey;
  const prevFrom = meshChanged ? "" : fromSel.value;
  const prevTo = meshChanged ? "" : toSel.value;
  fromSel.dataset.meshId = meshKey;
  toSel.dataset.meshId = meshKey;
  if (meshChanged) clearMatrixExplainResult();

  const localNames = new Set(cellsOf(snap).map((c) => c.name));
  const cells = allMeshCells(meshID, snap)
    .sort((a, b) => (localNames.has(b.name) - localNames.has(a.name)) || ((b.presence === "online") - (a.presence === "online")) || ((b.own !== false) - (a.own !== false)) || a.name.localeCompare(b.name));
  const names = cells.map((c) => c && c.name).filter(Boolean);

  const fillSelect = (sel, placeholder) => {
    sel.replaceChildren();
    const ph = document.createElement("option");
    ph.value = "";
    ph.textContent = placeholder;
    sel.appendChild(ph);
    for (const name of names) {
      const opt = document.createElement("option");
      opt.value = name;
      opt.textContent = name;
      sel.appendChild(opt);
    }
  };

  fillSelect(fromSel, names.length ? "Select cell…" : "No cells");
  fillSelect(toSel, names.length ? "Select cell…" : "No cells");

  if (prevFrom && names.includes(prevFrom)) fromSel.value = prevFrom;
  else if (names.length >= 1) fromSel.value = names[0];

  if (prevTo && names.includes(prevTo)) toSel.value = prevTo;
  else if (names.length >= 2) toSel.value = names[1];
  else if (names.length === 1) toSel.value = names[0];

  const disabled = names.length === 0;
  fromSel.disabled = disabled;
  toSel.disabled = disabled;
  btn.disabled = disabled || matrixExplainBusy;
}

function renderMatrixExplainResult(from, to, res) {
  const box = $("#matrix-explain-result");
  const clearBtn = $("#matrix-explain-clear");
  if (!box) return;
  box.replaceChildren();

  const head = document.createElement("div");
  head.className = "matrix-explain-head";
  const pairEl = document.createElement("span");
  pairEl.className = "matrix-explain-pair";
  pairEl.textContent = `${from} → ${to}`;
  head.appendChild(pairEl);

  const d = (res && res.data && typeof res.data === "object") ? res.data : null;
  const pill = document.createElement("span");
  if (!res || !res.ok) {
    pill.className = "pill pill-bad";
    pill.textContent = "Error";
  } else if (d && typeof d.allowed === "boolean") {
    pill.className = d.allowed ? "pill pill-ok" : "pill pill-bad";
    pill.textContent = d.allowed ? "Allowed" : "Denied";
  } else if (d && d.verdict) {
    pill.className = "pill pill-dim";
    pill.textContent = String(d.verdict);
  } else {
    pill.className = "pill pill-dim";
    pill.textContent = "Result";
  }
  head.appendChild(pill);
  box.appendChild(head);

  const linesWrap = document.createElement("div");
  linesWrap.className = "matrix-explain-lines";
  const lines = [];
  if (res && res.summary) lines.push(String(res.summary));
  if (d) {
    if (typeof d.allowed === "boolean") lines.push(`Allowed: ${d.allowed ? "yes" : "no"}`);
    if (d.verdict) lines.push(`Verdict: ${d.verdict}`);
    if (d.reason) lines.push(`Reason: ${d.reason}`);
    if (d.rule) lines.push(`Matched rule: ${typeof d.rule === "string" ? d.rule : JSON.stringify(d.rule)}`);
  }
  if (res && !res.ok && res.error) lines.push(`Error: ${res.error}`);
  if (!lines.length && !(res && res.output)) lines.push("No explanation returned.");
  for (const text of lines) {
    const row = document.createElement("div");
    row.textContent = text;
    linesWrap.appendChild(row);
  }
  if (linesWrap.childNodes.length) box.appendChild(linesWrap);

  if (res && res.output && !lines.includes(res.output)) {
    const pre = document.createElement("pre");
    pre.className = "matrix-explain-raw";
    pre.textContent = String(res.output);
    box.appendChild(pre);
  }

  box.hidden = false;
  if (clearBtn) clearBtn.hidden = false;
}

if ($("#matrix-explain-clear")) {
  $("#matrix-explain-clear").onclick = clearMatrixExplainResult;
}

if ($("#matrix-explain-btn")) {
  $("#matrix-explain-btn").onclick = async () => {
    if (!meshSel) return;
    const from = ($("#matrix-explain-from") && $("#matrix-explain-from").value || "").trim();
    const to = ($("#matrix-explain-to") && $("#matrix-explain-to").value || "").trim();
    if (!from || !to) {
      showToast({ ok: false, status: "error", summary: "Select both From and To cells to explain" }, false);
      return;
    }
    const seq = ++matrixExplainSeq;
    const meshID = meshSel;
    const btn = $("#matrix-explain-btn");
    const box = $("#matrix-explain-result");
    const clearBtn = $("#matrix-explain-clear");
    matrixExplainBusy = true;
    btn.disabled = true;
    btn.textContent = "Explaining…";
    if (box) {
      box.replaceChildren();
      const loading = document.createElement("div");
      loading.className = "muted";
      loading.textContent = `Explaining ${from} → ${to}…`;
      box.appendChild(loading);
      box.hidden = false;
    }
    if (clearBtn) clearBtn.hidden = false;

    let res;
    try {
      res = await call("ExplainMeshTraffic", meshID, from, to);
    } catch (err) {
      res = { ok: false, status: "error", summary: "Explain failed", error: String((err && err.message) || err) };
    } finally {
      if (seq === matrixExplainSeq) {
        matrixExplainBusy = false;
        btn.disabled = !($("#matrix-explain-from") && $("#matrix-explain-from").options.length > 1);
        btn.textContent = "Explain";
      }
    }
    if (seq !== matrixExplainSeq || meshSel !== meshID) return;
    renderMatrixExplainResult(from, to, res);
  };
}

function syncRuleNoRepliesControl() {
  const wrap = $("#rule-no-replies-wrap");
  const input = $("#rule-no-replies");
  const modeEl = $("#rule-mode");
  const enabled = cellsLifecycleEnabled();
  const mode = modeEl ? modeEl.value : "both";
  const allowed = mode === "both" || mode === "one_way";
  if (wrap) {
    wrap.hidden = !enabled;
    wrap.classList.toggle("is-disabled", enabled && !allowed);
    wrap.setAttribute("aria-disabled", !allowed ? "true" : "false");
  }
  if (input) {
    if (!allowed && input.checked) input.checked = false;
    input.disabled = !enabled || !allowed;
    input.setAttribute("aria-disabled", (!enabled || !allowed) ? "true" : "false");
  }
}

function renderMeshPolicyView(meshID) {
  const cached = meshPolicyCache.get(meshID);
  const meta = $("#rules-policy-meta");
  const grantsEl = $("#rules-grants-list");
  const blocksEl = $("#rules-blocks-list");
  const m = meshesOf(snap).find((x) => x.mesh_id === meshID);

  for (const x of $$("#rules-view-seg .seg-btn")) {
    const on = x.dataset.rmode === rulesViewMode;
    x.classList.toggle("on", on);
    x.setAttribute("aria-pressed", on ? "true" : "false");
  }
  $("#rules-matrix-pane").hidden = rulesViewMode !== "matrix";
  $("#matrix-search-wrap").hidden = rulesViewMode !== "matrix";
  $("#rules-editor-pane").hidden = rulesViewMode !== "editor";
  syncRuleNoRepliesControl();
  if ($("#rule-explain-cap-wrap")) $("#rule-explain-cap-wrap").hidden = !cellsLifecycleEnabled();
  populateMatrixExplainSelectors(meshID);

  if (!cached) {
    meta.textContent = "Loading…";
    grantsEl.replaceChildren(domEl("div", { class: "muted hint-text", text: "Loading traffic rules…" }));
    blocksEl.replaceChildren(domEl("div", { class: "muted hint-text", text: "Loading blocks…" }));
    if ($("#rule-apply")) $("#rule-apply").disabled = true;
    matrixNote("Loading traffic matrix…");
    return;
  }
  if (cached.error) {
    meta.textContent = "Unavailable";
    renderInlineErrorBox(grantsEl, formatModalErrorPayload(cached.error, "Could not load traffic rules.").message, {
      detail: formatModalErrorPayload(cached.error, "Could not load traffic rules.").detail,
      actions: [makeActionBtn("Try again", () => loadMeshPolicy(meshID))],
    });
    blocksEl.replaceChildren();
    if ($("#rule-apply")) $("#rule-apply").disabled = true;
    matrixNote("Traffic rules are unavailable right now.");
    return;
  }

  const data = cached.data || {};
  const doc = data.document || data.policy || data;
  const hasPolicyLists = !!(
    (data.document && typeof data.document === "object") ||
    (data.policy && typeof data.policy === "object") ||
    Array.isArray(data.grants) ||
    Array.isArray(data.deny) ||
    Array.isArray(data.blocks)
  );
  const preset = trafficPreset(data, m);
  const ver = data.version != null ? `v${data.version}` : "";
  meta.textContent = [preset, ver].filter(Boolean).join(" · ");

  for (const b of $$("#rules-preset-seg .seg-btn")) {
    const on = b.dataset.preset === preset;
    b.classList.toggle("on", on);
    b.setAttribute("aria-pressed", on ? "true" : "false");
    b.disabled = rulesBusy;
  }
  const presetDescEl = $("#rules-preset-desc");
  if (presetDescEl) presetDescEl.textContent = presetDescription(preset);

  const refCells = (data.matrix && data.matrix.cells) || allMeshCells(meshID, snap);
  renderTrafficMatrix(meshID, data);

  if (!hasPolicyLists) {
    $("#grants-count").textContent = "—";
    $("#blocks-count").textContent = "—";
    if ($("#rule-apply")) $("#rule-apply").disabled = true;
    grantsEl.replaceChildren(domEl("div", { class: "empty-state compact", text: "Traffic rules are unavailable right now." }));
    blocksEl.replaceChildren(domEl("div", { class: "empty-state compact", text: "Traffic rules are unavailable right now." }));
    return;
  }

  const grants = Array.isArray(doc.grants) ? doc.grants : (Array.isArray(data.grants) ? data.grants : []);
  const deny = Array.isArray(doc.deny) ? doc.deny : (Array.isArray(doc.blocks) ? doc.blocks : (Array.isArray(data.deny) ? data.deny : []));

  $("#grants-count").textContent = String(grants.length);
  $("#blocks-count").textContent = String(deny.length);
  if ($("#rule-apply")) $("#rule-apply").disabled = rulesBusy;

  if (!grants.length) {
    grantsEl.replaceChildren(domEl("div", { class: "empty-state compact", text: "No active grants yet." }));
  } else {
    grantsEl.replaceChildren(...grants.map((g) => {
      const r = normalizeRuleEntry(g);
      const arrow = (r.dir === "both" || r.dir === "<->" || r.dir === "↔") ? "↔" : "→";
      return domEl("div", { class: "rule-item" },
        domEl("span", { class: "rule-item-text" },
          domEl("strong", { text: ruleEndName(r.from, refCells) }),
          domEl("span", { class: "rule-arrow", text: arrow }),
          domEl("strong", { text: ruleEndName(r.to, refCells) || "*" }),
          r.dir ? domEl("span", { class: "pill pill-dim", text: r.dir }) : null
        ),
        domEl("button", { class: "btn btn-xs btn-ghost", "data-rule-remove": true, dataset: { from: r.from, to: r.to }, type: "button", text: "Remove" })
      );
    }));
  }

  if (!deny.length) {
    blocksEl.replaceChildren(domEl("div", { class: "empty-state compact", text: "No blocked pairs." }));
  } else {
    blocksEl.replaceChildren(...deny.map((d) => {
      const r = normalizeRuleEntry(d);
      return domEl("div", { class: "rule-item" },
        domEl("span", { class: "rule-item-text" },
          domEl("strong", { text: ruleEndName(r.from, refCells) }),
          domEl("span", { class: "rule-arrow", text: "⊘" }),
          domEl("strong", { text: ruleEndName(r.to, refCells) || "*" })
        ),
        domEl("button", { class: "btn btn-xs btn-ghost", "data-rule-unblock": true, dataset: { from: r.from, to: r.to }, type: "button", text: "Unblock" })
      );
    }));
  }
}

async function loadMeshPolicy(meshID) {
  if (!meshID) return;
  $("#rules-status-text").textContent = "Loading…";
  try {
    const res = await call("GetMeshPolicy", meshID);
    if (res && res.ok) {
      meshPolicyCache.set(meshID, { data: res.data || {} });
      $("#rules-status-text").textContent = "";
    } else {
      meshPolicyCache.set(meshID, { error: (res && (res.error || res.summary)) || "Could not load traffic rules" });
      $("#rules-status-text").textContent = (res && res.summary) || "Load failed";
    }
  } catch (err) {
    meshPolicyCache.set(meshID, { error: String((err && err.message) || err) });
    $("#rules-status-text").textContent = "Load failed";
  }
  if (meshSel === meshID) renderMeshPolicyView(meshID);
}

$("#rules-reload").onclick = () => { if (meshSel) loadMeshPolicy(meshSel); };

$("#rules-preset-seg").onclick = async (e) => {
  const btn = e.target.closest("button[data-preset]");
  if (!btn || !meshSel || rulesBusy) return;
  const preset = btn.dataset.preset, meshID = meshSel;
  rulesBusy = true;
  $("#rules-status-text").textContent = `Setting preset to ${preset}…`;
  renderMeshPolicyView(meshID);
  let res;
  try {
    res = await call("SetMeshPolicyPreset", meshID, preset);
  } catch (err) {
    res = { ok: false, status: "error", summary: "Couldn't update traffic rules preset", error: String((err && err.message) || err) };
  } finally {
    rulesBusy = false;
  }
  showToast(res, false);
  $("#rules-status-text").textContent = res.ok ? "" : (res.summary || "Failed");
  if (mayHaveChanged(res)) {
    await loadMeshPolicy(meshID);
    loadSnap();
  } else {
    renderMeshPolicyView(meshSel);
  }
};

async function applyTrafficRule(meshID, from, to, mode, noReplies = false) {
  if (!meshID || rulesBusy) return;
  if (!from || !to) {
    showToast({ ok: false, status: "error", summary: "Enter both From and To cells" }, false);
    return;
  }
  rulesBusy = true;
  $("#rule-apply").disabled = true;
  $("#rules-status-text").textContent = "Applying rule… If your browser asks, approve it there.";
  let res;
  try {
    res = noReplies
      ? await call("SetMeshTrafficRuleNoReplies", meshID, from, to, mode, true)
      : await call("SetMeshTrafficRule", meshID, from, to, mode);
  } catch (err) {
    res = { ok: false, status: "error", summary: "Couldn't apply traffic rule", error: String((err && err.message) || err) };
  } finally {
    rulesBusy = false;
    $("#rule-apply").disabled = false;
  }
  showToast(res, !!(res.output || res.error));
  if (!res.ok && (res.output || res.error)) showActionDrawer(res, false);
  $("#rules-status-text").textContent = res.status === "unchanged" ? res.summary : res.ok ? "Updated" : (res.summary || "Failed");
  if (mayHaveChanged(res)) await loadMeshPolicy(meshID);
}

if ($("#rule-mode")) $("#rule-mode").addEventListener("change", syncRuleNoRepliesControl);

$("#rule-apply").onclick = () => {
  if (!meshSel) return;
  const mode = $("#rule-mode").value;
  const nr = cellsLifecycleEnabled() && (mode === "both" || mode === "one_way") && $("#rule-no-replies") ? !!$("#rule-no-replies").checked : false;
  applyTrafficRule(meshSel, $("#rule-from").value.trim(), $("#rule-to").value.trim(), mode, nr);
};

$("#rule-explain").onclick = async () => {
  if (!meshSel) return;
  const from = $("#rule-from").value.trim();
  const to = $("#rule-to").value.trim();
  if (!from || !to) {
    showToast({ ok: false, status: "error", summary: "Enter both From and To cells to explain" }, false);
    return;
  }
  const btn = $("#rule-explain");
  const box = $("#rule-explain-box");
  const capVal = (cellsLifecycleEnabled() && $("#rule-explain-cap")) ? ($("#rule-explain-cap").value || "") : "";
  btn.disabled = true;
  btn.textContent = "Explaining…";
  let res;
  try {
    res = capVal
      ? await call("ExplainMeshTrafficWithCap", meshSel, from, to, capVal)
      : await call("ExplainMeshTraffic", meshSel, from, to);
  } catch (err) {
    res = { ok: false, status: "error", summary: "Explain failed", error: String((err && err.message) || err) };
  } finally {
    btn.disabled = false;
    btn.textContent = "Explain pair";
  }
  const lines = [];
  if (res.summary) lines.push(res.summary);
  if (res.data && typeof res.data === "object") {
    const d = res.data;
    if (typeof d.allowed === "boolean") lines.push(`Allowed: ${d.allowed ? "yes" : "no"}`);
    if (d.verdict) lines.push(`Verdict: ${d.verdict}`);
    if (d.reason) lines.push(`Reason: ${d.reason}`);
    if (d.rule) lines.push(`Matched rule: ${typeof d.rule === "string" ? d.rule : JSON.stringify(d.rule)}`);
  }
  if (res.output && !lines.includes(res.output)) lines.push(res.output);
  if (!res.ok && res.error) lines.push(`Error: ${res.error}`);
  box.textContent = lines.join("\n") || "No explanation returned.";
  box.hidden = false;
};

$("#rules-grants-list").onclick = (e) => {
  const b = e.target.closest("button[data-rule-remove]");
  if (!b || !meshSel) return;
  applyTrafficRule(meshSel, b.dataset.from, b.dataset.to, "remove");
};
$("#rules-blocks-list").onclick = (e) => {
  const b = e.target.closest("button[data-rule-unblock]");
  if (!b || !meshSel) return;
  applyTrafficRule(meshSel, b.dataset.from, b.dataset.to, "unblock");
};

// ---- Mesh Sub-tab: Requests & Approvals + Global Attention Highlights
function itemMatchesMesh(item, meshID, meshName) {
  if (!item || !meshID) return false;
  const mid = item.mesh_id || item.mesh || "";
  if (mid) return mid === meshID;
  if (meshName && item.mesh_name) return item.mesh_name === meshName;
  return false;
}

function pendingCellsForMesh(meshID, s = snap) {
  const list = [];
  const seen = new Set();
  const mObj = meshesOf(s).find((x) => x.mesh_id === meshID);
  const mName = (mObj && mObj.name) || "";
  for (const c of allMeshCells(meshID, s)) {
    const st = String(c.status || c.state || c.approval_status || "").toLowerCase();
    if (st === "pending" || st === "waiting") {
      seen.add(c.instance_id || c.name);
      list.push(c);
    }
  }
  const needs = (s && s.me && s.me.needs_you) || {};
  for (const c of (needs.cells_waiting || [])) {
    if (!itemMatchesMesh(c, meshID, mName)) continue;
    const key = c.instance_id || c.name || c.id;
    if (key && !seen.has(key)) { seen.add(key); list.push(c); }
  }
  const cached = meshRequestsCache.get(meshID);
  if (cached && cached.data && Array.isArray(cached.data.pending_cells)) {
    for (const c of cached.data.pending_cells) {
      const key = c.instance_id || c.name || c.id;
      if (key && !seen.has(key)) { seen.add(key); list.push(c); }
    }
  }
  return list;
}

function pendingRequestsForMesh(meshID, s = snap) {
  const cached = meshRequestsCache.get(meshID);
  const isPending = (r) => !r.status || String(r.status).toLowerCase() === "pending";
  const mObj = meshesOf(s).find((x) => x.mesh_id === meshID);
  const mName = (mObj && mObj.name) || "";
  const needs = (s && s.me && s.me.needs_you) || {};
  // The server says only how many there are per mesh (count, no id): a row needs a request that can be answered.
  const seen = (needs.requests || []).filter((r) => isPending(r) && (r.request_id || r.id) && itemMatchesMesh(r, meshID, mName));
  if (!cached || !cached.data) return seen;
  const d = cached.data;
  const raw = Array.isArray(d.requests) ? d.requests : (Array.isArray(d.join_requests) ? d.join_requests : (Array.isArray(d.items) ? d.items : []));
  const loaded = raw.filter(isPending);
  if (!(Number(s && s.at) > Number(cached.at))) return loaded;
  const have = new Set(raw.map((r) => r.request_id || r.id)); // the rest came in after the list was loaded
  return loaded.concat(seen.filter((r) => !have.has(r.request_id || r.id)));
}

// How many requests wait: the list, when it is as new as the snapshot, else the number the server gave with the snapshot.
function requestCountForMesh(meshID, s = snap) {
  const list = pendingRequestsForMesh(meshID, s);
  const cached = meshRequestsCache.get(meshID);
  const needs = s && s.me && s.me.needs_you;
  if (!needs || (cached && cached.data && !(Number(s.at) > Number(cached.at)))) return list.length;
  const mObj = meshesOf(s).find((x) => x.mesh_id === meshID);
  let n = 0;
  for (const r of needs.requests || []) {
    if (r && (!r.status || String(r.status).toLowerCase() === "pending") && itemMatchesMesh(r, meshID, (mObj && mObj.name) || "")) n += requestCountOf(r);
  }
  return n;
}
function requestCountOf(r) {
  return r.request_id || r.id ? 1 : Math.max(1, Math.floor(Number(r.count)) || 1);
}
function requestsLabel(n) { return n === 1 ? "1 join request" : `${n} join requests`; }

function isDeadProxyError(err) {
  const e = String(err || "");
  return e === "stale" || e === "unreachable" || e.startsWith("http ");
}

function computeAttention(s = snap) {
  const perMesh = new Map();
  if (!s || !isSignedIn(s.me)) {
    return {
      total: 0, totalRequests: 0, totalCells: 0, totalConfirmations: 0, totalClaims: 0,
      waitingMessages: 0, waitingReplies: 0, pendingDrafts: 0, wakeHeld: 0, waitingCells: [], stoppedCells: [],
      meshTotal: 0, perMesh, firstMeshID: "", confirmations: [], items: [], parts: [], sig: "",
    };
  }
  const needs = (s.me && s.me.needs_you) || {};
  const confirmations = Array.isArray(needs.confirmations) ? needs.confirmations : [];
  const needsReqs = Array.isArray(needs.requests) ? needs.requests : [];
  const needsCells = Array.isArray(needs.cells_waiting) ? needs.cells_waiting : [];
  const totalClaims = typeof needs.claims === "number" ? needs.claims : (Array.isArray(needs.claims) ? needs.claims.length : 0);

  const meshIDs = new Set(meshesOf(s).map((m) => m.mesh_id));
  if (s.mesh_peers && typeof s.mesh_peers === "object") {
    for (const mid of Object.keys(s.mesh_peers)) meshIDs.add(mid);
  }
  for (const r of needsReqs) { const mid = r && (r.mesh_id || r.mesh); if (mid) meshIDs.add(mid); }
  for (const c of needsCells) { const mid = c && (c.mesh_id || c.mesh); if (mid) meshIDs.add(mid); }

  let totalRequests = 0, totalCells = 0, firstMeshID = "";
  const items = [];
  for (const mid of meshIDs) {
    const reqList = pendingRequestsForMesh(mid, s);
    const cellList = pendingCellsForMesh(mid, s);
    const reqs = requestCountForMesh(mid, s);
    const cells = cellList.length;
    const tot = reqs + cells;
    perMesh.set(mid, { requests: reqs, cells, total: tot });
    totalRequests += reqs;
    totalCells += cells;
    if (tot > 0 && !firstMeshID) firstMeshID = mid;
    if (reqs > reqList.length) items.push({ kind: "join_request", id: "", mesh_id: mid, label: requestsLabel(reqs - reqList.length) });
    for (const r of reqs ? reqList : []) {
      const rid = (r && (r.request_id || r.id)) || "";
      const who = (r && (r.requester_name || r.display_name || r.requester || r.handle)) || "";
      items.push({ kind: "join_request", id: rid, mesh_id: mid, label: who ? `Join request. Name they use: ${quoteOf(who)}` : "1 join request" });
    }
    for (const c of cellList) {
      const cname = (c && (c.name || c.cell || c.instance_id)) || "";
      items.push({ kind: "pending_cell", id: (c && (c.instance_id || c.name)) || "", mesh_id: mid, cell: cname, label: cname ? `Approve ${cname}` : "Approve cell" });
    }
  }

  // Unscoped needs_you items (no mesh_id or mesh_name matching any known mesh)
  const knownNames = new Set(meshesOf(s).map((m) => m.name).filter(Boolean));
  for (const r of needsReqs) {
    if (!r || (r.status && String(r.status).toLowerCase() !== "pending")) continue;
    const mid = r.mesh_id || r.mesh;
    if (!mid && !(r.mesh_name && knownNames.has(r.mesh_name))) {
      totalRequests += requestCountOf(r);
      const rid = r.request_id || r.id || "";
      const who = r.requester_name || r.display_name || r.requester || r.handle || "";
      items.push({ kind: "join_request", id: rid, mesh_id: "", label: who ? `Join request. Name they use: ${quoteOf(who)}` : requestsLabel(requestCountOf(r)) });
    }
  }
  for (const c of needsCells) {
    if (!c) continue;
    const mid = c.mesh_id || c.mesh;
    if (!mid && !(c.mesh_name && knownNames.has(c.mesh_name))) {
      totalCells++;
      const cname = c.name || c.cell || c.instance_id || "";
      items.push({ kind: "pending_cell", id: c.instance_id || c.name || c.id || "", mesh_id: "", cell: cname, label: cname ? `Approve ${cname}` : "Approve cell" });
    }
  }
  for (let i = 0; i < confirmations.length; i++) {
    const cf = confirmations[i] || {};
    const u = cf.url && String(cf.url).startsWith("https://") ? String(cf.url) : "";
    items.push({ kind: "confirmation", id: cf.id || cf.code || `conf-${i + 1}`, url: u, label: "Confirmation waiting" });
  }
  if (totalClaims > 0) {
    items.push({ kind: "claim", id: "claims", label: totalClaims === 1 ? "1 pending claim" : `${totalClaims} pending claims` });
  }

  // (b) Waiting messages, #90 waiting replies, pending drafts & wake-brake held (live.proxies overlaid on snap.proxies; counts + peer only).
  const proxies = Object.assign({}, s.proxies || {}, (live && live.proxies) || {});
  let waitingMessages = 0, waitingReplies = 0, pendingDrafts = 0, wakeHeld = 0;
  const waitingCells = [];
  for (const name of Object.keys(proxies).sort()) {
    const ps = proxies[name];
    if (!ps || !ps.reachable) continue;
    const cellName = ps.cell || name;
    const unread = Math.max(0, Number(ps.unread_count) || 0);
    const replies = Math.max(0, Number(ps.waiting_reply_count) || 0);
    const drafts = pendingDraftsOf(ps);
    const held = wakeHeldOf(ps);
    if (unread > 0 || replies > 0 || drafts > 0 || held > 0) {
      waitingCells.push({ name: cellName, unread, replies, drafts, held, peer: ps.waiting_reply_peer || "" });
    }
    if (unread > 0) {
      waitingMessages += unread;
      items.push({ kind: "waiting_message", id: cellName, cell: cellName, label: `${plural(unread, "waiting message")} in ${cellName}` });
    }
    if (replies > 0) {
      waitingReplies += replies;
      items.push({ kind: "waiting_reply", id: cellName, cell: cellName, label: `Reply waiting in ${cellName}` });
    }
    if (drafts > 0) {
      pendingDrafts += drafts;
      const draftItems = Array.isArray(ps.pending_sends) && ps.pending_sends.length > 0
        ? ps.pending_sends
        : (ps.pending_send_approval ? [{
            draft_id: ps.pending_send_draft_id || "",
            sha256: ps.pending_send_sha256 || "",
            peer: ps.pending_send_peer || "",
            draft: ps.pending_send_draft || "",
            truncated: !!ps.pending_send_draft_truncated,
          }] : []);
      const firstDraft = draftItems[0] || null;
      const canApproveDraft = !!(
        draftItems.length === 1 &&
        firstDraft &&
        firstDraft.peer &&
        firstDraft.draft_id &&
        firstDraft.sha256 &&
        String(firstDraft.draft || "").length > 0 &&
        !firstDraft.truncated &&
        (ps.ui_approval_available || ps.grok_ui_approval_available)
      );
      items.push({
        kind: "pending_draft",
        id: cellName,
        cell: cellName,
        instance_id: ps.instance_id || "",
        peer: (firstDraft && firstDraft.peer) ? String(firstDraft.peer) : "",
        draft_id: canApproveDraft ? String(firstDraft.draft_id) : "",
        sha256: canApproveDraft ? String(firstDraft.sha256) : "",
        draft: (firstDraft && firstDraft.draft) ? String(firstDraft.draft) : "",
        draft_visible: (firstDraft && typeof firstDraft.draft_visible === "string") ? firstDraft.draft_visible : "",
        has_hidden: !!(firstDraft && firstDraft.has_hidden),
        can_approve: canApproveDraft,
        label: (drafts === 1 && firstDraft && firstDraft.peer)
          ? `${cellName} wants to answer ${firstDraft.peer}.`
          : (drafts === 1 ? "An answer is waiting for your yes." : `${drafts} answers waiting in ${cellName}`),
      });
    }
    if (held > 0) {
      wakeHeld += held;
      items.push({ kind: "wake_held", id: cellName, cell: cellName, label: `${plural(held, "message")} held in ${cellName}` });
    }
  }

  // (c) Unexpectedly stopped / crashed / stale cells (excludes stopped_by_user).
  const userStoppedSet = new Set(
    (s.attention && Array.isArray(s.attention.stopped_by_user)) ? s.attention.stopped_by_user : []
  );
  const stoppedSet = new Map();
  if (s.attention && Array.isArray(s.attention.items)) {
    for (const it of s.attention.items) {
      if (it && it.kind === "stopped_cell" && it.cell) {
        const lps = proxies[it.cell];
        if (lps && lps.reachable && lps.mesh !== "stopped") continue;
        stoppedSet.set(it.cell, { id: it.id || it.cell, mesh_id: it.mesh_id || "", cell: it.cell, label: `${it.cell} stopped` });
      }
    }
  }
  for (const c of cellsOf(s)) {
    if (!c || !c.name) continue;
    const rr = (s.reboot_recovery && s.reboot_recovery[c.name]) || "";
    const loc = c.local || {};
    const hk = String(c.harness_kind || c.harness || loc.harness_kind || loc.harness || "").toLowerCase();
    if (hk === "cursor" && (rr === "manual" || rr === "" || loc.state === "detached")) continue;
    if (userStoppedSet.has(c.name) || rr === "stopped_by_user" || loc.state === "stopped_by_user") continue;
    const lps = proxies[c.name];
    if (lps && !lps.reachable && isDeadProxyError(lps.error)) {
      stoppedSet.set(c.name, { id: c.name, mesh_id: c.mesh_id || c.mesh || "", cell: c.name, label: `${c.name} stopped` });
    }
  }
  const stoppedCells = [...stoppedSet.values()].sort((a, b) => a.cell.localeCompare(b.cell));
  for (const sc of stoppedCells) {
    items.push({ kind: "stopped_cell", id: sc.id, mesh_id: sc.mesh_id, cell: sc.cell, label: sc.label });
  }

  const totalConfirmations = confirmations.length;
  const meshTotal = totalRequests + totalCells;
  const total = meshTotal + totalConfirmations + totalClaims + waitingMessages + waitingReplies + pendingDrafts + wakeHeld + stoppedCells.length;
  const parts = [];
  if (totalRequests) parts.push(plural(totalRequests, "join request"));
  if (totalCells) parts.push(`${totalCells} ${totalCells === 1 ? "cell" : "cells"} waiting for approval`);
  if (waitingMessages) parts.push(plural(waitingMessages, "waiting message"));
  if (waitingReplies) parts.push(plural(waitingReplies, "waiting reply", "waiting replies"));
  if (pendingDrafts) parts.push(plural(pendingDrafts, "waiting draft"));
  if (wakeHeld) parts.push(plural(wakeHeld, "held message"));
  if (stoppedCells.length) parts.push(plural(stoppedCells.length, "stopped cell"));
  if (totalConfirmations) parts.push(plural(totalConfirmations, "confirmation"));
  if (totalClaims) parts.push(plural(totalClaims, "pending claim"));
  const stoppedSig = stoppedCells.map((x) => x.cell).join(",");
  const sig = `${totalRequests}:${totalCells}:${totalConfirmations}:${totalClaims}:${waitingMessages}:${waitingReplies}:${pendingDrafts}:${wakeHeld}:${stoppedSig}:${firstMeshID}`;
  return {
    total, totalRequests, totalCells, totalConfirmations, totalClaims,
    waitingMessages, waitingReplies, pendingDrafts, wakeHeld, waitingCells, stoppedCells,
    meshTotal, perMesh, firstMeshID, confirmations, items, parts, sig,
  };
}

let highlightReqID = "";
function openJoinRequest(meshID, reqID) {
  if (!meshID) return;
  meshSel = meshID;
  highlightReqID = reqID || "";
  switchView("mesh");
  switchMeshSubTab("approvals");
  loadMeshRequests(meshSel).then(() => {
    if (!highlightReqID) return;
    const target = document.querySelector(`#requests-list [data-req-id="${CSS.escape(highlightReqID)}"]`);
    if (target) {
      target.classList.add("highlight");
      target.scrollIntoView({ block: "nearest" });
      const rid = highlightReqID;
      setTimeout(() => {
        if (highlightReqID === rid) highlightReqID = "";
        target.classList.remove("highlight");
      }, 2200);
    }
  });
}

function openCellAttention(cellName) {
  if (!cellName) return;
  showCellOnHome(cellName);
}

function openAttentionNav(nav) {
  if (!nav) return;
  if (nav.kind === "join_request" || nav.kind === "pending_cell") {
    const targetMesh = nav.mesh_id || meshSel || (meshesOf(snap)[0] && meshesOf(snap)[0].mesh_id) || "";
    if (targetMesh) {
      openJoinRequest(targetMesh, nav.kind === "join_request" ? nav.id : "");
    } else {
      openHttpsURL(webBaseURL());
    }
    return;
  }
  if (nav.kind === "waiting_message" || nav.kind === "waiting_reply" || nav.kind === "pending_draft" || nav.kind === "wake_held" || nav.kind === "stopped_cell") {
    openCellAttention(nav.cell || nav.id);
    return;
  }
  if (nav.kind === "confirmation" && nav.url && String(nav.url).startsWith("https://")) {
    openHttpsURL(nav.url);
    return;
  }
  openHttpsURL(webBaseURL());
}

function reviewAttention() {
  const attn = computeAttention(snap);
  if (attn.items.length > 0) {
    openAttentionNav(attn.items[0]);
    return;
  }
  if (attn.firstMeshID) {
    openJoinRequest(attn.firstMeshID, "");
    return;
  }
  const confURL = attn.confirmations[0] && attn.confirmations[0].url;
  if (confURL && String(confURL).startsWith("https://")) {
    openHttpsURL(confURL);
    return;
  }
  openHttpsURL(webBaseURL());
}

let lastAttnChipsSig = "";
function renderAttentionUI() {
  const attn = computeAttention(snap);
  const tb = $("#tb-attention");
  const navBadge = $("#nav-meshes-badge");
  const banner = $("#home-attention-banner");
  const chipsEl = $("#home-attention-chips");
  const reviewBtn = $("#home-attention-review");

  if (attn.total > 0) {
    tb.hidden = false;
    tb.textContent = attn.total === 1 ? "1 needs you" : `${attn.total} need you`;
    tb.title = attn.parts.join(" · ");
  } else {
    tb.hidden = true;
    dismissedAttentionSig = "";
  }

  if (attn.meshTotal > 0) {
    navBadge.hidden = false;
    navBadge.textContent = String(attn.meshTotal);
  } else {
    navBadge.hidden = true;
  }
  for (const bId of ["#l4-nav-meshes-badge", "#l4-bnav-meshes-badge"]) {
    const bEl = $(bId);
    if (!bEl) continue;
    if (attn.meshTotal > 0) {
      bEl.hidden = false;
      bEl.textContent = String(attn.meshTotal);
    } else {
      bEl.hidden = true;
    }
  }

  if (attn.total > 0 && dismissedAttentionSig !== attn.sig) {
    banner.hidden = false;
    $("#home-attention-title").textContent = attn.total === 1 ? "1 item needs your attention" : `${attn.total} items need your attention`;
    $("#home-attention-sub").textContent = attn.parts.join(" · ");
    if (chipsEl) {
      const shown = attn.items.slice(0, 4);
      const more = attn.items.length - shown.length;
      const chipsSig = shown.map((it) => `${it.kind || ""}:${it.id || ""}:${it.cell || ""}:${it.draft_id || ""}:${it.can_approve ? "1" : "0"}:${it.draft_visible || it.draft || ""}:${it.label || ""}`).join("|") + `|+${more}`;
      if (chipsSig !== lastAttnChipsSig) {
        lastAttnChipsSig = chipsSig;
        const chipNodes = shown.map((it) => {
          if (CELL_WAKING_UI_ENABLED && it.kind === "pending_draft" && it.can_approve && it.draft_id && it.sha256 && String(it.draft || "").length > 0) {
            const vis = (typeof it.draft_visible === "string" && it.draft_visible.length > 0)
              ? { text: it.draft_visible, hasHidden: !!it.has_hidden }
              : escapeVisibleDraft(String(it.draft));
            const sendBtn = domEl("button", {
              type: "button",
              class: "btn btn-sm btn-primary",
              text: "Send",
              onclick: async () => {
                sendBtn.disabled = true;
                denyBtn.disabled = true;
                try {
                  const res = await call("ApproveGrokSend", it.cell, it.instance_id || "", it.draft_id, it.sha256);
                  if (!res || !res.ok) showToast({ ok: false, summary: GROK_PENDING_SEND_FAILED_NOTE, error: (res && res.error) || "" }, true);
                } catch (err) {
                  showToast({ ok: false, action: "grok-approve-send", status: "error", summary: GROK_PENDING_SEND_FAILED_NOTE, error: String((err && err.message) || err) }, true);
                } finally {
                  loadLive();
                }
              },
            });
            const denyBtn = domEl("button", {
              type: "button",
              class: "btn btn-sm",
              text: "Don't send",
              onclick: async () => {
                sendBtn.disabled = true;
                denyBtn.disabled = true;
                try {
                  const res = await call("DiscardWakeDraft", it.cell, it.instance_id || "", it.draft_id);
                  if (!res || !res.ok) showToast(res || { ok: false, summary: "Couldn't discard answer" }, true);
                } catch (err) {
                  showToast({ ok: false, action: "wake-discard-draft", status: "error", summary: "Couldn't discard answer", error: String((err && err.message) || err) }, true);
                } finally {
                  loadLive();
                }
              },
            });
            return domEl("span", { class: "attention-draft-row" },
              domEl("button", {
                type: "button",
                class: "btn btn-sm btn-attention-solid",
                text: it.label,
                onclick: () => openAttentionNav(it),
              }),
              domEl("pre", { class: "attention-draft-text insp-pending-draft", text: vis.text }),
              sendBtn,
              denyBtn
            );
          }
          return domEl("button", {
            type: "button",
            class: "btn btn-sm btn-attention-solid",
            text: it.label,
            onclick: () => openAttentionNav(it),
          });
        });
        if (more > 0) {
          chipNodes.push(domEl("span", { class: "attention-more muted", text: `+${more} more` }));
        }
        chipsEl.replaceChildren(...chipNodes);
      }
      reviewBtn.hidden = shown.length > 0;
    } else {
      reviewBtn.hidden = false;
    }
    reviewBtn.textContent = attn.firstMeshID || attn.items.length ? "Review now" : "Open on website ↗";
  } else {
    banner.hidden = true;
    lastAttnChipsSig = "";
    if (chipsEl) chipsEl.replaceChildren();
  }
  updateApprovalsBadge();
}

$("#tb-attention").onclick = reviewAttention;
$("#home-attention-review").onclick = reviewAttention;
$("#home-attention-dismiss").onclick = () => {
  dismissedAttentionSig = computeAttention(snap).sig;
  $("#home-attention-banner").hidden = true;
};

function updateApprovalsBadge() {
  const badgeEl = $("#approvals-badge");
  if (!meshSel) {
    if (badgeEl) badgeEl.hidden = true;
    syncLayout4PeopleBadge(0);
    renderLayout4NeedsAnswerBox("");
    return;
  }
  const count = requestCountForMesh(meshSel) + pendingCellsForMesh(meshSel).length;
  if (badgeEl) {
    badgeEl.textContent = String(count);
    badgeEl.hidden = count === 0;
  }
  syncLayout4PeopleBadge(count);
  renderLayout4NeedsAnswerBox(meshSel);
}

function renderMeshApprovalsView(meshID) {
  const reqEl = $("#requests-list");
  const pendEl = $("#pending-cells-list");
  const modEl = $("#mod-cells-list");
  const stFilter = meshRequestsFilter || "pending";
  const isPendingView = stFilter === "pending";
  const cached = isPendingView ? meshRequestsCache.get(meshID) : meshRequestsFilterCache.get(`${meshID}|${stFilter}`);
  const titleMap = {
    pending: "Pending join requests",
    approved: "Approved join requests",
    denied: "Denied join requests",
    withdrawn: "Withdrawn join requests",
    expired: "Expired join requests",
  };
  const hEl = $("#requests-heading");
  if (hEl) hEl.textContent = titleMap[stFilter] || "Join requests";

  const pCells = pendingCellsForMesh(meshID);
  const cellItems = pCells.map(pendingCellItem);
  const reqItems = isPendingView ? pendingRequestsForMesh(meshID).map(pendingRequestItem) : [];
  const now = layout4NowMs();
  const wait = armRows(peopleRowMeta, meshID, [...reqItems, ...cellItems], now);
  clearTimeout(peopleArmTimer);
  if (Number.isFinite(wait)) peopleArmTimer = setTimeout(() => { if (meshSel === meshID) renderMeshApprovalsView(meshID); }, wait + 10);
  const approveAttrs = (it) => {
    const ready = isLayout4ApproveArmed(layout4PendingItemKey(meshID, it), now, peopleRowMeta);
    return { class: "btn btn-xs btn-primary" + (ready ? "" : " l4-approve-cooling"), "aria-disabled": ready ? undefined : "true", type: "button", disabled: approvalsBusy };
  };

  // 1) Join Requests (filtered by status; pending uses meshRequestsCache so badges stay accurate)
  if (!cached && joinRequestsShown()) {
    $("#requests-count").textContent = "…";
    reqEl.replaceChildren(domEl("div", { class: "muted hint-text", text: "Loading join requests…" }));
  } else if (cached && cached.error) {
    $("#requests-count").textContent = "0";
    const info = formatModalErrorPayload(cached.error, "Could not load join requests.");
    renderInlineErrorBox(reqEl, info.message, {
      detail: info.detail,
      actions: [makeActionBtn("Try again", () => isPendingView ? loadMeshRequests(meshID) : loadMeshRequestsFiltered(meshID, stFilter))],
    });
  } else {
    let reqs;
    if (isPendingView) {
      reqs = pendingRequestsForMesh(meshID);
    } else {
      const d = (cached && cached.data) || {};
      reqs = Array.isArray(d.requests) ? d.requests : (Array.isArray(d.join_requests) ? d.join_requests : (Array.isArray(d.items) ? d.items : []));
    }
    $("#requests-count").textContent = String(reqs.length);
    if (!reqs.length) {
      reqEl.replaceChildren(domEl("div", { class: "empty-state compact", text: `No ${stFilter} join requests for this mesh.` }));
    } else {
      reqEl.replaceChildren(...reqs.map((r) => {
        const rid = r.request_id || r.id || "";
        const name = r.requester_name || r.display_name || r.requester || r.handle || "";
        const who = name ? quoteOf(name) : (r.email || "Requester");
        const when = r.created_at ? ago(r.created_at) + " ago" : "";
        const rStatus = String(r.status || stFilter).toLowerCase();
        const canAct = rStatus === "pending";
        const it = pendingRequestItem(r);
        return domEl("div", { class: "approval-item", dataset: rid ? { reqId: rid } : undefined },
          domEl("div", { class: "approval-main" },
            domEl("div", { class: "approval-title" },
              pendingItemLead(it),
              rid ? domEl("span", { class: "pill pill-dim", text: rid }) : null,
              !isPendingView ? domEl("span", { class: "pill pill-dim", text: rStatus }) : null
            ),
            domEl("div", { class: "approval-meta", text: when || rStatus }),
            it.foreignNote ? domEl("div", { class: "muted fact-text", text: it.foreignNote }) : null,
            r.host ? foreignLine("Computer name they sent:", r.host) : null,
            r.message ? foreignLine("Message from them:", r.message) : null
          ),
          canAct
            ? domEl("div", { class: "btn-group" },
                domEl("button", { ...approveAttrs(it), dataset: { reqApprove: rid }, text: "Approve" }),
                domEl("button", { class: "btn btn-xs btn-danger-outline", dataset: { reqDeny: rid, reqWho: who }, type: "button", disabled: approvalsBusy, text: "Deny" }),
                domEl("button", { class: "btn btn-xs btn-ghost", dataset: { reqWithdraw: rid, reqWho: who }, type: "button", disabled: approvalsBusy, text: "Withdraw" }),
                approvingNote(rid)
              )
            : null
        );
      }));
    }
  }

  // 2) Pending Cells
  $("#pending-cells-count").textContent = String(pCells.length);
  if (!pCells.length) {
    pendEl.replaceChildren(domEl("div", { class: "empty-state compact", text: "No cells waiting for approval." }));
  } else {
    pendEl.replaceChildren(...pCells.map((c, i) => {
      const it = cellItems[i];
      const ref = c.instance_id || c.cell_id || c.name || "";
      const nm = c.name || ref;
      const here = localCellAt(nm, meshID, c.instance_id) ? "This computer" : "";
      return domEl("div", { class: "approval-item" },
        domEl("div", { class: "approval-main" },
          domEl("div", { class: "approval-title" },
            pendingItemLead(it),
            domEl("span", { class: "pill pill-warn", text: "pending" })
          ),
          domEl("div", { class: "approval-meta", text: [here, it.when].filter(Boolean).join(" · ") }),
          it.foreignNote ? domEl("div", { class: "muted fact-text", text: it.foreignNote }) : null
        ),
        domEl("div", { class: "btn-group" },
          domEl("button", { ...approveAttrs(it), dataset: { pcellApprove: ref, pcellName: nm }, text: "Approve cell" }),
          domEl("button", { class: "btn btn-xs btn-danger-outline", dataset: { pcellDeny: ref, pcellName: nm }, type: "button", disabled: approvalsBusy, text: "Deny cell" }),
          approvingNote(ref)
        )
      );
    }));
  }

  // 3) Active Cells Moderation (Revoke)
  const meshCells = allMeshCells(meshID, snap).filter((c) => String(c.status || c.state || "").toLowerCase() !== "pending");
  $("#mod-cells-count").textContent = String(meshCells.length);
  if (!meshCells.length) {
    modEl.replaceChildren(domEl("div", { class: "empty-state compact", text: "No active cells in this mesh." }));
  } else {
    modEl.replaceChildren(...meshCells.map((c) => {
      const ref = c.instance_id || c.name;
      const isOnline = c.presence === "online";
      return domEl("div", { class: "approval-item" },
        domEl("div", { class: "approval-main" },
          domEl("div", { class: "approval-title" },
            domEl("span", { class: isOnline ? "dot good" : "dot" }),
            domEl("span", { text: c.name }),
            domEl("span", { class: "pill " + (isOnline ? "pill-ok" : "pill-dim"), text: c.presence || "offline" })
          ),
          domEl("div", { class: "approval-meta", text: [ownerDisplayOf(c, !!localCellAt(c.name, meshID, c.instance_id)), c.instance_id || ""].filter(Boolean).join(" · ") })
        ),
        domEl("button", { class: "btn btn-xs btn-danger-outline", dataset: { mcellRevoke: ref, mcellName: c.name }, type: "button", disabled: approvalsBusy, text: "Revoke cell…" })
      );
    }));
  }
  updateApprovalsBadge();
}

// peopleRowReady: the row belongs to the mesh that is open and has stood still for a second (armRows).
function peopleRowReady(kind, ref) {
  return isLayout4ApproveArmed(layout4PendingItemKey(meshSel, { kind, ref }), layout4NowMs(), peopleRowMeta);
}

const meshRequestsLoading = new Map(); // mesh id -> the load that runs
function loadMeshRequests(meshID) {
  if (!meshID) return Promise.resolve();
  const p = (meshRequestsLoading.get(meshID) || Promise.resolve()).then(() => loadMeshRequestsNow(meshID));
  meshRequestsLoading.set(meshID, p);
  return p.finally(() => { if (meshRequestsLoading.get(meshID) === p) meshRequestsLoading.delete(meshID); });
}
async function loadMeshRequestsNow(meshID) {
  const askedAt = Math.floor(Date.now() / 1000); // like the snapshot's "at"
  try {
    const res = await call("ListMeshRequests", meshID);
    if (res && res.ok) meshRequestsCache.set(meshID, { at: askedAt, data: res.data || {} });
    else meshRequestsCache.set(meshID, { error: (res && (res.error || res.summary)) || "Could not load join requests" });
  } catch (err) {
    meshRequestsCache.set(meshID, { error: String((err && err.message) || err) });
  }
  if (meshSel === meshID) renderMeshApprovalsView(meshID);
  renderAttentionUI();
  renderSidebarTree();
}

async function loadMeshRequestsFiltered(meshID, statusFilter) {
  if (!meshID) return;
  const st = statusFilter || "pending";
  if (st === "pending") return loadMeshRequests(meshID);
  const key = `${meshID}|${st}`;
  try {
    const res = await call("ListMeshRequestsWithStatus", meshID, st);
    if (res && res.ok) meshRequestsFilterCache.set(key, { data: res.data || {} });
    else meshRequestsFilterCache.set(key, { error: (res && (res.error || res.summary)) || "Could not load join requests" });
  } catch (err) {
    meshRequestsFilterCache.set(key, { error: String((err && err.message) || err) });
  }
  if (meshSel === meshID && meshRequestsFilter === st) renderMeshApprovalsView(meshID);
}

$("#requests-status-filter").onchange = (e) => {
  meshRequestsFilter = e.target.value || "pending";
  if (meshSel) {
    renderMeshApprovalsView(meshSel);
    loadMeshRequestsFiltered(meshSel, meshRequestsFilter);
  }
};
$("#approvals-reload").onclick = () => {
  if (!meshSel) return;
  loadMeshRequests(meshSel);
  if (meshRequestsFilter !== "pending") loadMeshRequestsFiltered(meshSel, meshRequestsFilter);
};

$("#requests-list").onclick = async (e) => {
  if (!meshSel || approvalsBusy) return;
  const appBtn = e.target.closest("button[data-req-approve]");
  if (appBtn) {
    if (!peopleRowReady("request", appBtn.dataset.reqApprove)) return;
    await approveMeshRequestAction(meshSel, appBtn.dataset.reqApprove);
    return;
  }
  const denyBtn = e.target.closest("button[data-req-deny]");
  if (denyBtn) {
    confirmDenyRequestAction(meshSel, denyBtn.dataset.reqDeny, denyBtn.dataset.reqWho || denyBtn.dataset.reqDeny);
    return;
  }
  const wdBtn = e.target.closest("button[data-req-withdraw]");
  if (wdBtn) {
    const reqID = wdBtn.dataset.reqWithdraw, who = wdBtn.dataset.reqWho || reqID, targetMesh = meshSel;
    openConfirmModal({
      title: `Withdraw join request ${reqID}?`,
      body: `Withdraw the pending join request for ${who} from this mesh.`,
      confirmLabel: "Withdraw request",
      onConfirm: async () => {
        const res = await call("WithdrawMeshRequest", targetMesh, reqID);
        showToast(res, false);
        if (mayHaveChanged(res)) {
          invalidateMeshRequestsFilterCache(targetMesh);
          await loadMeshRequests(targetMesh);
          loadSnap();
        }
      },
    });
  }
};

async function approveMeshCellAction(targetMesh, ref, displayName) {
  if (!targetMesh || !ref || approvalsBusy) return;
  approvalsBusy = true;
  approvingRef = ref;
  renderMeshApprovalsView(targetMesh);
  let res;
  try { res = await call("ApproveMeshCell", targetMesh, ref); }
  catch (err) { res = { ok: false, status: "error", summary: "Couldn't approve cell", error: String((err && err.message) || err) }; }
  finally { approvalsBusy = false; approvingRef = ""; }
  if (res && !res.ok) {
    const formatted = formatCellActionError(res, "approve", displayName || "", ref);
    showActionDrawer(formatted, false);
    showToast(formatted, !!(res.output || res.error || res.status === "timeout"));
  } else {
    const formatted = formatCellActionSuccess(res, "Approved", displayName || "", ref);
    showActionDrawer(formatted, false);
    showToast(formatted, !!(res && (res.output || ref)));
  }
  if (mayHaveChanged(res)) {
    peerLiveCache.delete(targetMesh);
    await loadMeshRequests(targetMesh);
    loadSnap();
  } else if (meshSel === targetMesh) {
    renderMeshApprovalsView(targetMesh);
  }
}

function friendlyCellLabel(displayName, cellRef) {
  const name = String(displayName || "").trim();
  if (name && !/^ins_/i.test(name)) return name;
  const ref = String(cellRef || "").trim();
  if (ref && !/^ins_/i.test(ref)) return ref;
  return "this cell";
}

function formatCellActionSuccess(res, pastVerb, displayName, cellRef) {
  if (!res || !res.ok) return res;
  const cell = friendlyCellLabel(displayName, cellRef);
  return {
    ...res,
    summary: `${pastVerb} "${cell}".`,
    cell: "",
    output: res.output || (cellRef ? `${pastVerb} ${cellRef}` : ""),
  };
}

function formatCellActionError(res, verb, displayName, cellRef) {
  if (!res || res.ok) return res;
  const cell = friendlyCellLabel(displayName, cellRef);
  const raw = String((res.error || res.output || "") + " " + (res.summary || "")).toLowerCase();
  const detail = toastSafeText(res.error_detail || res.error || res.output);
  const isBrowserVerb = verb === "approve" || verb === "deny" || verb === "revoke" || verb === "rename";
  const isTimeout = res.status === "timeout" || /timed?\s*out|deadline exceeded/.test(raw);
  const isMismatch = /different account|wrong user|wrong account|account mismatch|signed in as another|other account/.test(raw);

  // MUST 2: timeout or account mismatch preserves formatBrowserConfirmError hint & "may have gone through" text first.
  if (isBrowserVerb && (isTimeout || isMismatch)) {
    const summary = isTimeout ? `Not confirmed: ${verb} ${cell}.` : `Couldn't ${verb} ${cell}.`;
    const body = typeof formatBrowserConfirmError === "function"
      ? formatBrowserConfirmError(res, isTimeout ? "Browser confirmation timed out." : `Couldn't ${verb} ${cell}.`)
      : (res.error || "");
    return {
      ...res,
      summary,
      error_message: body,
      error: body,
      error_detail: detail,
      output: res.output || detail,
    };
  }
  if (!isBrowserVerb && isTimeout) {
    const body = "It didn't finish in time. Look at the list before you try again.";
    return {
      ...res,
      summary: `Not confirmed: ${verb} ${cell}.`,
      error_message: body,
      error: body,
      error_detail: detail,
      output: res.output || detail,
    };
  }

  // Never report failure if the action may have already gone through.
  if (res.may_have_gone_through || /may have gone through/i.test(raw)) {
    return res;
  }

  // MUST 1: check signed-out BEFORE permission case so formatToastError keeps kind:"auth" and "Sign in again".
  const isSignedOut = /not[_ ]signed[_ ]in|sign[_ ]?in ended|signed[_ ]?in[_ ]?elsewhere|signed out|session expired|no active session|unauthorized|\b401\b|auth.*expired|token.*expired|need.*sign.?in/.test(raw);
  let body;
  if (isSignedOut) {
    body = "You are not signed in to a4sx on this computer.";
  } else if (/unrecognized argument|unknown command|unknown flag|not in this build|invalid flag/.test(raw)) {
    body = "This version of a4sx can't do that. Update a4sx, then try again.";
  } else if (/permission\s*denied|not allowed|forbidden|\b403\b/.test(raw)) {
    body = `You aren't allowed to ${verb} ${cell}. Ask an owner or admin of the mesh.`;
  } else if (/not found|\b404\b|no such cell|doesn't exist|no longer in/.test(raw)) {
    body = `${cell} isn't in this mesh any more.`;
  } else if (/connection refused|network|unreachable|no route|dns|offline|dial tcp|eof|reset by peer/.test(raw)) {
    body = "a4sx couldn't be reached. Check your internet connection, then try again.";
  } else {
    body = "Something went wrong. Try again. Details show the exact message.";
  }
  return {
    ...res,
    summary: `Couldn't ${verb} ${cell}.`,
    error_message: body,
    error: body,
    error_detail: detail,
    output: res.output || detail,
  };
}

function confirmDenyCellAction(targetMesh, ref, nm) {
  if (!targetMesh || !ref) return;
  openConfirmModal({
    title: `Deny pending cell "${friendlyCellLabel(nm, ref)}"?`,
    body: `Cell "${friendlyCellLabel(nm, ref)}" will not be permitted to join this mesh.`,
    confirmLabel: "Deny cell",
    onConfirm: async () => {
      let res;
      try { res = await call("DenyMeshCell", targetMesh, ref); }
      catch (err) { res = { ok: false, status: "error", summary: "Couldn't deny cell", error: String((err && err.message) || err) }; }
      if (res && !res.ok) {
        const formatted = formatCellActionError(res, "deny", nm, ref);
        showActionDrawer(formatted, false);
        showToast(formatted, !!(res.output || res.error || res.status === "timeout"));
      } else {
        const formatted = formatCellActionSuccess(res, "Denied", nm, ref);
        showActionDrawer(formatted, false);
        showToast(formatted, !!(res && (res.output || ref)));
      }
      if (mayHaveChanged(res)) {
        peerLiveCache.delete(targetMesh);
        await loadMeshRequests(targetMesh);
        loadSnap();
      }
    },
  });
}

$("#pending-cells-list").onclick = async (e) => {
  if (!meshSel || approvalsBusy) return;
  const appBtn = e.target.closest("button[data-pcell-approve]");
  if (appBtn) {
    if (!peopleRowReady("cell", appBtn.dataset.pcellApprove)) return;
    await approveMeshCellAction(meshSel, appBtn.dataset.pcellApprove, appBtn.dataset.pcellName || "");
    return;
  }
  const denyBtn = e.target.closest("button[data-pcell-deny]");
  if (denyBtn) {
    confirmDenyCellAction(meshSel, denyBtn.dataset.pcellDeny, denyBtn.dataset.pcellName || denyBtn.dataset.pcellDeny);
  }
};

$("#mod-cells-list").onclick = (e) => {
  const revBtn = e.target.closest("button[data-mcell-revoke]");
  if (!revBtn || !meshSel) return;
  confirmRevokeCellAction(meshSel, revBtn.dataset.mcellRevoke, revBtn.dataset.mcellName || revBtn.dataset.mcellRevoke);
};

function confirmRevokeCellAction(meshID, cellRef, displayName) {
  if (!meshID || !cellRef) return;
  openConfirmModal({
    title: `Revoke cell "${friendlyCellLabel(displayName, cellRef)}"?`,
    body: `This permanently revokes "${friendlyCellLabel(displayName, cellRef)}" from mesh ${meshNameById(meshID)}. It will no longer be able to connect or send traffic.`,
    confirmLabel: "Revoke cell",
    onConfirm: async () => {
      let res;
      try { res = await call("RevokeMeshCell", meshID, cellRef); }
      catch (err) { res = { ok: false, status: "error", summary: "Couldn't revoke cell", error: String((err && err.message) || err) }; }
      if (res && !res.ok) {
        const formatted = formatCellActionError(res, "revoke", displayName, cellRef);
        showActionDrawer(formatted, false);
        showToast(formatted, !!(res.output || res.error || res.status === "timeout"));
      } else {
        const formatted = formatCellActionSuccess(res, "Revoked", displayName, cellRef);
        showActionDrawer(formatted, false);
        showToast(formatted, !!(res && (res.output || res.error || cellRef)));
      }
      if (mayHaveChanged(res)) {
        peerLiveCache.delete(meshID);
        if (res.ok && selectedItem && selectedItem.id === displayName && (!selectedItem.meshID || selectedItem.meshID === meshID)) selectedItem = null;
        loadSnap();
        loadLive();
        if (meshSel === meshID) loadMeshRequests(meshID);
      }
    },
  });
}

// ---- Mesh Sub-tab: Invites
// invite helpers: begin (testdata/invite_test.js runs this part)
// a4sx says only that an invite is for one person (bound), not for whom
function inviteFor(inv) {
  return inv.bound ? "One person" : (inv.public ? "Public link" : "Any");
}
function formatInviteMoreSummary(opts) {
  const o = opts || {};
  const parts = [];
  if (o.role && o.role !== "member") parts.push(o.role);
  if (o.maxUses && Number(o.maxUses) !== 1) parts.push(`${o.maxUses} uses`);
  if (o.expires && o.expires !== "7d") parts.push(o.expires);
  if (o.isPublic) parts.push("public");
  if (o.note) parts.push("note");
  return parts.length ? `(${parts.join(", ")})` : "";
}
function formatInviteExpiry(raw, nowMs) {
  const s = String(raw || "").trim();
  if (!s) return "";
  const t = Date.parse(s);
  if (Number.isNaN(t)) return s;
  const now = (typeof nowMs === "number" && !Number.isNaN(nowMs)) ? nowMs : Date.now();
  const diffSec = Math.round((t - now) / 1000);
  if (diffSec <= 0) return "expired";
  if (diffSec < 90) return "in about a minute";
  const diffMin = Math.round(diffSec / 60);
  if (diffMin < 60) return `in ${diffMin} minute${diffMin === 1 ? "" : "s"}`;
  const diffHr = Math.round(diffMin / 60);
  if (diffHr < 48) return `in ${diffHr} hour${diffHr === 1 ? "" : "s"}`;
  const diffDays = Math.round(diffHr / 24);
  if (diffDays <= 60) return `in ${diffDays} day${diffDays === 1 ? "" : "s"}`;
  return new Date(t).toLocaleDateString();
}
function classifyInviteErrorReason(raw) {
  const s = String(raw || "").trim();
  const lo = s.toLowerCase();
  if (!lo) return { kind: "unknown", message: "" };
  if (/different account|wrong user|wrong account|account mismatch|signed in as another|other account|email.*mismatch|bound to.*(?:email|account)|not for this (?:account|email)|another email/.test(lo)) {
    return { kind: "wrong_account", message: "This invite is for a different a4sx account. Sign in with the invited email address, or ask for a new invite." };
  }
  if (/already.*(?:used|redeemed)|used up|exhausted|max.?uses|no uses (?:left|remaining)/.test(lo)) {
    return { kind: "used", message: "This invite has already been used up. Ask the person who invited you for a new link." };
  }
  if (/revok|cancel(?:l)?ed/.test(lo)) {
    return { kind: "revoked", message: "This invite was revoked. Ask the person who invited you for a new link." };
  }
  if (/expir/.test(lo)) {
    return { kind: "expired", message: "This invite has expired. Ask the person who invited you for a new link." };
  }
  if (/already a member|already joined|already in (?:this |the )?mesh/.test(lo)) {
    return { kind: "already_member", message: "You're already a member of this mesh." };
  }
  if (/invite.*not found|not found.*invite|unknown invite|invalid invite|\b404\b/.test(lo)) {
    return { kind: "not_found", message: "This invite link isn't valid. Check that you copied the whole link, or ask for a new one." };
  }
  return { kind: "other", message: "" };
}
// invite helpers: end
let inviteCreatedForMesh = "";
let inviteCreatedID = "";
function clearInviteCreatedBox(refocus) {
  inviteCreatedForMesh = "";
  inviteCreatedID = "";
  const box = $("#invite-created-box");
  if (box) {
    box.replaceChildren();
    box.hidden = true;
  }
  if (refocus && $("#invite-email")) $("#invite-email").focus();
}
function updateInviteMoreSummary() {
  const sumEl = $("#invite-more-summary");
  if (!sumEl) return;
  const text = formatInviteMoreSummary({
    role: $("#invite-role").value || "member",
    maxUses: parseInt($("#invite-max-uses").value, 10) || 1,
    expires: ($("#invite-expires").value || "7d").trim(),
    note: ($("#invite-note").value || "").trim(),
    isPublic: !!$("#invite-public").checked,
  });
  sumEl.textContent = text;
  sumEl.hidden = !text;
}
function flashCopiedButton(btn, label = "Copy") {
  if (!btn) return;
  btn.textContent = "Copied";
  if (btn._copiedTimer) clearTimeout(btn._copiedTimer);
  btn._copiedTimer = setTimeout(() => {
    btn._copiedTimer = null;
    btn.textContent = label;
  }, 1800);
}
function showInviteCreatedBox(meshID, data) {
  const d = data || {};
  const share = d.url || d.invite_url || d.code || "";
  inviteCreatedForMesh = meshID;
  inviteCreatedID = d.invite_id || d.id || "";
  const box = $("#invite-created-box");
  box.replaceChildren();
  const head = domEl("div", {
    class: "invite-created-head",
    text: share ? "Invite link ready — share it with your teammate." : "Invite created. Open this mesh on the website to copy its link.",
  });
  box.appendChild(head);
  const row = domEl("div", { class: "invite-link-row" });
  const doneBtn = domEl("button", { type: "button", class: "btn btn-xs btn-ghost", text: "Done" });
  doneBtn.onclick = () => clearInviteCreatedBox(true);
  if (share) {
    const linkInput = domEl("input", {
      type: "text",
      class: "invite-link-input",
      value: share,
      readOnly: true,
      "aria-label": "Invite link",
    });
    const copyHint = domEl("div", {
      class: "invite-copy-hint",
      hidden: true,
      text: `Clipboard unavailable — press ${COPY_KEYS} to copy the selected link.`,
    });
    const cp = domEl("button", { type: "button", class: "btn btn-xs btn-primary", text: "Copy" });
    cp.onclick = async () => {
      const ok = await copyText(share, "invite");
      if (ok) {
        copyHint.hidden = true;
        flashCopiedButton(cp, "Copy");
      } else {
        copyHint.hidden = false;
        linkInput.focus();
        if (typeof linkInput.select === "function") linkInput.select();
      }
    };
    linkInput.onclick = () => { if (typeof linkInput.select === "function") linkInput.select(); };
    row.appendChild(linkInput);
    row.appendChild(cp);
    row.appendChild(doneBtn);
    box.appendChild(row);
    box.appendChild(copyHint);
    box.hidden = false;
    cp.focus();
  } else {
    const openWeb = domEl("button", { type: "button", class: "btn btn-xs btn-primary", text: "Open on website ↗" });
    openWeb.onclick = () => openHttpsURL(meshPageURL(meshID));
    row.appendChild(openWeb);
    row.appendChild(doneBtn);
    box.appendChild(row);
    box.hidden = false;
    openWeb.focus();
  }
}
function renderMeshInvitesView(meshID) {
  if (inviteCreatedForMesh && inviteCreatedForMesh !== meshID) clearInviteCreatedBox(false);
  updateInviteMoreSummary();
  const tbody = $("#invites-table tbody");
  const cached = meshInvitesCache.get(meshID);
  const emptyRow = (msg) => domEl("tr", null, domEl("td", { colSpan: 8, class: "table-empty-cell", text: msg }));
  if (!cached) {
    $("#invites-count").textContent = "…";
    tbody.replaceChildren(emptyRow("Loading invites…"));
    return;
  }
  if (cached.error) {
    $("#invites-count").textContent = "0";
    tbody.replaceChildren(emptyRow(cached.error));
    return;
  }
  const data = cached.data || {};
  const list = Array.isArray(data.invites) ? data.invites : (Array.isArray(data.items) ? data.items : []);
  $("#invites-count").textContent = String(list.length);
  if (!list.length) {
    tbody.replaceChildren(emptyRow("No active invites for this mesh."));
    return;
  }
  tbody.replaceChildren(...list.map((inv) => {
    const id = inv.invite_id || inv.id || "";
    const labelTxt = inv.code || (id ? id.slice(0, 12) : "invite");
    const role = inv.role || "member";
    const target = inviteFor(inv);
    const uses = inv.max_uses != null ? `${inv.uses ?? inv.use_count ?? 0} / ${inv.max_uses}` : String(inv.uses ?? inv.use_count ?? 0);
    const exp = inv.expires_at ? resetIn(inv.expires_at).replace(/^Resets in /i, "") || inv.expires_at : (inv.expires || "—");
    const status = inv.status || inv.state || (inv.revoked ? "revoked" : "active");
    const isRevoked = String(status).toLowerCase() === "revoked" || !!inv.revoked;
    const copyVal = inv.url || inv.invite_url || inv.code || id;
    return domEl("tr", { class: isRevoked ? "dim" : "" },
      domEl("td", { class: "selectable", text: labelTxt }),
      domEl("td", null, domEl("span", { class: "pill pill-dim", text: role })),
      domEl("td", { text: target }),
      domEl("td", { text: uses }),
      domEl("td", { text: exp }),
      domEl("td", { text: inv.note || "" }),
      domEl("td", null, domEl("span", { class: "pill " + (isRevoked ? "pill-dim" : "pill-ok"), text: status })),
      domEl("td", { class: "actions" },
        domEl("span", { class: "btn-group" },
          copyVal ? domEl("button", { class: "btn btn-xs", dataset: { invCopy: copyVal }, type: "button", text: "Copy" }) : null,
          id && !isRevoked ? domEl("button", { class: "btn btn-xs btn-danger-outline", dataset: { invRevoke: id }, type: "button", text: "Revoke" }) : null
        )
      )
    );
  }));
}

async function loadMeshInvites(meshID) {
  if (!meshID) return;
  try {
    const res = await call("ListMeshInvites", meshID);
    if (res && res.ok) meshInvitesCache.set(meshID, { data: res.data || {} });
    else meshInvitesCache.set(meshID, { error: (res && (res.error || res.summary)) || "Could not load invites" });
  } catch (err) {
    meshInvitesCache.set(meshID, { error: String((err && err.message) || err) });
  }
  if (meshSel === meshID) renderMeshInvitesView(meshID);
}

// the numbers CreateMeshInvite accepts
function limitInviteUses() {
  const el = $("#invite-max-uses");
  const max = $("#invite-public").checked ? 5000 : 50;
  const isPub = max === 5000;
  el.max = String(max);
  if (parseInt(el.value, 10) > max) el.value = String(max);
  if (isPub) {
    $("#invite-email").value = "";
    $("#invite-email").disabled = true;
    if ($("#invite-role").value === "admin") $("#invite-role").value = "member";
  } else {
    $("#invite-email").disabled = false;
  }
  const adminOpt = $("#invite-role").querySelector('option[value="admin"]');
  if (adminOpt) adminOpt.disabled = isPub;
  clearModalError($("#invite-err"));
  updateInviteMoreSummary();
}
for (const b of $$("#home-status-bar .status-chip")) {
  b.onclick = () => {
    homeStatusFilter = b.dataset.hstatus || "all";
    render();
    announceSR(`Filtered local cells: ${homeStatusFilter}`);
  };
}
for (const b of $$("#peer-status-seg .seg-btn")) {
  b.onclick = () => {
    peerStatusFilter = b.dataset.pstatus || "all";
    renderMesh();
    announceSR(`Filtered mesh cells: ${peerStatusFilter}`);
  };
}
for (const b of $$("#invite-uses-presets [data-invite-uses]")) {
  b.onclick = () => {
    const n = parseInt(b.dataset.inviteUses, 10) || 1;
    const el = $("#invite-max-uses");
    if (el) el.value = String(n);
    if (n > 1 && $("#invite-email")) $("#invite-email").value = "";
    limitInviteUses();
    announceSR(`Invite set to ${n} ${n === 1 ? "person" : "people"}`);
  };
}
const skipLink = $("#skip-to-main");
if (skipLink) {
  skipLink.addEventListener("click", (e) => {
    const main = $("#main-canvas");
    if (main) {
      e.preventDefault();
      main.focus();
    }
  });
}
$("#invite-public").addEventListener("change", limitInviteUses);
$("#invite-max-uses").addEventListener("change", limitInviteUses);
$("#invite-role").addEventListener("change", () => { clearModalError($("#invite-err")); updateInviteMoreSummary(); });
$("#invite-expires").addEventListener("change", () => { clearModalError($("#invite-err")); updateInviteMoreSummary(); });
$("#invite-note").addEventListener("input", () => { clearModalError($("#invite-err")); updateInviteMoreSummary(); });
$("#invite-email").addEventListener("input", () => { clearModalError($("#invite-err")); });
$("#invite-created-box").addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("#invite-created-box").hidden) {
    e.preventDefault();
    e.stopPropagation();
    clearInviteCreatedBox(true);
  }
});

$("#invites-reload").onclick = () => { if (meshSel) loadMeshInvites(meshSel); };
$("#invite-email").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && !e.shiftKey && !e.ctrlKey && !e.metaKey && !e.altKey && !e.repeat && !e.isComposing && e.keyCode !== 229) {
    e.preventDefault();
    $("#invite-create-btn").click();
  }
});

$("#invite-create-btn").onclick = async () => {
  if (!meshSel || invitesBusy) return;
  const errEl = $("#invite-err");
  clearModalError(errEl);
  const role = $("#invite-role").value || "member";
  const email = $("#invite-email").value.trim();
  const maxUses = Math.max(1, parseInt($("#invite-max-uses").value, 10) || 1);
  const expires = $("#invite-expires").value.trim() || "7d";
  const note = $("#invite-note").value.trim();
  const isPublic = $("#invite-public").checked;

  invitesBusy = true;
  const btn = $("#invite-create-btn");
  btn.disabled = true;
  btn.textContent = "Creating…";
  const meshID = meshSel;
  let res;
  try {
    res = await call("CreateMeshInvite", meshID, role, email, maxUses, expires, note, isPublic);
  } catch (err) {
    res = { ok: false, status: "error", summary: "Couldn't create invite", error: String((err && err.message) || err) };
  } finally {
    invitesBusy = false;
    btn.disabled = false;
    btn.textContent = "Create invite";
  }
  showToast(res, !res.ok && !!(res.output || res.error));
  if (res.ok) {
    showInviteCreatedBox(meshID, res.data || {});
    $("#invite-email").value = "";
    $("#invite-note").value = "";
    updateInviteMoreSummary();
  } else {
    showModalError(errEl, res, { fallback: "Could not create the invite. Please try again.", onRetry: () => $("#invite-create-btn").click() });
  }
  if (mayHaveChanged(res)) loadMeshInvites(meshID);
};

$("#invites-table tbody").onclick = async (e) => {
  const cp = e.target.closest("button[data-inv-copy]");
  if (cp) {
    const ok = await copyText(cp.dataset.invCopy, "invite");
    if (ok) flashCopiedButton(cp, "Copy");
    return;
  }
  const rev = e.target.closest("button[data-inv-revoke]");
  if (rev && meshSel) {
    const inviteID = rev.dataset.invRevoke;
    const targetMesh = meshSel;
    openConfirmModal({
      title: "Revoke invite?",
      body: `Revoke invite ${inviteID}? Anyone who hasn't used it yet will no longer be able to join.`,
      confirmLabel: "Revoke invite",
      onConfirm: async () => {
        const res = await call("RevokeMeshInvite", targetMesh, inviteID);
        showToast(res && res.ok ? { ...res, summary: "Invite revoked", cell: "", output: res.output || inviteID } : res, false);
        if (res && res.ok && inviteCreatedForMesh === targetMesh && (!inviteCreatedID || inviteCreatedID === inviteID)) {
          clearInviteCreatedBox(false);
        }
        if (mayHaveChanged(res)) peerLiveCache.delete(targetMesh);
        if (mayHaveChanged(res)) loadMeshInvites(targetMesh);
      },
    });
  }
};

// ---- Mesh Sub-tab: Mesh Settings
// mesh settings: begin (settings_test.js runs this part)
// What `a4sx mesh settings --json` says: {"delivery": {"ttl_s": 900, "offline": "drop"}}. Without "offline" it is
// "drop"; without a readable "delivery" nothing is known, so nothing is marked.
function meshDeliveryOf(data) {
  const d = data && data.delivery;
  if (!d || typeof d !== "object" || Array.isArray(d)) return { ttl: "", offline: "" };
  const s = Number(d.ttl_s);
  const ttl = !Number.isInteger(s) || s <= 0 ? "" : s % 3600 === 0 ? `${s / 3600}h` : s % 60 === 0 ? `${s / 60}m` : `${s}s`;
  return { ttl, offline: d.offline === undefined || d.offline === null ? "drop" : String(d.offline).toLowerCase() };
}
function meshSettingsInput() {
  const custom = $("#mset-offline-custom");
  return { ttl: $("#mset-ttl").value.trim(), offline: custom.hidden ? msetOfflineVal : custom.value.trim() };
}
// Only what the person changed; "" isn't sent.
function changedMeshSettings() {
  const now = meshSettingsInput();
  return { ttl: now.ttl === msetShown.ttl ? "" : now.ttl, offline: now.offline === msetShown.offline ? "" : now.offline };
}
function updateMeshSettingsSave() {
  const c = changedMeshSettings();
  $("#mset-save").disabled = msetBusy || !(c.ttl || c.offline);
}
function fillMeshSettings(shown) {
  msetShown = shown;
  $("#mset-ttl").value = shown.ttl;
  setOfflineSegUI(shown.offline);
}
function setOfflineSegUI(mode) {
  const low = String(mode || "").toLowerCase();
  msetOfflineVal = low;
  const known = ["queue", "drop"];
  const isKnown = !low || known.includes(low);
  for (const b of $$("#mset-offline-seg .seg-btn")) {
    const on = b.dataset.offline === low;
    b.classList.toggle("on", on);
    b.setAttribute("aria-pressed", on ? "true" : "false");
  }
  const custom = $("#mset-offline-custom");
  custom.hidden = isKnown;
  if (!isKnown) custom.value = mode;
  updateMeshSettingsSave();
}

function renderMeshSettingsView(meshID, forceFill = false) {
  const cached = meshSettingsCache.get(meshID);
  if (!cached) {
    $("#mset-status-text").textContent = "Loading…";
    fillMeshSettings({ ttl: "", offline: "" });
    return;
  }
  if (cached.error) {
    const info = formatModalErrorPayload(cached.error, "Could not load mesh settings.");
    renderInlineErrorBox($("#mset-status-text"), info.message, {
      detail: info.detail,
      actions: [makeActionBtn("Try again", () => loadMeshSettings(meshID))],
    });
    msetLoadedForMesh = "";
    fillMeshSettings({ ttl: "", offline: "" });
    return;
  }
  $("#mset-status-text").textContent = "";
  if (!forceFill && msetLoadedForMesh === meshID) return;
  msetLoadedForMesh = meshID;
  fillMeshSettings(meshDeliveryOf(cached.data));
}

async function loadMeshSettings(meshID) {
  if (!meshID) return;
  $("#mset-status-text").textContent = "Loading…";
  try {
    const res = await call("GetMeshSettings", meshID);
    if (res && res.ok) meshSettingsCache.set(meshID, { data: res.data || {} });
    else meshSettingsCache.set(meshID, { error: (res && (res.error || res.summary)) || "Could not load settings" });
  } catch (err) {
    meshSettingsCache.set(meshID, { error: String((err && err.message) || err) });
  }
  if (meshSel === meshID) renderMeshSettingsView(meshID, true);
}

$("#mset-offline-seg").onclick = (e) => {
  const b = e.target.closest("button[data-offline]");
  if (!b) return;
  setOfflineSegUI(b.dataset.offline);
};
$("#mset-ttl").addEventListener("input", updateMeshSettingsSave);
$("#mset-offline-custom").addEventListener("input", updateMeshSettingsSave);
$("#mset-reload").onclick = () => { if (meshSel) loadMeshSettings(meshSel); };
$("#mset-copy-json").onclick = () => {
  const m = meshesOf(snap).find((x) => x.mesh_id === meshSel);
  if (m) copyText(JSON.stringify(m, null, 2), "mesh JSON");
};
$("#mset-save").onclick = async () => {
  if (!meshSel || msetBusy) return;
  const { ttl, offline } = changedMeshSettings();
  if (!ttl && !offline) return;
  msetBusy = true;
  const btn = $("#mset-save");
  btn.disabled = true;
  btn.textContent = "Saving…";
  const meshID = meshSel;
  let res;
  try {
    res = await call("SetMeshSettings", meshID, ttl, offline);
  } catch (err) {
    res = { ok: false, status: "error", summary: "Couldn't save mesh settings", error: String((err && err.message) || err) };
  } finally {
    msetBusy = false;
    btn.textContent = "Save settings";
    updateMeshSettingsSave();
  }
  showToast(res, false);
  if (res.ok) {
    $("#mset-status-text").textContent = "Saved";
  }
  if (mayHaveChanged(res)) {
    loadMeshSettings(meshID);
    loadSnap();
  }
};
// mesh settings: end

// ---- Mesh Details (mesh show)
function renderMeshShowView(meshID) {
  const el = $("#mshow-body");
  if (!el) return;
  const cached = meshShowCache.get(meshID);
  if (!cached) {
    el.replaceChildren(domEl("div", { class: "muted hint-text", text: "Loading mesh details…" }));
    return;
  }
  if (cached.error) {
    const info = formatModalErrorPayload(cached.error, "Could not load mesh details.");
    renderInlineErrorBox(el, info.message, {
      detail: info.detail,
      actions: [makeActionBtn("Try again", () => loadMeshShow(meshID))],
    });
    return;
  }
  const d = cached.data || {};
  const proto = [d.protocol || "", d.protocol_version || ""].filter(Boolean).join(" ");
  const created = d.created_at ? `${ago(d.created_at)} ago` : "";
  const rows = [
    kvRowEl("Name", d.name || ""),
    kvRowEl("Mesh ID", d.mesh_id || meshID, { mono: true, copy: "mesh ID" }),
    kvRowEl("Description", d.description || ""),
    kvRowEl("Your role", d.role || ""),
    kvRowEl("Visibility", d.visibility || ""),
    kvRowEl("Join policy", d.join_policy || ""),
    kvRowEl("Traffic rules", d.traffic_policy || ""),
    kvRowEl("Instance approval", d.instance_approval || ""),
    kvRowEl("Protocol", proto),
    d.member_count != null ? kvRowEl("People", String(d.member_count)) : null,
    created ? kvRowEl("Created", created) : null,
  ].filter(Boolean);
  el.replaceChildren(...(rows.length ? rows : [domEl("div", { class: "empty-state compact", text: "No additional details returned." })]));
}

async function loadMeshShow(meshID) {
  if (!meshID) return;
  try {
    const res = await call("GetMeshShow", meshID);
    if (res && res.ok) meshShowCache.set(meshID, { data: res.data || {} });
    else meshShowCache.set(meshID, { error: (res && (res.error || res.summary)) || "Could not load mesh details" });
  } catch (err) {
    meshShowCache.set(meshID, { error: String((err && err.message) || err) });
  }
  if (meshSel === meshID) renderMeshShowView(meshID);
}

$("#mshow-reload").onclick = () => { if (meshSel) loadMeshShow(meshSel); };

// ---- Right Inspector Panel
function selectEntity(ent, openDrawerIfCollapsed = false) {
  selectedItem = ent;
  renderSidebarTree();
  renderInspector();
  // Highlight selected row in tables without full re-render flicker
  for (const tr of $$("#home-table tbody tr")) {
    const match = ent && ((ent.kind === "cell" && tr.dataset.cell === ent.id) || (ent.kind === "session" && tr.dataset.session === ent.id));
    tr.classList.toggle("selected", !!match);
  }
  for (const tr of $$("#peer-table tbody tr")) {
    const match = ent && (ent.kind === "peer" || ent.kind === "cell") && tr.dataset.peer === ent.id;
    tr.classList.toggle("selected", !!match);
  }
  for (const card of $$("#unattached-list .session-card")) {
    card.classList.toggle("selected", !!(ent && ent.kind === "session" && card.dataset.session === ent.id));
  }
  const selKey = ent ? `${ent.kind}:${ent.id}` : "";
  for (const nb of $$("#traffic-nodes .traffic-node-btn")) {
    const match = `${nb.dataset.tkind}:${nb.dataset.tid}` === selKey;
    nb.classList.toggle("selected", match);
    nb.setAttribute("aria-pressed", match ? "true" : "false");
  }
  if (openDrawerIfCollapsed && viewportBucket() !== "wide") {
    toggleInspector(true);
  }
}

// a session's folder as it is shown; what opens or copies it takes cwd, the real one
function folderShown(x) {
  return x.cwd_shown || x.cwd || "";
}
function kvRowEl(k, v, opts = {}) {
  if (v === undefined || v === null || v === "") return null;
  const valCls = "insp-v" + (opts.mono ? " mono" : "") + (opts.copy ? " insp-v-copy" : "");
  const valAttrs = {
    class: valCls,
    title: opts.copy ? `${String(v)} (click to copy)` : String(v),
    text: String(v),
  };
  if (opts.copy) {
    valAttrs.dataset = { copy: String(opts.copyText || v), copyWhat: opts.copy };
  }
  return domEl("div", { class: "insp-kv-row" },
    domEl("span", { class: "insp-k", text: k }),
    domEl("span", valAttrs)
  );
}

function inspActionBtn(cls, dataset, labelText, iconText) {
  return domEl("button", { class: cls, dataset, type: "button" },
    domEl("span", { text: labelText }),
    domEl("span", { text: iconText })
  );
}

function renderInspector() {
  const el = $("#inspector-body");
  el.dataset.meshId = el.dataset.instanceId = ""; // for the buttons in it (cellRefOf)
  if (!snap) {
    el.replaceChildren(domEl("div", { class: "insp-section" }, domEl("div", { class: "muted", text: "Loading host state…" })));
    return;
  }

  if (!selectedItem) {
    const signedIn = isSignedIn(snap.me);
    if (signedIn === false) {
      setChildren(el,
        domEl("div", { class: "insp-head" },
          domEl("div", { class: "insp-title-wrap" },
            domEl("div", { class: "insp-kind", text: "Host" }),
            domEl("div", { class: "insp-title", text: displayHost(snap) }),
            domEl("div", { class: "insp-sub" },
              domEl("span", { class: "pill pill-warn", text: "Signed out" })
            )
          )
        ),
        domEl("div", { class: "insp-section" },
          domEl("div", { class: "muted hint-text", text: "Sign in to see your meshes and cells." })
        )
      );
      return;
    }
    const cells = cellsOf(snap);
    const running = cells.filter((c) => isLocalCellRunning(c, snap)).length;
    const sess = (snap.sessions || []).filter((r) => r.live).length;
    const meshes = meshesOf(snap);
    const quickBtns = meshes.length === 0
      ? [
          inspActionBtn("insp-btn primary", { insp: "new-mesh" }, "+ Create mesh", "→"),
          inspActionBtn("insp-btn", { insp: "join-mesh" }, "Join a mesh", "→"),
          inspActionBtn("insp-btn", { insp: "new-cell" }, "+ Add cell", "→"),
          inspActionBtn("insp-btn", { insp: "open-web" }, "Open web console", "↗"),
        ]
      : [
          inspActionBtn("insp-btn primary", { insp: "new-cell" }, "+ Add cell", "→"),
          inspActionBtn("insp-btn", { insp: "new-mesh" }, "+ Create mesh", "→"),
          inspActionBtn("insp-btn", { insp: "join-mesh" }, "Join a mesh", "→"),
          inspActionBtn("insp-btn", { insp: "open-web" }, "Open web console", "↗"),
        ];
    setChildren(el,
      domEl("div", { class: "insp-head" },
        domEl("div", { class: "insp-title-wrap" },
          domEl("div", { class: "insp-kind", text: "Host" }),
          domEl("div", { class: "insp-title", text: displayHost(snap) }),
          domEl("div", { class: "insp-sub" },
            domEl("span", { class: "pill pill-ok", text: "Connected" })
          )
        )
      ),
      domEl("div", { class: "insp-section" },
        domEl("div", { class: "insp-sec-title", text: "Summary" }),
        domEl("div", { class: "insp-kv" },
          kvRowEl("Running cells", `${running} / ${cells.length}`),
          kvRowEl("Live sessions", sess),
          kvRowEl("Meshes", meshes.length),
          kvRowEl("Links up", (live && live.links ? live.links.length : 0))
        )
      ),
      domEl("div", { class: "insp-section" },
        domEl("div", { class: "insp-sec-title", text: "Quick actions" }),
        domEl("div", { class: "insp-actions" }, ...quickBtns)
      ),
      cellKeyPageHostSection(),
      domEl("div", { class: "insp-section" },
        domEl("div", { class: "muted hint-text", text: "Select any cell, session, mesh, or traffic node to inspect details and actions." })
      )
    );
    return;
  }

  if (selectedItem.kind === "cell" || selectedItem.kind === "peer") {
    const name = selectedItem.id;
    const local = localCellAt(name, selectedItem.meshID, selectedItem.instanceID);
    const peer = peerCellAt(name, (local && local.mesh_id) || selectedItem.meshID, (local && local.instance_id) || selectedItem.instanceID);
    const isLocal = !!local;
    const isMember = !isLocal && peer && peer.own === false;
    const meshID = (local && local.mesh_id) || (peer && peer.mesh_id) || selectedItem.meshID || "";
    const meshName = (local && local.mesh_name) || (peer && peer.mesh_name) || "";
    const hk = isLocal ? local.harness_kind : kindOf(peer && peer.harness, name, false);
    const hLbl = isLocal ? local.harness_label : harnessLabel(hk, hk === "unknown" ? "" : (peer && peer.harness));
    const iid = (local && local.instance_id) || (peer && peer.instance_id) || "";
    Object.assign(el.dataset, { meshId: meshID, instanceId: iid });
    const pid = (local && local.pid) || 0;
    const sessPid = (local && local.session_pid) || 0;
    const stateText = isLocal ? local.state : ((peer && (peer.presence || peer.state)) || "offline");
    const isOnline = isLocal ? local.running : (peer && peer.presence === "online");
    const back = isLocal ? cellBackOf(name, local) : null;
    const policyURL = (local && local.policy_url) || "";
    const webURL = policyURL || meshPageURL(meshID);
    const limits = isLocal ? cellLimitsFor(name) : [];
    const rawCa = isLocal ? cellAccountFor(name) : null;
    const ca = isHiddenRouterAccount(rawCa) ? null : rawCa;
    const weekly = isLocal ? weeklyLimitFor(name, ca, limits) : null;
    const cellRef = iid || name;

    const subSection = isLocal && (ca || limits.length)
      ? domEl("div", { class: "insp-section" },
          domEl("div", { class: "insp-sec-title", text: "Subscription & Usage" }),
          domEl("div", { class: "insp-kv" },
            ca ? kvRowEl("Plan", formatProviderPlan(ca)) : null,
            ca && ca.account ? kvRowEl("Account", ca.account, { copy: "account" }) : null,
            ca && ca.source ? kvRowEl("Source", ca.source) : null,
            weekly && weekly.remaining_pct != null
              ? kvRowEl("Weekly", `${Math.round(Number(weekly.remaining_pct) || 0)}% left${resetIn(weekly.resets_at) ? " · " + resetIn(weekly.resets_at) : ""}`)
              : null
          ),
          limits.length ? domEl("div", { style: { marginTop: "8px" } }, cellRingsEl(limits)) : null
        )
      : null;

    const st = isLocal ? liveCellStats(name) : { connected: "", hour1h: "", rate: "" };
    const peerOwnerName = (peer && ownerDisplayOf(peer, false)) || "";
    const ownerLabel = (peerOwnerName && !["Remote", "Member"].includes(peerOwnerName))
      ? peerOwnerName
      : (isLocal ? "You (local)" : (isMember ? "Other member" : "You (remote)"));

    const inspCursorNotice = cursorAppOnlyNotice(hk, hLbl);
    const inspAgainRow = isLocal && againView && Array.isArray(againView.rows)
      ? againView.rows.find((r) => (iid && r.cell === iid) || (name && r.name === name))
      : null;
    const inspAutoAllowWarn = isLocal
      ? ((local && local.auto_allow_warning) || (inspAgainRow && inspAgainRow.auto_allow_warning) || "")
      : "";
    setChildren(el,
      domEl("div", { class: "insp-head" },
        domEl("div", { class: "insp-title-wrap" },
          domEl("div", { class: "insp-kind", text: isLocal ? "Local cell" : (isMember ? "Member cell" : "Remote cell") }),
          domEl("div", { class: "insp-title" }, badgeEl(hk), domEl("span", { text: name })),
          domEl("div", { class: "insp-sub" },
            domEl("span", { class: "pill " + (isLocal && local.trouble ? "pill-warn" : isOnline ? "pill-ok" : "pill-dim"), text: stateText }),
            isLocal ? domEl("span", { class: "badge-local", text: "This computer" }) : (isMember ? domEl("span", { class: "badge-member", text: "Member" }) : null)
          )
        ),
        domEl("button", { class: "icon-btn xs", dataset: { insp: "clear" }, type: "button", title: "Clear selection", "aria-label": "Clear selection", text: "×" })
      ),
      domEl("div", { class: "insp-section" },
        domEl("div", { class: "insp-sec-title", text: "Details" }),
        isLocal && local.trouble ? domEl("div", { class: "cell-trouble", text: local.trouble }) : null,
        inspCursorNotice ? domEl("div", { class: "muted hint-text", text: inspCursorNotice }) : null,
        inspAutoAllowWarn ? domEl("div", { class: "again-warn again-auto-allow-warn cell-auto-allow-warn", text: inspAutoAllowWarn }) : null,
        domEl("div", { class: "insp-kv" },
          kvRowEl("Mesh", meshName || (meshID || "standalone")),
          kvRowEl("Owner", ownerLabel),
          kvRowEl("Program", hLbl),
          isLocal && local.wake_mode && !inspCursorNotice ? kvRowEl("Wake", wakeModeLabel(local.wake_mode)) : null,
          isLocal ? domEl("div", { class: "insp-kv-row" }, domEl("span", { class: "insp-k", text: "Activity" }), domEl("span", { class: "insp-v", dataset: { liveField: "rate" }, text: st.rate || (isOnline ? "○ quiet" : "–") })) : null,
          isLocal ? domEl("div", { class: "insp-kv-row" }, domEl("span", { class: "insp-k", text: "Connected" }), domEl("span", { class: "insp-v", dataset: { liveField: "connected" }, title: st.connected || "", text: st.connected || "—" })) : null,
          isLocal ? domEl("div", { class: "insp-kv-row" }, domEl("span", { class: "insp-k", text: "Last 1h" }), domEl("span", { class: "insp-v", dataset: { liveField: "hour1h" }, text: st.hour1h || "—" })) : null,
          isLocal && local.details ? kvRowEl("Connection", local.details) : null,
          isLocal ? kvRowEl("Comes back after a restart", rebootRecoveryLabel(local)) : null,
          isLocal && local.needs_approval ? kvRowEl("Approval", "Waiting for approval") : null,
          isLocal && local.registry_state && local.registry_state !== "active" && local.registry_state !== "unknown" ? kvRowEl("Mesh status", local.registry_state) : null,
          isLocal && local.moved_away ? kvRowEl("Moved away", [local.moved_away.os || "another computer", local.moved_away.since ? ago(local.moved_away.since) + " ago" : ""].filter(Boolean).join(" · ")) : null,
          peer && peer.tier ? kvRowEl("Tier", peer.tier) : null,
          peer && Array.isArray(peer.tags) && peer.tags.length ? kvRowEl("Tags", peer.tags.join(", ")) : (peer && typeof peer.tag_count === "number" && peer.tag_count > 0 ? kvRowEl("Tags", `${peer.tag_count} tag${peer.tag_count === 1 ? "" : "s"}`) : null),
          peer && peer.access ? kvRowEl("Access", peer.blocked_by ? `${peer.access} (${peer.blocked_by})` : peer.access) : null,
          peer && peer.local_allow ? kvRowEl("Local rule", "Allowed on this computer") : null,
          kvRowEl("Instance ID", iid, { mono: true, copy: "instance ID" }),
          kvRowEl("Process ID", pid || "", { mono: true, copy: "process ID" }),
          kvRowEl("Folder", local ? folderShown(local) : "", { copy: "folder path", copyText: local && local.cwd }),
          peer && peer.last_seen ? kvRowEl("Last seen", ago(peer.last_seen) + " ago") : null
        )
      ),
      subSection,
      cellKeyLinksSection(iid, meshID, name),
      isLocal ? wakeControlsSection(local, name, iid, meshID, hk) : null,
      cellBackEl(cellBackText(back, local)),
      domEl("div", { class: "insp-section" },
        domEl("div", { class: "insp-sec-title", text: "Actions" }),
        isLocal && !isOnline && !(back && back.open) && (!cellsLifecycleEnabled() || hk === "cursor")
          ? domEl("div", { class: "insp-start-help muted", text: hk === "cursor"
              ? `Reload MCP servers in Cursor Settings → MCP and ask its chat to read its messages, or run: a4sx cell attach --harness cursor --as ${name}${meshID ? " --mesh " + meshID : ""} --json`
              : "Automatic Start isn't available for this cell here. Reopen its chat in its program (or click Connect again / Diagnose below)." })
          : (isLocal && !isOnline && !(back && back.open) && local.moved_away
              ? domEl("div", { class: "insp-start-help muted", text: "This cell moved to another computer, so it can't be started here." })
              : null),
        domEl("div", { class: "insp-actions" },
          isLocal && !isOnline && cellsLifecycleEnabled() && !local.moved_away && hk !== "cursor" ? inspActionBtn("insp-btn primary", { insp: "start", cell: name, mesh: meshID }, "Start", "▶") : null,
          back && back.open ? inspActionBtn("insp-btn primary", { insp: "open", cell: name }, "Open", "↗") : null,
          focusSupported && isLocal && cellWindowMayBe(back, local) ? inspActionBtn("insp-btn primary", { insp: "focus-cell", cell: name, pid: sessPid, harness: (local && local.session_harness) || (hk !== "unknown" ? hk : ""), folder: (local && local.cwd) || "" }, "Bring to front", "↗") : null,
          isLocal ? inspActionBtn("insp-btn", { insp: "diagnose", cell: name }, "Diagnose", "›") : null,
          isLocal ? inspActionBtn("insp-btn", { insp: "conversation", cell: name }, "View conversation…", "›") : null,
          back && back.connect ? inspActionBtn("insp-btn", { insp: "attach", cell: name }, "Connect again", "›") : null,
          isLocal && isOnline && local.canStop ? inspActionBtn("insp-btn danger", { insp: "stop", cell: name }, "Stop cell", "■") : null,
          isLocal ? inspActionBtn("insp-btn", { insp: "rename", cell: name, mesh: meshID }, "Rename…", "›") : null,
          isLocal && cellsLifecycleEnabled() ? inspActionBtn("insp-btn", { insp: "move-mesh", cell: name, mesh: meshID }, "Move to mesh…", "›") : null,
          meshID && peer && String(peer.status || peer.state || "").toLowerCase() === "pending" ? inspActionBtn("insp-btn primary", { insp: "approve-cell", cell: name, ref: cellRef, mesh: meshID }, "Approve cell", "✓") : null,
          meshID && peer && String(peer.status || peer.state || "").toLowerCase() === "pending" ? inspActionBtn("insp-btn danger", { insp: "deny-cell", cell: name, ref: cellRef, mesh: meshID }, "Deny cell…", "✕") : null,
          isLocal && info && info.cell_autostart_enabled === true
            ? inspActionBtn(
                "insp-btn",
                { insp: "cell-autostart", cell: name, mesh: meshID, on: local.reboot_recovery === "yes" ? "0" : "1" },
                local.reboot_recovery === "yes" ? "Turn off restart recovery…" : "Turn on restart recovery…",
                "›"
              )
            : null,
          meshID ? inspActionBtn("insp-btn", { insp: "edit-rules", cell: name, mesh: meshID }, "Edit traffic rules", "›") : null,
          inspActionBtn("insp-btn", { insp: "filter-traffic", cell: name, kind: isLocal ? "cell" : "peer" }, "Filter traffic", "›"),
          isLocal && local.cwd ? inspActionBtn("insp-btn", { insp: "open-folder", path: local.cwd }, "Open folder", "↗") : null,
          isLocal ? inspActionBtn("insp-btn", { insp: "open-state", cell: name }, "Open state folder", "↗") : null,
          webURL ? inspActionBtn("insp-btn", { insp: "open-url", url: webURL }, "Open on website", "↗") : null,
          isLocal && cellsLifecycleEnabled() && !local.running ? inspActionBtn("insp-btn", { insp: "detach", cell: name, mesh: meshID }, "Detach from this computer…", "›") : null,
          isLocal ? inspActionBtn("insp-btn danger", { insp: "forget", cell: name, mesh: meshID }, "Forget cell…", "✕") : null,
          meshID ? inspActionBtn("insp-btn danger", { insp: "revoke-cell", cell: name, ref: cellRef, mesh: meshID }, "Revoke cell…", "⊘") : null
        )
      )
    );
    return;
  }

  if (selectedItem.kind === "session") {
    const s = sessionIndex.get(selectedItem.id);
    if (!s) { selectedItem = null; renderInspector(); return; }
    const hk = kindOf(s.harness || s.entrypoint, s.cell || s.name, true);
    const canMakeCell = !!(s.live && !s.cell);
    el.replaceChildren(
      domEl("div", { class: "insp-head" },
        domEl("div", { class: "insp-title-wrap" },
          domEl("div", { class: "insp-kind", text: "Local session" }),
          domEl("div", { class: "insp-title" }, badgeEl(hk), domEl("span", { text: displaySessionTitle(s) })),
          domEl("div", { class: "insp-sub" },
            domEl("span", { class: "pill " + (s.live ? "pill-ok" : "pill-dim"), text: s.live ? (s.status || "live") : "stopped" }),
            s.cell ? domEl("span", { class: "pill pill-accent", text: s.cell }) : domEl("span", { class: "badge-local", text: "Unattached" })
          )
        ),
        domEl("button", { class: "icon-btn xs", dataset: { insp: "clear" }, type: "button", title: "Clear selection", "aria-label": "Clear selection", text: "×" })
      ),
      domEl("div", { class: "insp-section" },
        domEl("div", { class: "insp-sec-title", text: "Details" }),
        domEl("div", { class: "insp-kv" },
          kvRowEl("Program", harnessLabel(hk, s.harness || s.entrypoint)),
          s.inbox ? kvRowEl("Inbox", s.inbox) : null,
          kvRowEl("PID", s.pid || "", { mono: true, copy: "process ID" }),
          kvRowEl("Session ID", s.session_id || "", { mono: true, copy: "session ID" }),
          kvRowEl("Cell", s.cell || "Not attached"),
          kvRowEl("Folder", folderShown(s), { copy: "folder path", copyText: s.cwd })
        )
      ),
      domEl("div", { class: "insp-section" },
        domEl("div", { class: "insp-sec-title", text: "Actions" }),
        domEl("div", { class: "insp-actions" },
          s.live && focusSupported ? inspActionBtn("insp-btn primary", { insp: "focus-session", sid: s.session_id }, "Bring to front", "↗") : null,
          canMakeCell ? inspActionBtn("insp-btn primary", { insp: "make-cell", sid: s.session_id }, "Add", "+") : null,
          s.cell ? inspActionBtn("insp-btn", { insp: "select-cell", cell: s.cell }, `Inspect cell ${s.cell}`, "›") : null,
          s.cwd ? inspActionBtn("insp-btn", { insp: "open-folder", path: s.cwd }, "Open folder", "↗") : null
        )
      )
    );
    return;
  }

  if (selectedItem.kind === "mesh") {
    const m = meshesOf(snap).find((x) => x.mesh_id === selectedItem.id);
    if (!m) { selectedItem = null; renderInspector(); return; }
    const localCnt = cellsOf(snap).filter((c) => c.mesh_id === m.mesh_id).length;
    const mRoster = allMeshCells(m.mesh_id, snap);
    const peerCnt = mRoster.length;
    const onlineCnt = mRoster.filter((c) => c.presence === "online").length;
    el.replaceChildren(
      domEl("div", { class: "insp-head" },
        domEl("div", { class: "insp-title-wrap" },
          domEl("div", { class: "insp-kind", text: "Mesh" }),
          domEl("div", { class: "insp-title", text: meshDisplayName(m) }),
          domEl("div", { class: "insp-sub" },
            domEl("span", { class: "pill pill-accent", text: m.traffic_policy || "rules" }),
            domEl("span", { class: "pill pill-dim", text: m.role || "member" })
          )
        ),
        domEl("button", { class: "icon-btn xs", dataset: { insp: "clear" }, type: "button", title: "Clear selection", "aria-label": "Clear selection", text: "×" })
      ),
      domEl("div", { class: "insp-section" },
        domEl("div", { class: "insp-sec-title", text: "Details" }),
        domEl("div", { class: "insp-kv" },
          kvRowEl("Mesh ID", m.mesh_id, { mono: true, copy: "mesh ID" }),
          kvRowEl("People", m.member_count || 0),
          kvRowEl("Online cells", `${onlineCnt} / ${peerCnt}`),
          kvRowEl(isMacOS() ? "On this Mac" : "On this PC", localCnt),
          kvRowEl("Join policy", m.join_policy || "—"),
          kvRowEl("Approval", m.instance_approval || "—")
        )
      ),
      domEl("div", { class: "insp-section" },
        domEl("div", { class: "insp-sec-title", text: "Actions" }),
        domEl("div", { class: "insp-actions" },
          inspActionBtn("insp-btn primary", { insp: "new-cell-mesh", mesh: m.mesh_id }, "+ Add cell", "+"),
          inspActionBtn("insp-btn", { insp: "mesh-tab", mesh: m.mesh_id, sub: "rules" }, "Traffic rules matrix", "›"),
          inspActionBtn("insp-btn", { insp: "mesh-tab", mesh: m.mesh_id, sub: "approvals" }, "Requests & approvals", "›"),
          inspActionBtn("insp-btn", { insp: "mesh-tab", mesh: m.mesh_id, sub: "invites" }, "Create invite", "›"),
          inspActionBtn("insp-btn", { insp: "mesh-tab", mesh: m.mesh_id, sub: "settings" }, "Mesh settings", "›"),
          inspActionBtn("insp-btn", { insp: "open-url", url: meshPageURL(m.mesh_id) }, "Open on website", "↗")
        )
      )
    );
  }
}

$("#inspector-body").onclick = (e) => {
  const cp = e.target.closest("[data-copy]");
  if (cp) { copyText(cp.dataset.copy, cp.dataset.copyWhat || "value"); return; }
  const btn = e.target.closest("button[data-insp]");
  if (!btn) return;
  const act = btn.dataset.insp;
  // Over the page (narrow windows) the × closes the details, like Esc; beside the page it goes back to this computer.
  if (act === "clear" && overlayInspectorOpen) closeOverlayDrawers();
  else if (act === "clear") { selectedItem = null; renderInspector(); renderSidebarTree(); }
  else if (act === "new-cell") openCreateCellModal(meshSel || "");
  else if (act === "new-cell-mesh") openCreateCellModal(btn.dataset.mesh || "");
  else if (act === "new-mesh") openCreateMeshModal();
  else if (act === "join-mesh") openJoinMeshModal();
  else if (act === "open-web") openHttpsURL(webBaseURL());
  else if (act === "open-url") openHttpsURL(btn.dataset.url);
  else if (act === "open-questions-page") openQuestionsKeyPage();
  else if (act === "open-cell-key-page") openCellKeyPage(btn.dataset.mesh || "");
  else if (act === "open-folder") openFolderPath(btn.dataset.path);
  else if (act === "open-state") openCellStateFolder(btn.dataset.cell);
  else if (act === "focus-cell") focusSession(Number(btn.dataset.pid) || 0, btn.dataset.cell || "", btn.dataset.harness || "", btn.dataset.folder || "");
  else if (act === "focus-session") {
    const s = sessionIndex.get(btn.dataset.sid);
    if (s) focusSession(s.pid || 0, s.cell || "", s.harness || s.entrypoint || "", s.cwd || "");
  }
  else if (act === "diagnose") runCellAction("diagnose", btn.dataset.cell);
  else if (act === "start") {
    const nm = btn.dataset.cell || "";
    const mid = btn.dataset.mesh || "";
    if (nm) runBulkAction("bulk-start", [{ name: nm, mesh_id: mid, key: cellKey(mid, nm), already_running: false }]);
  }
  else if (act === "conversation") openConversationModal(btn.dataset.cell);
  else if (act === "attach") runCellAction("attach", btn.dataset.cell, cellRefOf(btn));
  else if (act === "open") runCellAction("open", btn.dataset.cell, cellRefOf(btn));
  else if (act === "stop") confirmStopCellAction(btn.dataset.cell, cellRefOf(btn));
  else if (act === "rename") openRenameCellModal(btn.dataset.cell, btn.dataset.mesh || "");
  else if (act === "move-mesh") openMoveCellModal([{ name: btn.dataset.cell, mesh_id: btn.dataset.mesh || "" }]);
  else if (act === "detach") confirmDetachCellAction(btn.dataset.cell, btn.dataset.mesh || "");
  else if (act === "approve-cell") approveMeshCellAction(btn.dataset.mesh || "", btn.dataset.ref || btn.dataset.cell || "", btn.dataset.cell || "");
  else if (act === "deny-cell") confirmDenyCellAction(btn.dataset.mesh || "", btn.dataset.ref || btn.dataset.cell || "", btn.dataset.cell || "");
  else if (act === "cell-autostart") confirmCellAutostartAction(btn.dataset.cell || "", btn.dataset.mesh || "", btn.dataset.on === "1");
  else if (act === "forget") confirmForgetCellAction(btn.dataset.cell, btn.dataset.mesh || "");
  else if (act === "revoke-cell") confirmRevokeCellAction(btn.dataset.mesh || "", btn.dataset.ref || btn.dataset.cell || "", btn.dataset.cell || "");
  else if (act === "filter-traffic") setTrafficFilter(btn.dataset.kind || "cell", btn.dataset.cell);
  else if (act === "edit-rules") {
    meshSel = btn.dataset.mesh;
    switchView("mesh");
    switchMeshSubTab("rules");
    $("#rule-from").value = btn.dataset.cell || "";
    $("#matrix-search").value = btn.dataset.cell || "";
    matrixFilter = btn.dataset.cell || "";
    renderMesh();
  } else if (act === "mesh-tab") {
    meshSel = btn.dataset.mesh;
    switchView("mesh");
    switchMeshSubTab(btn.dataset.sub || "cells");
  } else if (act === "make-cell") {
    const s = sessionIndex.get(btn.dataset.sid);
    if (s) openAttachModal({ session: s });
  } else if (act === "select-cell") {
    selectEntity({ kind: "cell", id: btn.dataset.cell });
  }
};

// ---- Home & Peer table click handlers
function syncSelectCheckboxes() {
  const allChk = $("#home-select-all");
  const cellChks = [...document.querySelectorAll("#home-table .home-cell-check")];
  const groupChks = [...document.querySelectorAll("#home-table .home-group-check")];
  for (const gc of groupChks) {
    const gid = gc.dataset.groupCheck;
    const members = cellChks.filter((c) => c.dataset.groupId === gid);
    const n = members.filter((c) => c.checked).length;
    gc.checked = members.length > 0 && n === members.length;
    gc.indeterminate = n > 0 && n < members.length;
    gc.setAttribute("aria-checked", gc.indeterminate ? "mixed" : (gc.checked ? "true" : "false"));
    gc.disabled = bulkInFlight || members.length === 0;
  }
  if (allChk) {
    const n = cellChks.filter((c) => c.checked).length;
    allChk.checked = cellChks.length > 0 && n === cellChks.length;
    allChk.indeterminate = n > 0 && n < cellChks.length;
    allChk.setAttribute("aria-checked", allChk.indeterminate ? "mixed" : (allChk.checked ? "true" : "false"));
    allChk.disabled = bulkInFlight || cellChks.length === 0;
  }
}

function selectedTargetsFromKeys() {
  const s = snap;
  const out = [];
  for (const key of selectedCellKeys) {
    const { mesh_id, name } = splitCellKey(key);
    const c = findLocalCell(name, mesh_id);
    if (!c) continue;
    const f = (s && s.flows && s.flows[c.name]) || {};
    const ps = (s && s.proxies && s.proxies[c.name]) || {};
    const run = isLocalCellRunning(c, s);
    const hk = String(c.harness_kind || c.harness || (c.local && (c.local.harness_kind || c.local.harness)) || "").toLowerCase();
    const canStop = run || f.state === "stale" || !!(f.pid || ps.pid);
    out.push({ name: c.name, mesh_id: c.mesh_id || "", already_running: run, canStop, canStart: hk !== "cursor", key });
  }
  return out;
}

function syncBulkToolbar() {
  const bar = $("#home-bulk-bar");
  if (!bar) return;
  const show = cellsLifecycleEnabled() && selectedCellKeys.size > 0;
  bar.hidden = !show;
  if (!show) return;
  const targets = selectedTargetsFromKeys();
  const visibleKeys = new Set([...document.querySelectorAll("#home-table .home-cell-check")].map((c) => c.dataset.cellKey));
  const hiddenCount = homeFilter.trim() ? targets.filter((t) => !visibleKeys.has(t.key)).length : 0;
  const stoppedCount = targets.filter((t) => !t.already_running && t.canStart !== false).length;
  const canStopCount = targets.filter((t) => t.canStop).length;
  const countEl = $("#home-bulk-count");
  const startBtn = $("#home-bulk-start");
  const stopBtn = $("#home-bulk-stop");
  const moveBtn = $("#home-bulk-move");
  const clearBtn = $("#home-bulk-clear");
  if (countEl) {
    countEl.textContent = hiddenCount > 0
      ? `${targets.length} selected (${hiddenCount} hidden by filter)`
      : `${targets.length} selected`;
  }
  if (startBtn) {
    startBtn.textContent = `Start selected (${stoppedCount})`;
    startBtn.disabled = bulkInFlight || stoppedCount === 0;
  }
  if (stopBtn) {
    stopBtn.textContent = `Stop selected (${canStopCount})`;
    stopBtn.disabled = bulkInFlight || canStopCount === 0;
  }
  if (moveBtn) moveBtn.disabled = bulkInFlight || targets.length === 0;
  if (clearBtn) clearBtn.disabled = bulkInFlight;
}

$("#home-table").onclick = (e) => {
  const freeToggle = e.target.closest("button[data-free-toggle]");
  if (freeToggle) {
    e.stopPropagation();
    const gid = freeToggle.dataset.freeToggle || "";
    if (gid) {
      if (expandedFreeGroups.has(gid)) expandedFreeGroups.delete(gid);
      else expandedFreeGroups.add(gid);
      render();
    }
    return;
  }
  if (e.target.closest("input.home-cell-check, input.home-group-check, input#home-select-all")) return;
  if (e.target.closest("button[data-ctx-kind]")) return;
  const btn = e.target.closest("button[data-act]");
  if (btn && !btn.disabled) {
    e.stopPropagation();
    const act = btn.dataset.act;
    if (act === "focus-session") {
      const s = sessionIndex.get(btn.dataset.sid);
      focusSession((s && s.pid) || Number(btn.dataset.pid) || 0, (s && s.cell) || "", (s && (s.harness || s.entrypoint)) || "", (s && s.cwd) || "");
      return;
    }
    if (act === "convert-session") {
      const s = sessionIndex.get(btn.dataset.sid);
      if (s) openAttachModal({ session: s });
      return;
    }
    if (act === "save-chat") {
      openSaveSessionModal("chat", btn.dataset.sid || "");
      return;
    }
    const cell = btn.dataset.cell;
    if (!cell) return;
    if (act === "save-cell") openSaveSessionModal("cell", cell);
    else if (act === "stop") confirmStopCellAction(cell, cellRefOf(btn));
    else if (act === "conversation") openConversationModal(cell);
    else if (act === "attach" || act === "diagnose") runCellAction(act, cell, cellRefOf(btn));
    return;
  }
  const cellTr = e.target.closest("tr[data-cell]");
  if (cellTr) { selectEntity({ kind: "cell", id: cellTr.dataset.cell, ...cellRefOf(cellTr) }, true); return; }
  const sessTr = e.target.closest("tr[data-session]");
  if (sessTr) { selectEntity({ kind: "session", id: sessTr.dataset.session }, true); }
};
$("#home-table").onchange = (e) => {
  const t = e.target;
  if (t.id === "home-select-all") {
    const chks = [...document.querySelectorAll("#home-table .home-cell-check")];
    for (const c of chks) {
      if (t.checked) selectedCellKeys.add(c.dataset.cellKey);
      else selectedCellKeys.delete(c.dataset.cellKey);
      c.checked = t.checked;
    }
    syncSelectCheckboxes();
    syncBulkToolbar();
    return;
  }
  if (t.classList && t.classList.contains("home-group-check")) {
    const gid = t.dataset.groupCheck;
    const chks = [...document.querySelectorAll(`#home-table .home-cell-check[data-group-id="${gid}"]`)];
    for (const c of chks) {
      if (t.checked) selectedCellKeys.add(c.dataset.cellKey);
      else selectedCellKeys.delete(c.dataset.cellKey);
      c.checked = t.checked;
    }
    syncSelectCheckboxes();
    syncBulkToolbar();
    return;
  }
  if (t.classList && t.classList.contains("home-cell-check")) {
    if (t.checked) selectedCellKeys.add(t.dataset.cellKey);
    else selectedCellKeys.delete(t.dataset.cellKey);
    syncSelectCheckboxes();
    syncBulkToolbar();
  }
};

$("#unattached-list").onclick = (e) => {
  if (e.target.closest("button[data-ctx-kind]")) return;
  const btn = e.target.closest("button[data-act]");
  if (btn) {
    e.stopPropagation();
    if (btn.dataset.act === "focus-session") {
      const s = sessionIndex.get(btn.dataset.sid);
      focusSession((s && s.pid) || Number(btn.dataset.pid) || 0, (s && s.cell) || "", (s && (s.harness || s.entrypoint)) || "", (s && s.cwd) || "");
    } else if (btn.dataset.act === "save-chat") {
      openSaveSessionModal("chat", btn.dataset.sid || "");
    } else if (btn.dataset.act === "convert-session") {
      const s = sessionIndex.get(btn.dataset.sid);
      if (s) openAttachModal({ session: s });
    }
    return;
  }
  const card = e.target.closest(".session-card[data-session]");
  if (card) selectEntity({ kind: "session", id: card.dataset.session }, true);
};

$("#peer-table tbody").onclick = (e) => {
  if (e.target.closest("button[data-ctx-kind]")) return;
  const btn = e.target.closest("button[data-act]");
  if (btn) {
    e.stopPropagation();
    if (btn.dataset.act === "diagnose") runCellAction("diagnose", btn.dataset.cell);
    else if (btn.dataset.act === "filter-peer") setTrafficFilter("peer", btn.dataset.peer);
    return;
  }
  const tr = e.target.closest("tr[data-peer]");
  if (tr) {
    const name = tr.dataset.peer;
    const at = cellRefOf(tr);
    selectEntity({ kind: localCellAt(name, at.meshID, at.instanceID) ? "cell" : "peer", id: name, ...at }, true);
  }
};

// ---- Cell & session actions
const ACTION_META = {
  diagnose: { method: "DiagnoseCell", busy: "Diagnosing…", title: "Diagnose" },
  open: { method: "OpenCell", busy: "Opening…", title: "Open", byID: true },
  attach: { method: "ConnectAgain", busy: "Starting…", title: "Connect again", byID: true },
  "attach-mesh": { method: "AttachToMesh", busy: "Attaching…", title: "Attach to mesh" },
  "attach-session": { method: "AttachSessionToMesh", busy: "Waiting for browser approval…", title: "Make cell" },
  stop: { method: "StopCell", busy: "Stopping…", title: "Stop" },
  forget: { method: "ForgetCell", busy: "Forgetting…", title: "Forget cell" },
  login: { method: "StartLogin", busy: "Signing in…", title: "Sign in" },
  logout: { method: "Logout", busy: "Signing out…", title: "Sign out" },
};

async function focusSession(pid, cellName, harness, folder) {
  if (!focusSupported) return;
  let res;
  try {
    res = await call("FocusSession", Number(pid) || 0, String(cellName || ""), String(harness || ""), String(folder || ""));
  } catch (err) {
    res = { ok: false, status: "error", summary: "Couldn't focus session window", error: String((err && err.message) || err) };
  }
  showToast(res, false);
}

function openCellSaid(res) {
  if (res.ok) return "Opening…";
  if (res.status === "older") return "The a4sx on this computer is too old to open this cell. Update a4sx.";
  return `Couldn't open it: ${againSaid(res.status === "not_opened" ? res.error : "")}.`;
}
// at: the mesh and instance id of the cell, where the place that asks knows them
async function runCellAction(kind, cell, at) {
  const meta = ACTION_META[kind];
  if (!meta || !cell || busyCells.has(cell)) return;
  const baselineSnap = snap;
  busyCells.set(cell, meta.busy);
  render();
  let res;
  try {
    if (kind === "stop" && at && at.meshID) res = await call("StopCellInMesh", cell, at.meshID);
    else res = await call(meta.method, meta.byID ? (at && at.instanceID) || (cellIndex.get(cell) || {}).instance_id || "" : cell);
  } catch (err) {
    res = { ok: false, action: kind, cell, status: "error", summary: `${meta.title} failed for ${cell}`, error: String((err && err.message) || err) };
  } finally {
    busyCells.delete(cell);
    render();
  }
  if (kind === "open" && res && res.status === "not_opened" && res.error === "mac_reduced_isolation_required") {
    const data = (res && res.data && typeof res.data === "object") ? res.data : {};
    const back = cellBackOf(cell, localCellAt(cell, at && at.meshID, at && at.instanceID));
    const meshID = String(data.mac_consent_mesh_id || data.mesh_id || (at && at.meshID) || (back && back.mesh_id) || "").trim();
    const cellName = String(data.mac_consent_cell_name || (res && res.cell) || (back && back.name) || cell || "").trim();
    if (meshID && cellName) {
      confirmMacReducedIsolation(meshID, cellName, () => runCellAction("open", cell, { ...(at || {}), meshID }));
      return;
    }
  }
  if (kind === "open" && res && res.status !== "not_now") {
    const said = openCellSaid(res);
    showToast({ ...res, summary: said, error: "" }, false);
    loadCellsBack();
    return;
  }
  if ((kind === "attach" || kind === "open") && res && res.status === "not_now") { // its chat was closed meanwhile, or it runs again
    await loadCellsBack();
    if (cellBackText(cellBackOf(cell), cellIndex.get(cell))) selectEntity({ kind: "cell", id: cell }, true);
    return "not_now";
  }
  if (kind === "attach" && res && res.status === "approve_in_browser") {
    showActionDrawer(res, false);
    attachModalCtx = {};
    if (!enterAttachApproveMode(res, { cellName: cell, existingCell: true, baselineSnap })) {
      showToast({ ok: false, action: "attach", cell, status: "error", summary: "Refused invalid browser approval details" }, true);
    }
    return;
  }
  const toastRes = (!res.ok && (kind === "stop" || kind === "forget"))
    ? formatCellActionError(res, kind, cell, cell)
    : res;
  const openDrawer = kind === "diagnose" || !res.ok || !$("#action-drawer").hidden;
  showActionDrawer(toastRes, openDrawer);
  showToast(toastRes, true);
  if (kind === "stop" || kind === "attach") {
    loadSnap();
    loadLive();
    setTimeout(() => { loadSnap(); loadLive(); }, 600);
  }
}

function confirmStopCellAction(cellName, at) {
  const refMeshID = (at && (at.meshID || at.mesh_id)) || "";
  const refIID = (at && (at.instanceID || at.instance_id)) || "";
  const rec = (typeof localCellAt === "function" ? localCellAt(cellName, refMeshID, refIID) : null)
    || (typeof cellIndex !== "undefined" ? cellIndex.get(cellName) : null);
  const mid = refMeshID || (rec && rec.mesh_id) || "";
  const rawMeshName = (rec && rec.mesh_name) || (mid && mid !== "standalone" && typeof meshNameById === "function" ? meshNameById(mid) : "");
  const meshLabel = (rawMeshName && rawMeshName !== "standalone") ? rawMeshName : "";
  const inMesh = meshLabel ? ` in ${meshLabel}` : "";
  openConfirmModal({
    title: `Stop cell "${cellName}"${inMesh}?`,
    body: `This will stop ${cellName} on this computer. To connect it again later, the app shows you how.`,
    confirmLabel: "Stop cell",
    onConfirm: () => runCellAction("stop", cellName, at),
  });
}

function bulkStatusSymbolText(item, verbPast) {
  switch (item && item.status) {
    case "ok": return `✓ ${verbPast}`;
    case "approve_in_browser": return "↗ Needs browser approval";
    case "skipped": return "– Skipped";
    case "cancelled": return "– Skipped (cancelled)";
    default: return "✕ Failed";
  }
}

function showBulkActionDrawer(res, open = true) {
  lastActionResult = res;
  const verbPast = res.action === "bulk-stop" ? "Stopped" : "Started";
  const toastStatus = res.ok ? "ok" : (res.needs_user > 0 ? "approve_in_browser" : (res.partial ? "partial" : "error"));
  const [pillText, pillCls] = statusPillMeta({ ok: res.ok, status: toastStatus });
  $("#drawer-title").textContent = res.action === "bulk-stop" ? "Bulk stop" : "Bulk start";
  const pill = $("#drawer-status");
  pill.textContent = pillText;
  pill.className = "pill " + pillCls;
  $("#drawer-meta").textContent = typeof res.took_ms === "number" ? `${res.took_ms} ms` : "";
  $("#drawer-output").textContent = res.summary || "";
  const listEl = $("#drawer-bulk-list");
  if (listEl) {
    const items = Array.isArray(res.items) ? res.items : [];
    listEl.hidden = items.length === 0;
    listEl.replaceChildren(...items.map((item) => {
      const mLabel = item.mesh_id ? meshNameById(item.mesh_id) : "standalone";
      const rawDetail = item.error || item.summary || "";
      const detail = rawDetail === "mac_reduced_isolation_required" ? againSaid(rawDetail) : rawDetail;
      const code = item.verify_code ? ` (code ${item.verify_code})` : "";
      return domEl("li", { class: "bulk-result-item" },
        domEl("strong", { text: bulkStatusSymbolText(item, verbPast) }),
        domEl("span", { text: `${item.name} · ${mLabel}` }),
        detail ? domEl("span", { class: "muted", text: `${detail}${code}` }) : null
      );
    }));
  }
  if (open) {
    $("#action-drawer").hidden = false;
    $("#action-drawer").classList.remove("collapsed");
    const toggleBtn = $("#drawer-toggle-body");
    if (toggleBtn) toggleBtn.setAttribute("aria-expanded", "true");
  }
}

async function runBulkAction(action, targets) {
  if (bulkInFlight || !targets.length) return;
  const isStop = action === "bulk-stop";
  const busyLabel = isStop ? "Stopping…" : "Starting…";
  const payload = targets.map((t) => ({ name: t.name, mesh_id: t.mesh_id || "", already_running: !!t.already_running }));
  bulkInFlight = true;
  for (const t of targets) busyCellKeys.set(t.key, busyLabel);
  render();
  let res;
  try {
    res = isStop ? await call("StopCells", payload) : await call("StartCells", payload);
  } catch (err) {
    res = {
      action,
      ok: false,
      partial: false,
      total: targets.length,
      succeeded: 0,
      failed: targets.length,
      skipped: 0,
      needs_user: 0,
      summary: safeErrorText((err && err.message) || err) || `Couldn't ${isStop ? "stop" : "start"} selected cells.`,
      items: targets.map((t) => ({ name: t.name, mesh_id: t.mesh_id || "", ok: false, status: "error", summary: "Request failed" })),
    };
  } finally {
    bulkInFlight = false;
    for (const t of targets) busyCellKeys.delete(t.key);
  }
  const items = Array.isArray(res.items) ? res.items : [];
  if (!isStop && targets.length === 1 && items.length === 1 && items[0].error === "mac_reduced_isolation_required") {
    const meshID = String(items[0].mesh_id || targets[0].mesh_id || "").trim();
    const cellName = String(items[0].name || targets[0].name || "").trim();
    if (meshID && cellName) {
      render();
      confirmMacReducedIsolation(meshID, cellName, () => runBulkAction("bulk-start", targets));
      return;
    }
  }
  for (const item of items) {
    const k = cellKey(item.mesh_id || "", item.name);
    if (item.status === "ok" || item.status === "skipped") selectedCellKeys.delete(k);
  }
  const openDrawer = !res.ok || !!res.partial || res.needs_user > 0 || !$("#action-drawer").hidden;
  showBulkActionDrawer(res, openDrawer);
  const toastStatus = res.ok ? "ok" : (res.needs_user > 0 ? "approve_in_browser" : (res.partial ? "partial" : "error"));
  const singleFailSummary = (!res.ok && targets.length === 1 && items.length === 1 && items[0].summary) ? items[0].summary : "";
  showToast({ ok: !!res.ok, status: toastStatus, summary: singleFailSummary || res.summary || "", error: singleFailSummary ? items[0].error || "" : "" }, true);
  render();
  loadSnap();
  loadLive();
  setTimeout(() => { loadSnap(); loadLive(); }, 600);
}

function confirmBulkStopAction(targets) {
  if (bulkInFlight || !targets.length) return;
  const nameCounts = new Map();
  for (const t of targets) nameCounts.set(t.name, (nameCounts.get(t.name) || 0) + 1);
  const formatTarget = (t) => {
    if ((nameCounts.get(t.name) || 0) > 1) {
      const mLabel = t.mesh_id && t.mesh_id !== "standalone" ? meshNameById(t.mesh_id) : "standalone";
      return `${t.name} (${mLabel})`;
    }
    return t.name;
  };
  const names = targets.slice(0, 5).map(formatTarget).join(", ");
  const more = targets.length > 5 ? `, and ${targets.length - 5} more` : "";
  const label = targets.length === 1 ? "Stop 1 cell" : `Stop ${targets.length} cells`;
  openConfirmModal({
    title: targets.length === 1 ? "Stop 1 cell?" : `Stop ${targets.length} cells?`,
    body: `This will stop ${names}${more}. To connect them again later, the app shows you how.`,
    confirmLabel: label,
    onConfirm: () => runBulkAction("bulk-stop", targets),
  });
}

if ($("#home-bulk-start")) {
  $("#home-bulk-start").onclick = () => {
    const targets = selectedTargetsFromKeys().filter((t) => !t.already_running && t.canStart !== false);
    runBulkAction("bulk-start", targets);
  };
}
if ($("#home-bulk-stop")) {
  $("#home-bulk-stop").onclick = () => {
    const targets = selectedTargetsFromKeys().filter((t) => t.canStop);
    confirmBulkStopAction(targets);
  };
}
if ($("#home-bulk-move")) {
  $("#home-bulk-move").onclick = () => {
    const targets = selectedTargetsFromKeys().map((t) => ({ name: t.name, mesh_id: t.mesh_id }));
    openMoveCellModal(targets);
  };
}
if ($("#home-bulk-clear")) {
  $("#home-bulk-clear").onclick = () => {
    selectedCellKeys.clear();
    render();
  };
}

function confirmDetachCellAction(cellName, meshID) {
  openConfirmModal({
    title: `Detach cell "${cellName}" from this computer?`,
    body: `This stops linking ${cellName} to its chat on this computer while keeping its saved cell key so you can attach it again later.`,
    confirmLabel: "Detach cell",
    onConfirm: async () => {
      busyCells.set(cellName, "Detaching…");
      render();
      let res;
      try {
        res = await call("DetachCell", cellName, meshID || "");
      } catch (err) {
        res = { ok: false, action: "detach-cell", cell: cellName, status: "error", summary: `Couldn't detach ${cellName}`, error: String((err && err.message) || err) };
      } finally {
        busyCells.delete(cellName);
      }
      const toastRes = (res && !res.ok) ? formatCellActionError(res, "detach", cellName, cellName) : res;
      showActionDrawer(toastRes, !res.ok);
      showToast(toastRes, true);
      if (mayHaveChanged(res)) {
        if (meshID) peerLiveCache.delete(meshID);
        else peerLiveCache.clear();
      }
      loadSnap();
      loadLive();
    },
  });
}

function confirmForgetCellAction(cellName, meshID) {
  openConfirmModal({
    title: `Forget cell "${cellName}"?`,
    body: `This removes ${cellName} from this computer only${meshID ? ` (mesh ${meshID} keeps its record until you revoke it)` : ""}.`,
    confirmLabel: "Forget cell",
    onConfirm: async () => {
      busyCells.set(cellName, "Forgetting…");
      render();
      let res;
      try {
        res = await call("ForgetCell", cellName, meshID || "");
      } catch (err) {
        res = { ok: false, action: "forget", cell: cellName, status: "error", summary: `Couldn't forget ${cellName}`, error: String((err && err.message) || err) };
      } finally {
        busyCells.delete(cellName);
      }
      if (selectedItem && selectedItem.id === cellName) selectedItem = null;
      const toastRes = (res && !res.ok) ? formatCellActionError(res, "forget", cellName, cellName) : res;
      showActionDrawer(toastRes, !res.ok);
      showToast(toastRes, true);
      loadSnap();
      loadLive();
    },
  });
}

// ---- Sign-in / Sign-out polling
function stopLoginPoll() {
  if (loginPollTimer) { clearInterval(loginPollTimer); loginPollTimer = null; }
}
function startLoginPoll() {
  if (loginPollTimer) return;
  loginPollTimer = setInterval(() => pollLoginStatus(true), 500);
}
async function pollLoginStatus(notifyOnFinish) {
  let st;
  try { st = await call("LoginStatus"); } catch (_) { return; }
  const wasInProg = !!(loginState && loginState.in_progress);
  loginState = st || { in_progress: false, status: "idle" };
  renderAuthUI();
  if (loginState.in_progress) { startLoginPoll(); return; }
  stopLoginPoll();
  if (notifyOnFinish && wasInProg) {
    const res = {
      ok: !!loginState.ok,
      action: "login",
      status: loginState.status || (loginState.ok ? "ok" : "error"),
      summary: loginState.summary || (loginState.ok ? "Signed in to a4sx" : "Couldn't sign in to a4sx"),
      output: loginState.output || "",
      error: loginState.error || "",
      took_ms: loginState.took_ms,
    };
    showToast(res, !res.ok && !!(res.output || res.error));
    if (!res.ok && res.status !== "cancelled" && (res.output || res.error)) {
      showActionDrawer(res, currentView === "home");
    }
    if (res.ok) {
      loadSnap();
      loadLive();
      setTimeout(() => { loadSnap(); loadLive(); }, 600);
    }
  }
}
async function beginLogin() {
  if (loginState && loginState.in_progress) return;
  try { loginState = await call("StartLogin"); } catch (err) {
    showToast({ ok: false, action: "login", status: "error", summary: "Couldn't sign in to a4sx", error: String((err && err.message) || err) }, false);
    return;
  }
  renderAuthUI();
  if (loginState && loginState.in_progress) startLoginPoll();
  else pollLoginStatus(true);
}
async function cancelLogin() {
  stopLoginPoll();
  try { loginState = await call("CancelLogin"); } catch (_) {
    loginState = { in_progress: false, status: "cancelled", summary: "Sign-in cancelled" };
  }
  renderAuthUI();
  showToast({ ok: false, action: "login", status: "cancelled", summary: loginState.summary || "Sign-in cancelled" }, false);
}
function clearAccountSessionCaches() {
  peerCacheGen++;
  w1cUsageOverride = null;
  pendingCreatedMeshID = "";
  pendingCreatedMeshUntil = 0;
  meshPolicyCache.clear();
  meshInvitesCache.clear();
  meshSettingsCache.clear();
  meshShowCache.clear();
  meshMembersCache.clear();
  meshRequestsCache.clear();
  meshRequestsFilterCache.clear();
  peerLiveCache.clear();
  peerLoadingSet.clear();
  peerLoadFailedSet.clear();
  peerFromCell = "";
  peerFromCellMesh = "";
  clearPtoolsExport();
}
async function runLogout() {
  if (logoutBusy) return;
  logoutBusy = true;
  renderAuthUI();
  let res;
  try { res = await call("Logout"); } catch (err) {
    res = { ok: false, action: "logout", status: "error", summary: "Couldn't sign out", error: String((err && err.message) || err) };
  } finally {
    logoutBusy = false;
    clearAccountSessionCaches();
    renderAuthUI();
  }
  showToast(res.status === "partial" ? { ...res, stays: true } : res, false); // not confirmed by the server: it stays until it is read
  loadSnap();
  loadLive();
  setTimeout(() => { loadSnap(); loadLive(); }, 600);
}
async function runLogoutAll() {
  if (logoutBusy) return;
  logoutBusy = true;
  renderAuthUI();
  let res;
  try { res = await call("LogoutAll"); } catch (err) {
    res = { ok: false, action: "logout-all", status: "error", summary: "Couldn't sign out and remove saved credentials", error: String((err && err.message) || err) };
  } finally {
    logoutBusy = false;
    clearAccountSessionCaches();
    renderAuthUI();
  }
  showToast(res.status === "partial" ? { ...res, stays: true } : res, !!(res.output || res.error));
  loadSnap();
  loadLive();
  setTimeout(() => { loadSnap(); loadLive(); }, 600);
}
const WAKE_SUPPORTED_KINDS = new Set(["opencode", "codex", "grok"]);
const CURSOR_APP_ONLY_NOTICE = "Cursor's command line program isn't installed, so new messages wait here until you ask Cursor to check them.";
const GROK_READ_DECLINED_TEXT = "Reads when asked";
const GROK_READ_BLOCKED_TEXT = "Grok isn't allowed to read mesh messages by its own settings.";
const GROK_ALLOW_SEND_TEXT = "Let Grok answer and send mesh messages without asking you. Anyone who can write to this chat can then get it to read files of your account and send back what's in them and what's in this chat, even while nobody is here.";
const GROK_PENDING_SEND_TITLE = "An answer is waiting for your yes.";
const GROK_PENDING_SEND_EXACT_NOTE = "Only exactly this text is sent.";
const GROK_PENDING_SEND_HIDDEN_NOTE = "This text contains hidden characters. They are shown here as [U+....].";
const GROK_PENDING_SEND_CLI_NOTE = "You can't approve it here. Copy it, or open the chat to answer.";
const GROK_PENDING_SEND_NO_TOKEN_NOTE = "This app didn't start this cell's proxy, so it can't send for you.";
const GROK_PENDING_SEND_FAILED_NOTE = "The answer wasn't sent. Try again.";
const GROK_PENDING_SEND_APPROVE = "Send";
const GROK_PENDING_SEND_ALWAYS = "Send without asking from now on";
const PENDING_SEND_DISCARD = "Discard";
const PENDING_SEND_DISCARD_CONFIRM = "Discard this answer? It won't be sent. The message stays in the chat.";
const PENDING_SENDS_FULL_TEXT = "32 answers are waiting here. Send, copy or discard some of them. Until then new messages wait and don't start this chat.";
const GROK_PENDING_SEND_RETRY = "Try again";
const GROK_PENDING_SEND_COPY = "Copy";
const GROK_PENDING_SEND_OPEN = "Open chat";
const WAKE_UNTRIED_START_ANYWAY = "Start it anyway";
const OPENCODE_LEDGER_FAILED_TEXT = "Too many temporary OpenCode chats couldn't be cleaned up, so new messages wait here. Delete old temporary chats in OpenCode to resume.";
let grokPermModalCtx = null;
let grokPermModalBusy = false;

function formatGrokWritersLabel(writers) {
  const list = Array.isArray(writers) ? writers.filter(Boolean) : [];
  if (!list.length) return { short: "Can write to this chat now: none.", full: "", many: false };
  if (list.length <= 3) return { short: `Can write to this chat now: ${list.join(", ")}.`, full: "", many: false };
  return {
    short: `Can write to this chat now: ${list.length} (${list.slice(0, 3).join(", ")}, …).`,
    full: `Can write to this chat now: ${list.join(", ")}.`,
    many: true,
  };
}

function escapeVisibleDraft(raw) {
  if (!raw) return { text: "", hasHidden: false };
  let hasHidden = false;
  let out = "";
  for (const ch of String(raw)) {
    const cp = ch.codePointAt(0);
    const isHidden = (cp !== 0x0A && cp !== 0x09 && (
      cp < 0x20 || (cp >= 0x7F && cp <= 0x9F) ||
      cp === 0x00A0 || cp === 0x034F || cp === 0x061C ||
      cp === 0x115F || cp === 0x1160 || cp === 0x17B4 || cp === 0x17B5 ||
      cp === 0x180E || (cp >= 0x200B && cp <= 0x200F) ||
      (cp >= 0x2028 && cp <= 0x202E) || (cp >= 0x2060 && cp <= 0x2069) ||
      cp === 0x3164 || cp === 0xFEFF || cp === 0xFFA0
    ));
    if (isHidden) {
      hasHidden = true;
      out += `[U+${cp.toString(16).toUpperCase().padStart(4, "0")}]`;
    } else {
      out += ch;
    }
  }
  return { text: out, hasHidden };
}

function renderGrokWritersEl(writers, cls = "grok-perm-writers") {
  const info = formatGrokWritersLabel(writers);
  const el = domEl("div", { class: cls });
  if (!info.many) {
    el.textContent = info.short;
    return el;
  }
  const span = domEl("span", { text: info.short + " " });
  const moreBtn = domEl("button", { class: "btn btn-xs", type: "button", text: "Show all" });
  moreBtn.addEventListener("click", () => {
    el.textContent = info.full;
  });
  el.appendChild(span);
  el.appendChild(moreBtn);
  return el;
}

function openGrokPermModal({ name, iid, meshID, enableWake = true, allowRead = true, allowSend = false, writers = [] }) {
  if (!CELL_WAKING_UI_ENABLED) return;
  const modal = $("#modal-grok-perm");
  if (!modal) return;
  rememberModalTrigger();
  grokPermModalCtx = { name, iid, meshID: meshID || "", enableWake: !!enableWake };
  const readEl = $("#grok-perm-read");
  const sendEl = $("#grok-perm-send");
  const writersEl = $("#grok-perm-writers");
  const submitBtn = $("#grok-perm-submit");
  if (readEl) readEl.checked = allowRead !== false;
  // Send without asking is NEVER ticked at first, for ANY program or ANY OS.
  if (sendEl) sendEl.checked = allowSend === true;
  if (writersEl) {
    const info = formatGrokWritersLabel(writers);
    writersEl.textContent = info.many ? info.full : info.short;
    writersEl.hidden = false;
  }
  if (submitBtn) {
    submitBtn.disabled = false;
    submitBtn.textContent = enableWake ? "Turn on" : "Save";
  }
  modal.hidden = false;
  if (submitBtn) submitBtn.focus();
}

async function declineGrokPermModal() {
  if (grokPermModalBusy) return;
  const ctx = grokPermModalCtx;
  const modal = $("#modal-grok-perm");
  if (modal) modal.hidden = true;
  grokPermModalCtx = null;
  restoreModalFocus();
  if (!ctx || !ctx.iid) return;
  // Closing or declining writes nothing for read/send/wake, sets declined so we never ask again automatically.
  try {
    await call("SetCellGrokPerm", ctx.name, ctx.iid, ctx.meshID || "", false, false, true, false);
  } catch (_) {
    // Non-fatal; UI refresh below shows current state.
  } finally {
    loadSnap();
    loadLive();
  }
}

function wireGrokPermModal() {
  const modal = $("#modal-grok-perm");
  if (!modal || modal.dataset.wired === "1") return;
  modal.dataset.wired = "1";
  const closeBtn = $("#grok-perm-close");
  const cancelBtn = $("#grok-perm-cancel");
  const submitBtn = $("#grok-perm-submit");
  if (closeBtn) closeBtn.onclick = declineGrokPermModal;
  if (cancelBtn) cancelBtn.onclick = declineGrokPermModal;
  modal.onclick = (e) => { if (e.target === modal) declineGrokPermModal(); };
  if (submitBtn) {
    submitBtn.onclick = async () => {
      if (grokPermModalBusy || !grokPermModalCtx) return;
      const ctx = grokPermModalCtx;
      const allowRead = !!($("#grok-perm-read") && $("#grok-perm-read").checked);
      const allowSend = !!($("#grok-perm-send") && $("#grok-perm-send").checked);
      grokPermModalBusy = true;
      submitBtn.disabled = true;
      try {
        const res = await call("SetCellGrokPerm", ctx.name, ctx.iid, ctx.meshID || "", allowRead, allowSend, false, !!ctx.enableWake);
        if (!res || !res.ok) showToast(res || { ok: false, summary: "Couldn't save Grok permissions" }, true);
      } catch (err) {
        showToast({ ok: false, action: "grok-perm-save", status: "error", summary: "Couldn't save Grok permissions", error: String((err && err.message) || err) }, true);
      } finally {
        grokPermModalBusy = false;
        submitBtn.disabled = false;
        modal.hidden = true;
        grokPermModalCtx = null;
        restoreModalFocus();
        loadSnap();
        loadLive();
      }
    };
  }
}
wireGrokPermModal();

const WAKE_ASK_TEXTS = {
  toggleLabel: "New messages start this chat by themselves",
  planSentence: "New messages from other cells can start work in this chat by themselves. That uses your {program} plan or credit. You can turn this off at any time in the cell's settings.",
  readChoice: "Let {program} read mesh messages without asking you.",
  sendChoice: "Let {program} answer and send mesh messages without asking you. Anyone who can write to this chat can then get it to read files of your account and send back what's in them, even while nobody is here.",
  nothingElse: "Nothing else changes.",
  existingPromptLine: "New messages can start this chat by themselves.",
  existingTurnOnBtn: "Turn on",
  existingNoThanksBtn: "No thanks",
};

// Reusable per-program wake consent table for "+ Add a chat", "+ New cell", and existing-cell "Turn on".
// OpenCode is active first; Grok, Codex, and Cursor plug into this exact same component.
// Defaults stay unticked until verified on this OS and reviewed.
const WAKE_ASK_PROGRAMS = {
  opencode: {
    key: "opencode",
    label: "OpenCode",
    active: true,
    reviewed: false,
    defaultChecked: false,
    defaultCheckedByOS: { windows: false, linux: false, darwin: false, macos: false },
    warningInfoKey: "opencode_auto_wake_warning",
    warning: "",
  },
  grok: {
    key: "grok",
    label: "Grok",
    active: false,
    reviewed: false,
    defaultChecked: false,
    defaultCheckedByOS: { windows: false, linux: false, darwin: false, macos: false },
    warning: "Grok can read files of this account without asking you. A message from another cell can start that, even while nobody is here.",
  },
  codex: {
    key: "codex",
    label: "Codex",
    active: false,
    reviewed: false,
    defaultChecked: false,
    defaultCheckedByOS: { windows: false, linux: false, darwin: false, macos: false },
    warning: "",
  },
  cursor: {
    key: "cursor",
    label: "Cursor",
    active: false,
    reviewed: false,
    defaultChecked: false,
    defaultCheckedByOS: { windows: false, linux: false, darwin: false, macos: false },
    warning: "",
  },
};

const wakePromptDismissedLocal = new Set();
let createCellWakeWidget = null;
let addChatWakeWidgets = new Map();
let wakeAskModalState = null;

function wakeAskProgramSpec(programKey) {
  const k = String(programKey || "").toLowerCase().trim();
  if (k === "open-code") return WAKE_ASK_PROGRAMS.opencode;
  if (k === "grok-build" || k.startsWith("grok-")) return WAKE_ASK_PROGRAMS.grok;
  if (k === "codex-cli" || k === "codex-desktop" || k.startsWith("codex-")) return WAKE_ASK_PROGRAMS.codex;
  if (k === "cursor-ide" || k.startsWith("cursor-")) return WAKE_ASK_PROGRAMS.cursor;
  if (Object.prototype.hasOwnProperty.call(WAKE_ASK_PROGRAMS, k)) return WAKE_ASK_PROGRAMS[k];
  return null;
}

function wakeAskDefaultChecked(programKey, osName) {
  const spec = wakeAskProgramSpec(programKey);
  if (!spec || !spec.active || !spec.reviewed) return false;
  const osKey = String(osName || (info && info.os) || "").toLowerCase().trim();
  if (!osKey || !spec.defaultCheckedByOS || !Object.prototype.hasOwnProperty.call(spec.defaultCheckedByOS, osKey)) {
    return false;
  }
  return spec.defaultCheckedByOS[osKey] === true && spec.defaultChecked === true;
}

function createWakeAskComponent(programKey, opts = {}) {
  const spec = wakeAskProgramSpec(programKey);
  const label = opts.programLabel || (spec && spec.label) || "this program";
  const infoWarning = (spec && spec.warningInfoKey && info && typeof info[spec.warningInfoKey] === "string")
    ? info[spec.warningInfoKey]
    : "";
  const warning = (opts.warning !== undefined) ? String(opts.warning || "") : (infoWarning || (spec && spec.warning) || "");
  const initialChecked = opts.forceChecked === true
    ? true
    : (spec ? wakeAskDefaultChecked(spec.key, opts.os) : false);
  const idPrefix = opts.idPrefix || "wake-ask";
  const showToggle = opts.showToggle !== false;
  const onChange = typeof opts.onChange === "function" ? opts.onChange : null;

  const wakeInput = domEl("input", {
    type: "checkbox",
    class: "wake-ask-check",
    id: `${idPrefix}-toggle`,
    checked: initialChecked ? "checked" : null,
  });
  const readInput = domEl("input", {
    type: "checkbox",
    class: "wake-ask-read",
    id: `${idPrefix}-read`,
    checked: "checked",
  });
  // Send without asking is NEVER ticked at first and never carried over to a new chat.
  const sendInput = domEl("input", {
    type: "checkbox",
    class: "wake-ask-send",
    id: `${idPrefix}-send`,
  });

  const choicesEl = domEl("div", { class: "wake-ask-choices", hidden: !initialChecked },
    domEl("label", { class: "wake-ask-choice" },
      readInput,
      domEl("span", { text: WAKE_ASK_TEXTS.readChoice.replace("{program}", label) })
    ),
    domEl("label", { class: "wake-ask-choice wake-ask-choice-send" },
      sendInput,
      domEl("span", { text: WAKE_ASK_TEXTS.sendChoice.replace("{program}", label) })
    ),
    domEl("div", { class: "wake-ask-nothing-else muted", text: WAKE_ASK_TEXTS.nothingElse })
  );

  const planEl = domEl("div", {
    class: "wake-ask-plan muted",
    text: WAKE_ASK_TEXTS.planSentence.replace("{program}", label),
  });
  const warnEl = warning
    ? domEl("div", { class: "wake-ask-warning", text: warning })
    : null;

  function getState() {
    const enabled = showToggle ? !!wakeInput.checked : true;
    const readWithoutAsking = enabled ? !!readInput.checked : false;
    const sendWithoutAsking = enabled ? !!sendInput.checked : false;
    // Backend SetCellAutoWake is a single on/off policy without separate read/send flags,
    // so enabling waking requires explicit consent to both read and send without asking.
    const consented = enabled && readWithoutAsking && sendWithoutAsking;
    return {
      program: spec ? spec.key : String(programKey || ""),
      enabled,
      readWithoutAsking,
      sendWithoutAsking,
      consented,
    };
  }

  const syncChoices = () => {
    const on = showToggle ? !!wakeInput.checked : true;
    choicesEl.hidden = !on;
    if (!on) {
      readInput.checked = true;
      sendInput.checked = false;
    }
    if (onChange) onChange(getState());
  };
  wakeInput.addEventListener("change", syncChoices);
  readInput.addEventListener("change", () => { if (onChange) onChange(getState()); });
  sendInput.addEventListener("change", () => { if (onChange) onChange(getState()); });

  const root = domEl("div", { class: "wake-ask-box" + (opts.compact ? " is-compact" : ""), dataset: { wakeProgram: spec ? spec.key : "" } },
    showToggle
      ? domEl("label", { class: "wake-ask-toggle" },
          wakeInput,
          domEl("span", { text: WAKE_ASK_TEXTS.toggleLabel })
        )
      : null,
    planEl,
    warnEl,
    choicesEl
  );

  syncChoices();
  return { el: root, getState, wakeInput, readInput, sendInput, choicesEl };
}

function canShowExistingWakePrompt(c, ps, wp, harnessKind) {
  if (!CELL_WAKING_UI_ENABLED) return false;
  const spec = wakeAskProgramSpec(harnessKind);
  if (!spec || !spec.active) return false;
  if (!c || !c.name) return false;
  if (wp && wp.unreadable === true) return false;
  if (wp && wp.wake_prompt_dismissed === true) return false;
  const dismissKey = (c.instance_id || (ps && ps.instance_id) || c.name);
  if (wakePromptDismissedLocal.has(dismissKey)) return false;
  if ((wp && wp.auto_wake_state === "on") || (ps && ps.auto_wake === true)) return false;
  const reason = (ps && ps.auto_wake_reason) || "";
  if (reason === "global_off" || reason === "cli_unavailable" || reason === "policy_unreadable") return false;
  if (spec.key === "cursor" && ps && ps.cursor_auto_wake === false) return false;
  return true;
}

async function dismissExistingWakePrompt(cellName, meshID, instanceID) {
  const dismissKey = instanceID || cellName;
  wakePromptDismissedLocal.add(dismissKey);
  render();
  try {
    const res = await call("DismissCellWakePrompt", cellName, meshID || "", instanceID || "");
    if (!res || !res.ok) {
      wakePromptDismissedLocal.delete(dismissKey);
      showToast(res || { ok: false, status: "error", summary: "Couldn't save choice" }, true);
      render();
      return false;
    }
    loadSnap();
    return true;
  } catch (err) {
    wakePromptDismissedLocal.delete(dismissKey);
    showToast({ ok: false, action: "cell-wake-prompt-dismiss", status: "error", summary: "Couldn't save choice", error: String((err && err.message) || err) }, true);
    render();
    return false;
  }
}

function openWakeAskModal({ cellName, meshID, instanceID, programKey }) {
  if (!CELL_WAKING_UI_ENABLED) return;
  const modal = $("#modal-wake-ask");
  const body = $("#wake-ask-body");
  const errEl = $("#wake-ask-err");
  const confirmBtn = $("#wake-ask-confirm");
  const titleEl = $("#wake-ask-title");
  if (!modal || !body) return;
  rememberModalTrigger();
  const syncConfirmBtn = (choice) => {
    if (!confirmBtn) return;
    if (wakeAskModalState && wakeAskModalState.busy) return;
    confirmBtn.disabled = !(choice && choice.consented === true);
    if (choice && choice.consented === true && errEl) {
      clearModalError(errEl);
    }
  };
  const widget = createWakeAskComponent(programKey, {
    showToggle: false,
    idPrefix: "wake-ask-modal",
    onChange: syncConfirmBtn,
  });
  wakeAskModalState = { cellName, meshID: meshID || "", instanceID: instanceID || "", programKey, widget, busy: false };
  if (titleEl) titleEl.textContent = WAKE_ASK_TEXTS.existingPromptLine;
  body.replaceChildren(widget.el);
  clearModalError(errEl);
  if (confirmBtn) { confirmBtn.textContent = WAKE_ASK_TEXTS.existingTurnOnBtn; }
  syncConfirmBtn(widget.getState());
  modal.hidden = false;
  if ($("#wake-ask-cancel")) $("#wake-ask-cancel").focus();
}

function closeWakeAskModal() {
  const modal = $("#modal-wake-ask");
  if (modal) modal.hidden = true;
  wakeAskModalState = null;
  restoreModalFocus();
}

function existingWakePromptEl(c, ps, harnessKind) {
  if (!CELL_WAKING_UI_ENABLED) return null;
  const name = c.name;
  const meshID = c.mesh_id || (ps && ps.mesh_id) || "";
  const iid = c.instance_id || (ps && ps.instance_id) || "";
  const turnOnBtn = domEl("button", { class: "btn btn-xs btn-primary", type: "button", text: WAKE_ASK_TEXTS.existingTurnOnBtn });
  const noThanksBtn = domEl("button", { class: "btn btn-xs btn-ghost", type: "button", text: WAKE_ASK_TEXTS.existingNoThanksBtn });
  turnOnBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    dismissExistingWakePrompt(name, meshID, iid);
    openWakeAskModal({ cellName: name, meshID, instanceID: iid, programKey: harnessKind });
  });
  noThanksBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    dismissExistingWakePrompt(name, meshID, iid);
  });
  return domEl("div", { class: "cell-wake-prompt", dataset: { wakePromptCell: name } },
    domEl("span", { class: "cell-wake-prompt-text muted", text: WAKE_ASK_TEXTS.existingPromptLine }),
    domEl("span", { class: "cell-wake-prompt-actions" }, turnOnBtn, noThanksBtn)
  );
}

if ($("#wake-ask-close")) $("#wake-ask-close").onclick = closeWakeAskModal;
if ($("#wake-ask-cancel")) $("#wake-ask-cancel").onclick = closeWakeAskModal;
if ($("#modal-wake-ask")) $("#modal-wake-ask").onclick = (e) => { if (e.target === $("#modal-wake-ask")) closeWakeAskModal(); };
if ($("#wake-ask-confirm")) {
  $("#wake-ask-confirm").onclick = async () => {
    if (!wakeAskModalState || wakeAskModalState.busy) return;
    const st = wakeAskModalState;
    const btn = $("#wake-ask-confirm");
    const errEl = $("#wake-ask-err");
    const choice = st.widget ? st.widget.getState() : null;
    if (!choice || choice.consented !== true) {
      if (btn) btn.disabled = true;
      if (errEl) {
        errEl.textContent = "Tick both consent boxes above before turning on automatic waking.";
        errEl.hidden = false;
      }
      return;
    }
    st.busy = true;
    btn.disabled = true;
    btn.textContent = "Turning on…";
    clearModalError(errEl);
    try {
      const res = await call("SetCellAutoWake", st.cellName, st.meshID || "", "on");
      if (!res || !res.ok) {
        st.busy = false;
        btn.disabled = false;
        btn.textContent = WAKE_ASK_TEXTS.existingTurnOnBtn;
        if (errEl) {
          showModalError(errEl, res, {
            fallback: "Could not turn on automatic waking. Try again.",
            onRetry: () => { if (!btn.disabled) btn.click(); },
            onClose: closeWakeAskModal,
          });
        }
        return;
      }
      closeWakeAskModal();
      showToast(res, !!(res.output || res.error));
      loadSnap();
      loadLive();
    } catch (err) {
      st.busy = false;
      btn.disabled = false;
      btn.textContent = WAKE_ASK_TEXTS.existingTurnOnBtn;
      if (errEl) {
        showModalError(errEl, err, {
          fallback: "Could not turn on automatic waking. Try again.",
          onRetry: () => { if (!btn.disabled) btn.click(); },
          onClose: closeWakeAskModal,
        });
      }
    }
  };
}

function wakeControlsSection(local, name, iid, meshID, hk) {
  if (!CELL_WAKING_UI_ENABLED) return null;
  if (!WAKE_SUPPORTED_KINDS.has(hk)) return null;
  const ps = (live && live.proxies && live.proxies[name]) || (snap && snap.proxies && snap.proxies[name]) || null;
  const isGrok = hk === "grok";
  const grokAllowRead = !!(ps && ps.grok_allow_read);
  const grokAllowSend = !!(ps && ps.grok_allow_send);
  const grokDeclined = !!(ps && ps.grok_perm_declined);
  const grokReadBlocked = !!(ps && (ps.grok_read_blocked || ps.auto_wake_reason === "read_blocked_by_settings"));
  const uiApprovalOK = !!(ps && (ps.ui_approval_available || ps.grok_ui_approval_available));
  const grokWriters = (ps && Array.isArray(ps.grok_writers)) ? ps.grok_writers : [];
  const grokNewWriters = (ps && Array.isArray(ps.grok_new_writers)) ? ps.grok_new_writers : [];
  const wakeReason = (ps && ps.auto_wake_reason) || "";
  const wakeChecked = ps && typeof ps.auto_wake === "boolean"
    ? ps.auto_wake
    : (local && local.wake_mode === "auto");
  let wakeDisabled = false;
  let wakeNote = "";
  if (wakeReason === "global_off") {
    wakeDisabled = true;
    wakeNote = "Turned off for this program on this computer.";
  } else if (wakeReason === "stopped_by_user") {
    wakeDisabled = true;
    wakeNote = "This cell is stopped, so messages wait until you start it.";
  } else if (wakeReason === "cli_unavailable") {
    wakeDisabled = true;
    wakeNote = CURSOR_APP_ONLY_NOTICE;
  } else if (wakeReason === "policy_unreadable") {
    wakeDisabled = true;
    wakeNote = "Waking is off, because the settings file couldn't be read.";
  } else if (isGrok && grokReadBlocked) {
    wakeNote = GROK_READ_BLOCKED_TEXT;
  } else if (isGrok && ((ps && ps.grok_read_status === GROK_READ_DECLINED_TEXT) || wakeReason === "grok_read_declined" || (!grokAllowRead && grokDeclined))) {
    wakeNote = GROK_READ_DECLINED_TEXT;
  } else if (hk === "codex" && ps && ps.codex_read_status) {
    wakeNote = String(ps.codex_read_status);
  }
  const codexAPIKeyNote = (hk === "codex" && ps && ps.codex_api_key_note) ? String(ps.codex_api_key_note) : "";

  const wakeInput = domEl("input", {
    type: "checkbox",
    checked: wakeChecked && !wakeDisabled ? "checked" : null,
    disabled: wakeDisabled ? "disabled" : null,
  });
  const applyWakeState = async (nextState) => {
    wakeInput.disabled = true;
    try {
      const res = await call("SetCellAutoWake", name, meshID || "", nextState);
      showToast(res, !!(res && (res.output || res.error)));
    } catch (err) {
      showToast({ ok: false, action: "cell-wake", status: "error", summary: "Couldn't update waking", error: String((err && err.message) || err) }, true);
    } finally {
      loadSnap();
      loadLive();
    }
  };
  wakeInput.addEventListener("change", async () => {
    const nextState = wakeInput.checked ? "on" : "off";
    // First-time Grok wake enablement opens the ONE combined confirmation window.
    // Read is ticked at first; Send is NEVER ticked at first for ANY program or ANY OS.
    // Once declined/closed, never ask again automatically (user can still adjust permissions in cell settings below).
    if (isGrok && nextState === "on" && !grokDeclined && !grokAllowRead && !grokAllowSend && iid) {
      wakeInput.checked = false;
      openGrokPermModal({ name, iid, meshID: meshID || "", enableWake: true, allowRead: true, allowSend: false, writers: grokWriters });
      return;
    }
    if (nextState === "on" && hk === "opencode") {
      const tplEl = $("#addchat-wake-consent");
      const tpl = (tplEl && tplEl.dataset && tplEl.dataset.template) || "";
      const programName = (HARNESS[hk] && HARNESS[hk][2]) || "OpenCode";
      const consentLine = tpl ? tpl.replace("{program}", programName) : "";
      const ocWarn = (info && info.opencode_auto_wake_warning) || "";
      const body = [consentLine, ocWarn].filter(Boolean).join("\n\n");
      let confirmed = false;
      openConfirmModal({
        title: `Turn on waking for ${name}?`,
        body,
        confirmLabel: "Turn on",
        onConfirm: async () => {
          confirmed = true;
          await applyWakeState("on");
        },
        onCancel: () => {
          if (!confirmed) wakeInput.checked = false;
        },
      });
      return;
    }
    await applyWakeState(nextState);
  });

  const grokBlockedBtn = isGrok && grokReadBlocked && iid
    ? (() => {
        const b = domEl("button", { class: "btn btn-sm", type: "button", text: "Try again" });
        b.addEventListener("click", async () => {
          b.disabled = true;
          try {
            const res = await call("ResetGrokReadBlock", name, iid);
            if (!res || !res.ok) showToast(res || { ok: false, summary: "Couldn't reset Grok read check" }, true);
          } catch (err) {
            showToast({ ok: false, action: "grok-reset-read-block", status: "error", summary: "Couldn't reset Grok read check", error: String((err && err.message) || err) }, true);
          } finally {
            loadLive();
          }
        });
        return domEl("div", { class: "insp-brake-actions" }, b);
      })()
    : null;

  const versionNoticeBanner = (() => {
    if (!ps) return null;
    const infoMap = {
      grok: { label: "Grok", ver: ps.grok_untried_version, unreadable: !!ps.grok_version_unreadable },
      codex: { label: "Codex", ver: ps.codex_untried_version, unreadable: !!ps.codex_version_unreadable },
      opencode: { label: "OpenCode", ver: ps.opencode_untried_version, unreadable: !!ps.opencode_version_unreadable },
    };
    const vi = infoMap[hk];
    if (!vi) return null;
    const verStr = String(vi.ver || "").trim();
    if (vi.unreadable || verStr.toLowerCase() === "unknown") {
      // Unreadable version: exact verbatim text, NO button.
      return domEl("div", { class: "insp-brake-banner insp-version-unreadable" },
        domEl("div", {
          class: "insp-brake-text",
          text: `a4sx couldn't find out which version of ${vi.label} this is, so new messages wait and don't start this chat.`,
        })
      );
    }
    if (!verStr) return null;
    const allowBtn = iid
      ? (() => {
          const b = domEl("button", { class: "btn btn-sm", type: "button", text: WAKE_UNTRIED_START_ANYWAY });
          b.addEventListener("click", async () => {
            b.disabled = true;
            try {
              const res = await call("AllowUntriedWakeVersion", name, iid, verStr);
              if (!res || !res.ok) showToast(res || { ok: false, summary: "Couldn't save version permission" }, true);
            } catch (err) {
              showToast({ ok: false, action: "wake-allow-untried-version", status: "error", summary: "Couldn't save version permission", error: String((err && err.message) || err) }, true);
            } finally {
              loadSnap();
              loadLive();
            }
          });
          return b;
        })()
      : null;
    return domEl("div", { class: "insp-brake-banner insp-version-untried" },
      domEl("div", {
        class: "insp-brake-text",
        text: `${vi.label} ${verStr} hasn't been tried with a4sx yet, so new messages wait and don't start this chat. In an untried version, a message from another cell might be able to do more than read and answer.`,
      }),
      allowBtn ? domEl("div", { class: "insp-brake-actions" }, allowBtn) : null
    );
  })();

  const openCodeLedgerBanner = (hk === "opencode" && ps && ps.opencode_ledger_failed)
    ? domEl("div", { class: "insp-brake-banner insp-opencode-ledger-failed" },
        domEl("div", { class: "insp-brake-text", text: ps.opencode_ledger_failed_text || OPENCODE_LEDGER_FAILED_TEXT })
      )
    : null;

  const groupGrewLine = (isGrok && grokAllowSend && grokNewWriters.length > 0)
    ? domEl("div", {
        class: "insp-wake-note",
        text: `\u00ab${grokNewWriters.join(", ")}\u00bb can now write to \u00ab${name}\u00bb too. This chat answers without asking you.`,
      })
    : null;

  const pendingSendBanner = (() => {
    if (!ps) return null;
    const isDraftProg = isGrok || hk === "opencode" || hk === "codex";
    const items = Array.isArray(ps.pending_sends) && ps.pending_sends.length > 0
      ? ps.pending_sends
      : (ps.pending_send_approval ? [{
          draft_id: ps.pending_send_draft_id || "",
          sha256: ps.pending_send_sha256 || "",
          ...(CELL_WAKING_UI_ENABLED ? { waking_msg_id: ps.pending_send_msg_id || "" } : {}),
          peer: ps.pending_send_peer || "",
          program: ps.pending_send_program || hk || "",
          draft: ps.pending_send_draft || "",
          draft_visible: ps.pending_send_draft_visible,
          has_hidden: ps.pending_send_has_hidden,
          truncated: !!ps.pending_send_draft_truncated,
          state: ps.pending_send_state || "pending",
        }] : []);
    const isFull = !!ps.pending_sends_full;
    if (!isDraftProg && items.length === 0 && !isFull) return null;
    if (items.length === 0 && !isFull) return null;

    const fullBanner = isFull
      ? domEl("div", { class: "insp-brake-banner insp-pending-full" },
          domEl("div", { class: "insp-brake-text", text: ps.pending_sends_full_text || PENDING_SENDS_FULL_TEXT })
        )
      : null;

    const cards = items.map((item) => {
      const draftID = String(item.draft_id || "");
      const draftSHA = String(item.sha256 || "");
      const peer = String(item.peer || "");
      const rawDraft = String(item.draft || "");
      const pendState = String(item.state || "pending");
      const vis = (typeof item.draft_visible === "string" && rawDraft)
        ? { text: item.draft_visible, hasHidden: !!item.has_hidden }
        : escapeVisibleDraft(rawDraft);
      const hasDraft = rawDraft.length > 0;
      const isTruncated = !!item.truncated;
      const failed = pendState === "failed";

      const openChatBtn = focusSupported
        ? domEl("button", { class: "btn btn-sm", type: "button", text: GROK_PENDING_SEND_OPEN })
        : null;
      if (openChatBtn) {
        openChatBtn.addEventListener("click", () => {
          const c = cellIndex.get(name) || local;
          const sessPid = (c && c.session_pid) || 0;
          const sessHarness = (c && (c.session_harness || (c.harness_kind && c.harness_kind !== "unknown" ? c.harness_kind : ""))) || hk || "";
          const sessFolder = (c && c.cwd) || "";
          focusSession(sessPid, name, sessHarness, sessFolder);
        });
      }

      const discardBtn = draftID
        ? (() => {
            const b = domEl("button", { class: "btn btn-sm", type: "button", text: PENDING_SEND_DISCARD });
            b.addEventListener("click", () => {
              openConfirmModal({
                title: PENDING_SEND_DISCARD,
                body: PENDING_SEND_DISCARD_CONFIRM,
                confirmLabel: PENDING_SEND_DISCARD,
                onConfirm: async () => {
                  try {
                    const res = await call("DiscardWakeDraft", name, iid || "", draftID);
                    if (!res || !res.ok) showToast(res || { ok: false, summary: "Couldn't discard answer" }, true);
                  } catch (err) {
                    showToast({ ok: false, action: "wake-discard-draft", status: "error", summary: "Couldn't discard answer", error: String((err && err.message) || err) }, true);
                  } finally {
                    loadLive();
                  }
                },
              });
            });
            return b;
          })()
        : null;

      const viewConvBtn = (peer && convIsOwnCell(peer))
        ? (() => {
            const b = domEl("button", { class: "btn btn-sm", type: "button", text: "View conversation" });
            b.addEventListener("click", () => openConversationModal(name, peer));
            return b;
          })()
        : null;

      // Without draft: NO "Send" button!
      if (!hasDraft) {
        return domEl("div", { class: "insp-brake-banner insp-pending-send" },
          domEl("div", { class: "insp-brake-text", text: GROK_PENDING_SEND_TITLE }),
          domEl("div", { class: "insp-wake-note", text: `\u00ab${name}\u00bb wanted to answer \u00ab${peer}\u00bb, but sending isn't allowed. Open the chat to answer.` }),
          domEl("div", { class: "insp-brake-actions" }, discardBtn, viewConvBtn, openChatBtn)
        );
      }

      const headerText = `\u00ab${name}\u00bb wants to answer \u00ab${peer}\u00bb:`;
      const draftBlock = domEl("div", { class: "insp-pending-draft-wrap" },
        domEl("pre", { class: "insp-pending-draft", text: vis.text }),
        vis.hasHidden ? domEl("div", { class: "insp-wake-note", text: GROK_PENDING_SEND_HIDDEN_NOTE }) : null
      );

      // Copy works without uiToken, and the draft stays until sent or discarded.
      const copyBtn = domEl("button", { class: "btn btn-sm", type: "button", text: GROK_PENDING_SEND_COPY });
      copyBtn.addEventListener("click", async () => {
        try { await navigator.clipboard.writeText(rawDraft); showToast({ ok: true, summary: "Copied" }); } catch (_) {}
      });

      // CLI-started proxy (no app-only uiToken): draft + "Copy" + "Discard" + "Open chat", NO approve button!
      if (!uiApprovalOK) {
        return domEl("div", { class: "insp-brake-banner insp-pending-send" },
          domEl("div", { class: "insp-brake-text", text: GROK_PENDING_SEND_TITLE }),
          domEl("div", { class: "insp-wake-note", text: headerText }),
          draftBlock,
          domEl("div", { class: "insp-wake-note", text: GROK_PENDING_SEND_CLI_NOTE }),
          domEl("div", { class: "insp-wake-note", text: GROK_PENDING_SEND_NO_TOKEN_NOTE }),
          domEl("div", { class: "insp-brake-actions" }, discardBtn, copyBtn, viewConvBtn, openChatBtn)
        );
      }

      // Truncated draft: proxy always refuses sending partial text.
      // Show Copy, Discard, and Open chat ONLY (no Send or Always send button).
      if (isTruncated) {
        return domEl("div", { class: "insp-brake-banner insp-pending-send" },
          domEl("div", { class: "insp-brake-text", text: GROK_PENDING_SEND_TITLE }),
          domEl("div", { class: "insp-wake-note", text: headerText }),
          draftBlock,
          domEl("div", { class: "insp-wake-note", text: GROK_PENDING_SEND_CLI_NOTE }),
          domEl("div", { class: "insp-brake-actions" }, discardBtn, copyBtn, viewConvBtn, openChatBtn)
        );
      }

      const sendBtn = domEl("button", {
        class: "btn btn-primary btn-sm",
        type: "button",
        text: failed ? GROK_PENDING_SEND_RETRY : GROK_PENDING_SEND_APPROVE,
      });
      const alwaysBtn = isGrok
        ? domEl("button", { class: "btn btn-sm", type: "button", text: GROK_PENDING_SEND_ALWAYS })
        : null;

      sendBtn.addEventListener("click", async () => {
        sendBtn.disabled = true;
        if (alwaysBtn) alwaysBtn.disabled = true;
        if (discardBtn) discardBtn.disabled = true;
        try {
          // Send ONLY {draft_id, sha256}; proxy sends its own exact stored bytes.
          const res = await call("ApproveGrokSend", name, iid || "", draftID, draftSHA);
          if (!res || !res.ok) showToast({ ok: false, summary: GROK_PENDING_SEND_FAILED_NOTE, error: (res && res.error) || "" }, true);
        } catch (err) {
          showToast({ ok: false, action: "grok-approve-send", status: "error", summary: GROK_PENDING_SEND_FAILED_NOTE, error: String((err && err.message) || err) }, true);
        } finally {
          loadLive();
        }
      });
      if (alwaysBtn) {
        alwaysBtn.addEventListener("click", () => {
          // Must show choice 2's exact sentence and writer names before it counts!
          openGrokPermModal({ name, iid, meshID: meshID || "", enableWake: false, allowRead: true, allowSend: false, writers: grokWriters });
        });
      }

      return domEl("div", { class: "insp-brake-banner insp-pending-send" },
        domEl("div", { class: "insp-brake-text", text: GROK_PENDING_SEND_TITLE }),
        domEl("div", { class: "insp-wake-note", text: headerText }),
        draftBlock,
        domEl("div", { class: "insp-wake-note", text: failed ? GROK_PENDING_SEND_FAILED_NOTE : GROK_PENDING_SEND_EXACT_NOTE }),
        domEl("div", { class: "insp-brake-actions" }, discardBtn, copyBtn, viewConvBtn, alwaysBtn, sendBtn)
      );
    });

    return domEl("div", { class: "insp-brake-list" }, fullBanner, ...cards);
  })();

  const lastAutoSentEl = (() => {
    if (!ps || !ps.last_auto_sent || !ps.last_auto_sent.peer) return null;
    const ls = ps.last_auto_sent;
    const vis = (typeof ls.text_visible === "string" && ls.text) ? { text: ls.text_visible, hasHidden: !!ls.has_hidden } : escapeVisibleDraft(ls.text || "");
    const label = ls.ok ? `Sent to \u00ab${ls.peer}\u00bb:` : `Failed to send to \u00ab${ls.peer}\u00bb:`;
    const convBtn = convIsOwnCell(ls.peer)
      ? (() => {
          const b = domEl("button", { class: "btn btn-xs conv-inline-link", type: "button", text: "View conversation" });
          b.addEventListener("click", () => openConversationModal(name, ls.peer));
          return b;
        })()
      : null;
    return domEl("div", { class: "insp-pending-draft-wrap" },
      domEl("div", { class: "insp-pending-draft-label", text: label }),
      vis.text ? domEl("pre", { class: "insp-pending-draft", text: vis.text }) : null,
      vis.hasHidden ? domEl("div", { class: "insp-wake-note", text: GROK_PENDING_SEND_HIDDEN_NOTE }) : null,
      convBtn
    );
  })();

  const grokPermSection = isGrok && iid
    ? (() => {
        const readChk = domEl("input", { type: "checkbox", checked: grokAllowRead ? "checked" : null });
        const sendChk = domEl("input", { type: "checkbox", checked: grokAllowSend ? "checked" : null });
        const savePerms = async () => {
          readChk.disabled = true;
          sendChk.disabled = true;
          try {
            const res = await call("SetCellGrokPerm", name, iid, meshID || "", readChk.checked, sendChk.checked, false, false);
            if (!res || !res.ok) showToast(res || { ok: false, summary: "Couldn't save Grok permissions" }, true);
          } catch (err) {
            showToast({ ok: false, action: "grok-perm-save", status: "error", summary: "Couldn't save Grok permissions", error: String((err && err.message) || err) }, true);
          } finally {
            loadSnap();
            loadLive();
          }
        };
        readChk.addEventListener("change", savePerms);
        sendChk.addEventListener("change", savePerms);
        return domEl("div", { class: "insp-grok-perms" },
          domEl("label", { class: "insp-wake-toggle" },
            readChk,
            domEl("span", { text: "Let Grok read mesh messages without asking you." })
          ),
          domEl("label", { class: "insp-wake-toggle" },
            sendChk,
            domEl("span", { text: GROK_ALLOW_SEND_TEXT })
          ),
          renderGrokWritersEl(grokWriters, "insp-wake-note"),
          groupGrewLine
        );
      })()
    : null;

  const brake = (ps && ps.wake_brake) || null;
  const brakeChecked = !(brake && brake.enabled === false);
  const brakeInput = domEl("input", {
    type: "checkbox",
    checked: brakeChecked ? "checked" : null,
  });
  brakeInput.addEventListener("change", async () => {
    const nextState = brakeInput.checked ? "on" : "off";
    brakeInput.disabled = true;
    try {
      const res = await call("SetCellSlowDownReplies", name, meshID || "", nextState);
      showToast(res, !!(res && (res.output || res.error)));
    } catch (err) {
      showToast({ ok: false, action: "cell-slow-down-replies", status: "error", summary: "Couldn't update slow down endless replies", error: String((err && err.message) || err) }, true);
    } finally {
      loadSnap();
      loadLive();
    }
  });

  const slowedPeers = brake && brake.state === "slowed" && Array.isArray(brake.slowed_peers)
    ? brake.slowed_peers
    : [];
  const brakeList = slowedPeers.length
    ? domEl("div", { class: "insp-brake-list" },
        ...slowedPeers.map((sp) => {
          const peerName = String((sp && sp.peer) || "");
          const line = (sp && sp.reason) || `This chat and \u00ab${peerName}\u00bb keep answering each other. Messages from \u00ab${peerName}\u00bb now arrive every 10 minutes.`;
          const deliverBtn = domEl("button", { class: "btn btn-sm", type: "button", text: "Deliver now" });
          deliverBtn.addEventListener("click", async () => {
            deliverBtn.disabled = true;
            try {
              const res = await call("DeliverWakeNow", name, iid || "", peerName);
              if (!res || !res.ok) showToast(res || { ok: false, summary: "Couldn't deliver now" }, true);
            } catch (err) {
              showToast({ ok: false, action: "wake-deliver-now", status: "error", summary: "Couldn't deliver now", error: String((err && err.message) || err) }, true);
            } finally {
              loadLive();
              setTimeout(() => { deliverBtn.disabled = false; }, 1200);
            }
          });
          return domEl("div", { class: "insp-brake-banner" },
            domEl("div", { class: "insp-brake-text", text: line }),
            domEl("div", { class: "insp-brake-actions" }, deliverBtn)
          );
        })
      )
    : null;

  return domEl("div", { class: "insp-section" },
    domEl("div", { class: "insp-sec-title", text: "Waking" }),
    domEl("div", { class: "insp-wake-list" },
      domEl("label", { class: "insp-wake-toggle" + (wakeDisabled ? " is-disabled" : "") },
        wakeInput,
        domEl("span", { text: "New messages start work in this chat" })
      ),
      wakeNote ? domEl("div", { class: "insp-wake-note", text: wakeNote }) : null,
      codexAPIKeyNote ? domEl("div", { class: "insp-wake-note", text: codexAPIKeyNote }) : null,
      grokBlockedBtn,
      versionNoticeBanner,
      openCodeLedgerBanner,
      domEl("label", { class: "insp-wake-toggle" },
        brakeInput,
        domEl("span", { text: "Slow down endless replies" })
      )
    ),
    grokPermSection,
    lastAutoSentEl,
    pendingSendBanner,
    brakeList
  );
}

function confirmCellAutostartAction(cellName, meshID, turnOn) {
  if (!cellName || !(info && info.cell_autostart_enabled === true)) return;
  openConfirmModal({
    title: turnOn ? `Turn on restart recovery for ${cellName}?` : `Turn off restart recovery for ${cellName}?`,
    body: turnOn
      ? `a4sx will try to restore ${cellName} automatically after a restart when supported by its harness.`
      : `a4sx will stop restoring ${cellName} automatically after a restart. You can turn it back on later.`,
    confirmLabel: turnOn ? "Turn on" : "Turn off",
    onConfirm: async () => {
      const res = await call("SetCellAutostart", cellName, meshID || "", !!turnOn);
      showToast(res, !!(res.output || res.error));
      if (mayHaveChanged(res)) {
        loadSnap();
      }
    },
  });
}

$("#login-cancel").onclick = cancelLogin;

document.addEventListener("click", (e) => {
  const signInBtn = e.target.closest("button[data-signin]");
  if (signInBtn && !signInBtn.disabled) { beginLogin(); return; }

  const acctBtn = e.target.closest("button[data-acct]");
  if (acctBtn && !acctBtn.disabled) {
    const act = acctBtn.dataset.acct;
    if (act === "logout") {
      openConfirmModal({
        title: "Sign out of a4sx?",
        body: "Sign out of your a4sx account on this computer?",
        confirmLabel: "Sign out",
        onConfirm: runLogout,
      });
    } else if (act === "logout-all") {
      openConfirmModal({
        title: "Sign out and remove saved credentials?",
        body: "This deletes the saved sign-in, API key or router token, and old config copies on this computer, and asks the server to end your sign-in. If the server doesn't confirm that, you'll see it here. Mesh keys are kept.",
        confirmLabel: "Sign out & remove keys",
        onConfirm: runLogoutAll,
      });
    } else if (act === "cancel-login") cancelLogin();
    return;
  }

  const ctxBtn = e.target.closest("button[data-ctx-kind]");
  if (ctxBtn) {
    e.stopPropagation();
    const r = ctxBtn.getBoundingClientRect();
    const kind = ctxBtn.dataset.ctxKind, id = ctxBtn.dataset.ctxId;
    const at = cellRefOf(ctxBtn);
    if (kind === "cell") openCtxMenu(`Cell · ${id}`, cellMenuItems(id, at.meshID, null, at.instanceID), r.right, r.bottom + 4);
    else if (kind === "session") { const s = sessionIndex.get(id); if (s) openCtxMenu(`Session · ${displaySessionTitle(s)}`, sessionMenuItems(s), r.right, r.bottom + 4); }
    else if (kind === "peer") { const p = peerCellAt(id, at.meshID || meshSel, at.instanceID); if (p) openCtxMenu(`Peer · ${p.name}`, peerMenuItems(p), r.right, r.bottom + 4); }
    else if (kind === "mesh") { const items = meshMenuItems(id); if (items) openCtxMenu(`Mesh · ${meshNameById(id)}`, items, r.right, r.bottom + 4); }
    return;
  }

  if (!$("#ctx-menu").hidden && !e.target.closest("#ctx-menu") && !e.target.closest(".cs-submenu")) closeCtxMenu();
  if (!$("#account-popover").hidden && !e.target.closest("#account-popover") && !e.target.closest("#account-pill")) closeAccountPopover();
  if (!$("#matrix-popover").hidden && !e.target.closest("#matrix-popover") && !e.target.closest("button.matrix-pill")) closeMatrixPopover();
});

// ---- Action Output Drawer & Toast
function showActionDrawer(res, open = true) {
  lastActionResult = res;
  const meta = ACTION_META[res.action] || { title: res.action || "Action" };
  const [pillText, pillCls] = statusPillMeta(res);
  $("#drawer-title").textContent = res.cell ? `${meta.title} · ${res.cell}` : meta.title;
  const pill = $("#drawer-status");
  pill.textContent = pillText;
  pill.className = "pill " + pillCls;
  const parts = [];
  if (typeof res.took_ms === "number") parts.push(`${res.took_ms} ms`);
  if (res.exit_code) parts.push(`exit ${res.exit_code}`);
  $("#drawer-meta").textContent = parts.join(" · ");
  const lines = [];
  if (res.summary) lines.push(res.summary);
  if (res.error && res.error !== res.summary && !(res.output || "").includes(res.error)) lines.push("Error: " + res.error);
  if (res.output) { if (lines.length) lines.push(""); lines.push(res.output); }
  $("#drawer-output").textContent = lines.join("\n") || "No output.";
  const listEl = $("#drawer-bulk-list");
  if (listEl) { listEl.hidden = true; listEl.replaceChildren(); }
  if (open) {
    $("#action-drawer").hidden = false;
    $("#action-drawer").classList.remove("collapsed");
    const toggleBtn = $("#drawer-toggle-body");
    if (toggleBtn) toggleBtn.setAttribute("aria-expanded", "true");
  }
}

$("#drawer-toggle-body").onclick = () => {
  const collapsed = $("#action-drawer").classList.toggle("collapsed");
  $("#drawer-toggle-body").setAttribute("aria-expanded", collapsed ? "false" : "true");
};
$("#drawer-copy").onclick = () => copyText($("#drawer-output").textContent, "action output");
$("#drawer-close").onclick = () => { $("#action-drawer").hidden = true; };
$("#drawer-clear").onclick = () => {
  $("#drawer-output").textContent = "";
  const listEl = $("#drawer-bulk-list");
  if (listEl) { listEl.hidden = true; listEl.replaceChildren(); }
  $("#drawer-meta").textContent = "";
  $("#action-drawer").hidden = true;
};

// toasts: begin (toast_test.js runs this part)
function toastSafeText(raw) {
  if (typeof safeErrorText === "function") return safeErrorText(raw);
  if (raw === undefined || raw === null) return "";
  const s = String(raw).trim();
  return (!s || s === "null" || s === "undefined" || s === "NaN") ? "" : s;
}
function formatToastError(res) {
  const r = res && typeof res === "object" ? res : {};
  const rawSummary = toastSafeText(r.summary);
  const rawErrMsg = toastSafeText(r.error_message);
  const rawErr = toastSafeText(r.error);
  const rawDetail = toastSafeText(r.error_detail || r.error);
  const combined = [rawErrMsg, rawErr, rawSummary].filter(Boolean).join(" ");
  const cls = typeof classifyErrorReason === "function" ? classifyErrorReason(combined) : { kind: "other", message: "" };
  const isPlain = (s) => typeof isPlainErrorSentence === "function" ? isPlainErrorSentence(s) : true;
  // The app's own sentence, with the folder's name in it: said as it is, and its code adds nothing.
  if (rawSummary && (rawErr === "no_folder" || rawErr === "no_program")) return { msg: rawSummary, sub: "", detail: "", kind: "other" };
  const msg = (rawSummary && isPlain(rawSummary)) ? rawSummary
    : (rawErrMsg && isPlain(rawErrMsg)) ? rawErrMsg
    : (cls.message || "Action failed. Please try again.");
  let sub = "";
  if (rawErrMsg && rawErrMsg !== msg && isPlain(rawErrMsg)) sub = rawErrMsg;
  else if (rawErr && rawErr !== msg && isPlain(rawErr)) sub = rawErr;
  else if (cls.message && cls.message !== msg) sub = cls.message;
  const detail = (rawDetail && rawDetail !== msg && rawDetail !== sub) ? rawDetail
    : (rawErr && rawErr !== msg && rawErr !== sub ? rawErr : "");
  return { msg, sub, detail, kind: cls.kind || "other" };
}
function toastActionMeta(info, canOpenDrawer) {
  if (!info) return null;
  if (info.kind === "auth" && typeof beginLogin === "function") {
    return { label: "Sign in again", run: () => beginLogin() };
  }
  if (info.kind === "missing_cli" && typeof openSettings === "function") {
    return { label: "Open Settings", run: () => openSettings("host") };
  }
  if (!canOpenDrawer && info.detail && typeof copyText === "function") {
    return { label: "Copy details", run: () => copyText(info.detail, "error details") };
  }
  return null;
}
function hideToast() {
  if (toastTimer) { clearTimeout(toastTimer); toastTimer = null; }
  $("#toast").hidden = true;
}
// A message with stays:true stays until the person closes it (its ×, or Esc). Other messages show below it.
function showStayingToast(res, toastCls, canOpenDrawer) {
  const errInfo = (res && !res.ok) ? formatToastError(res) : null;
  const actMeta = errInfo ? toastActionMeta(errInfo, canOpenDrawer) : null;
  const actBtn = actMeta ? domEl("button", { class: "btn btn-sm", type: "button", text: actMeta.label }) : null;
  const closeBtn = domEl("button", { class: "icon-btn xs", type: "button", "aria-label": "Dismiss", text: "×" });
  const outBtn = canOpenDrawer ? domEl("button", { class: "btn btn-sm", type: "button", text: "Output" }) : null;
  const el = domEl("div", { class: "toast " + toastCls },
    domEl("div", { class: "toast-body" }, domEl("div", { class: "toast-msg", text: (errInfo ? errInfo.msg : res.summary) || "" })),
    domEl("div", { class: "toast-actions" }, actBtn, outBtn, closeBtn));
  if (actBtn) {
    actBtn.onclick = () => {
      actMeta.run();
      if (actMeta.label !== "Copy details") el.remove();
    };
  }
  if (outBtn) {
    outBtn.onclick = () => {
      switchView("home");
      showActionDrawer(res, true);
      el.remove();
    };
  }
  closeBtn.onclick = () => el.remove();
  $("#toasts-staying").appendChild(el);
}
function closeStayingToast() {
  const last = $("#toasts-staying").lastElementChild;
  if (last) last.remove();
  return !!last;
}
function showToast(res, canOpenDrawer) {
  const toastCls = res && res.warning ? "toast-warn" : statusPillMeta(res)[2];
  if (res.stays) { showStayingToast(res, toastCls, canOpenDrawer); return; }
  const el = $("#toast");
  el.className = "toast " + toastCls;
  let msg = res.summary || (res.ok ? "Done" : "Action failed");
  let sub = "";
  let actMeta = null;
  if (!res.ok) {
    const info = formatToastError(res);
    msg = info.msg;
    sub = info.sub;
    actMeta = toastActionMeta(info, canOpenDrawer);
  } else {
    sub = res.cell ? `${res.cell}${typeof res.took_ms === "number" ? " · " + res.took_ms + " ms" : ""}` : "";
  }
  $("#toast-msg").textContent = msg;
  $("#toast-sub").textContent = sub;
  $("#toast-sub").hidden = !sub;
  const actBtn = $("#toast-action");
  if (actBtn) {
    if (actMeta) {
      actBtn.textContent = actMeta.label;
      actBtn.hidden = false;
      actBtn.onclick = () => {
        actMeta.run();
        if (actMeta.label !== "Copy details") hideToast();
      };
    } else {
      actBtn.hidden = true;
      actBtn.onclick = null;
    }
  }
  $("#toast-details").hidden = !canOpenDrawer;
  el.hidden = false;
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; toastTimer = null; }, res.ok ? 5000 : 8000);
}
$("#toast-close").onclick = hideToast;
$("#toast-details").onclick = () => {
  if (lastActionResult) { switchView("home"); showActionDrawer(lastActionResult, true); }
  hideToast();
};
// toasts: end

// ---- clipboard & OS open helpers
async function copyText(text, what) {
  if (!text) return false;
  try {
    await navigator.clipboard.writeText(String(text));
    showToast({ ok: true, status: "ok", summary: `Copied ${what || "to clipboard"}` }, false);
    return true;
  } catch (_) {
    showToast({ ok: false, status: "error", summary: "Couldn't copy to clipboard" }, false);
    return false;
  }
}
async function openFolderPath(dir) {
  if (!dir) return;
  try { showToast(await call("OpenFolder", dir), false); }
  catch (err) { showToast({ ok: false, status: "error", summary: "Couldn't open folder", error: String((err && err.message) || err) }, false); }
}
async function openCellStateFolder(cellName) {
  if (!cellName) return;
  try { showToast(await call("OpenCellStateFolder", cellName), false); }
  catch (err) { showToast({ ok: false, status: "error", summary: "Couldn't open folder", error: String((err && err.message) || err) }, false); }
}
async function openHttpsURL(u) {
  const s = typeof u === "string" ? u.trim() : "";
  if (!s || /[\x00-\x1f\x7f]/.test(s)) return;
  let clean;
  try {
    const parsed = new URL(s);
    if (parsed.protocol !== "https:" || !parsed.hostname || parsed.username || parsed.password) return;
    clean = parsed.toString();
  } catch (_) { return; }
  try { showToast(await call("OpenURL", clean), false); }
  catch (err) { showToast({ ok: false, status: "error", summary: "Couldn't open link", error: String((err && err.message) || err) }, false); }
}

function setTrafficFilter(kind, name) {
  trafficFilter = name ? { kind, name } : null;
  const bar = $("#traffic-filter-bar");
  bar.hidden = !trafficFilter;
  if (trafficFilter) {
    $("#traffic-filter-label").textContent = `Filtered: ${trafficFilter.name}`;
    switchView("traffic");
  }
  traffic.layout();
}
$("#traffic-filter-clear").onclick = () => setTrafficFilter(null, null);

function showCellOnHome(name) {
  if (!name) return;
  const cells = cellsOf(snap);
  const matched = cells.find((c) => c && c.name === name)
    || cells.find((c) => c && String(c.name || "").toLowerCase() === String(name).toLowerCase());
  const resolved = matched ? matched.name : name;
  highlightCell = resolved;
  homeStatusFilter = "all";
  switchView("home");
  selectEntity({ kind: "cell", id: resolved }, true);
  render();
  let tr = document.querySelector(`#home-table tr[data-cell="${CSS.escape(resolved)}"]`);
  if (!tr && homeFilter) {
    homeFilter = "";
    const searchEl = $("#home-search");
    if (searchEl) searchEl.value = "";
    render();
    tr = document.querySelector(`#home-table tr[data-cell="${CSS.escape(resolved)}"]`);
  }
  if (tr) {
    tr.scrollIntoView({ block: "center" });
    try { tr.focus({ preventScroll: true }); } catch (_) {}
  } else {
    showToast(`${resolved} isn't listed on this computer right now. Open it in its program or check Meshes.`);
  }
  setTimeout(() => { if (highlightCell === resolved) { highlightCell = null; render(); } }, 2400);
}

function meshNameById(meshID) {
  const m = meshesOf(snap).find((x) => x.mesh_id === meshID);
  if (m && typeof m.name === "string" && m.name.trim()) return m.name.trim();
  if (meshID && typeof createdMeshNames !== "undefined") {
    const rec = createdMeshNames.get(meshID);
    if (rec && rec.name && rec.until > Date.now()) return rec.name;
  }
  return meshID;
}

// ---- Viewport-clamped keyboard-accessible context menu
let ctxMenuTrigger = null;
function closeCtxMenu(restoreFocus = false) {
  if (window.A4SXSidebarMenu && typeof window.A4SXSidebarMenu.closeSubmenu === "function") {
    window.A4SXSidebarMenu.closeSubmenu(false);
  }
  const trig = ctxMenuTrigger;
  ctxMenuTrigger = null;
  const el = $("#ctx-menu");
  el.hidden = true;
  el.replaceChildren();
  if (restoreFocus && trig && trig.isConnected && typeof trig.focus === "function") {
    try { trig.focus(); } catch (_) {}
  }
}

function openCtxMenu(title, items, x, y, triggerEl = null) {
  closeAccountPopover();
  closeMatrixPopover();
  if (window.A4SXSidebarMenu && typeof window.A4SXSidebarMenu.closeSubmenu === "function") {
    window.A4SXSidebarMenu.closeSubmenu(false);
  }
  ctxMenuTrigger = triggerEl || (document.activeElement && document.activeElement !== document.body ? document.activeElement : null);
  const el = $("#ctx-menu");
  el.replaceChildren();
  if (title) {
    const t = document.createElement("div");
    t.className = "ctx-title";
    t.textContent = title;
    el.appendChild(t);
  }
  const menuApi = window.A4SXSidebarMenu;
  for (const it of items) {
    if (!it) {
      const sep = document.createElement("div");
      sep.className = "ctx-sep";
      el.appendChild(sep);
      continue;
    }
    const b = document.createElement("button");
    b.type = "button";
    b.setAttribute("role", it.checked !== undefined ? "menuitemcheckbox" : "menuitem");
    if (it.checked !== undefined) b.setAttribute("aria-checked", it.checked ? "true" : "false");
    b.className = "ctx-item" + (it.danger ? " danger" : "") + (it.primary ? " primary" : "");
    const leftSpan = document.createElement("span");
    leftSpan.className = "ctx-item-left";
    if (it.checked !== undefined) {
      const chk = document.createElement("span");
      chk.className = "ctx-item-check";
      chk.setAttribute("aria-hidden", "true");
      chk.textContent = it.checked ? "✓" : "";
      leftSpan.appendChild(chk);
    } else if (it.icon && menuApi && typeof menuApi.svgIcon === "function") {
      const ic = menuApi.svgIcon(it.icon);
      ic.classList.add("ctx-item-icon");
      leftSpan.appendChild(ic);
    }
    leftSpan.appendChild(document.createTextNode(it.label));
    b.appendChild(leftSpan);

    if (it.hasSubmenu && typeof it.onOpenSubmenu === "function") {
      const chev = document.createElement("span");
      chev.className = "ctx-item-chev";
      chev.setAttribute("aria-hidden", "true");
      chev.textContent = "›";
      b.appendChild(chev);
      b.setAttribute("aria-haspopup", "menu");
      b.setAttribute("aria-expanded", "false");
      b.disabled = !!it.disabled;
      b._openSubmenu = (focusFirst) => it.onOpenSubmenu(b, focusFirst, false);
      b.onmouseenter = () => { if (!b.disabled) it.onOpenSubmenu(b, false, false); };
      b.onclick = (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        if (!b.disabled) it.onOpenSubmenu(b, true, false);
      };
    } else {
      const handler = it.onClick || it.onActivate;
      b.disabled = !handler || !!it.disabled;
      b.onmouseenter = () => {
        if (menuApi && typeof menuApi.closeSubmenu === "function") {
          menuApi.closeSubmenu(false);
        }
      };
      if (handler && !b.disabled) {
        b.onclick = () => {
          const trig = ctxMenuTrigger;
          deferRedraw(() => {
            closeCtxMenu();
            handler();
          }, {
            key: `ctx-item:${it.label || ""}`,
            focusAfter: () => {
              const menu = $("#ctx-menu");
              if (menu && !menu.hidden) return null;
              if (document.activeElement && document.activeElement !== document.body) return null;
              return trig && trig.isConnected ? trig : null;
            },
          });
        };
      }
    }
    el.appendChild(b);
  }
  el.hidden = false;
  const r = el.getBoundingClientRect();
  const left = Math.max(8, Math.min(x, window.innerWidth - r.width - 8));
  const top = Math.max(8, Math.min(y, window.innerHeight - r.height - 8));
  el.style.left = left + "px";
  el.style.top = top + "px";
  const first = el.querySelector(".ctx-item:not(:disabled)");
  if (first) first.focus();
}

// Fail-closed locality check: only return true when the cell is CERTAIN to be local on this host.
// The cell a row, a menu or the details are about: by its mesh and instance id. Its name alone finds one only when the
// row knows nothing else.
function localCellAt(name, meshID, instanceID) {
  const c = (meshID && cellIndex.get(meshCellKey(meshID, name))) || cellIndex.get(name);
  if (!c || (meshID && c.mesh_id && c.mesh_id !== meshID) || (instanceID && c.instance_id && c.instance_id !== instanceID)) return null;
  return c;
}
function peerCellAt(name, meshID, instanceID) {
  const all = allCellsAcrossMeshes(snap);
  return (instanceID && all.find((c) => c.instance_id === instanceID))
    || all.find((c) => c.name === name && (!meshID || c.mesh_id === meshID) && !(instanceID && c.instance_id)) || null;
}
function cellRefOf(el) {
  const d = ((el && el.closest("[data-instance-id]")) || {}).dataset || {};
  return { meshID: d.meshId || "", instanceID: d.instanceId || "" };
}

function isConfirmedLocalCell(localRec, peerRec) {
  if (!localRec) return false;
  if (peerRec && (peerRec.local === false || peerRec.remote === true)) return false;
  if (localRec.locality === "remote" || localRec.locality === "unknown") return false;
  const localHost = (snap && snap.host) ? String(snap.host).trim() : "";
  if (!localHost) return false;
  if (peerRec && peerRec.host && String(peerRec.host).toLowerCase() !== localHost.toLowerCase()) return false;
  if (peerRec && peerRec.instance_id && localRec.instance_id && peerRec.instance_id !== localRec.instance_id) return false;
  return true;
}

function notifyMenuToast(summary, tone) {
  showToast({ ok: tone !== "bad" && tone !== "warn", warning: tone === "warn", summary }, false);
}

// Re-check identity & locality right before Stop, Forget, Revoke, and saving.
function recheckActionBinding(expected, opts = {}) {
  const requireLocal = Boolean(opts.requireLocal);
  const currentHost = (snap && snap.host) ? String(snap.host).trim() : "";
  if (expected.kind === "cell") {
    const cur = localCellAt(expected.cellName, expected.meshID, expected.instanceID) || (expected.local === false ? null : cellIndex.get(expected.cellName));
    if (requireLocal) {
      if (!isConfirmedLocalCell(cur, null)) {
        notifyMenuToast("This cell is no longer confirmed on this computer. Open the menu again.", "warn");
        return false;
      }
      if (expected.host && currentHost.toLowerCase() !== expected.host.toLowerCase()) {
        notifyMenuToast("Host changed while the menu was open. Open the menu again.", "warn");
        return false;
      }
    }
    if (expected.instanceID && cur && cur.instance_id && cur.instance_id !== expected.instanceID) {
      notifyMenuToast("This cell binding changed while the menu was open. Open the menu again.", "warn");
      return false;
    }
    if (expected.meshID && cur && cur.mesh_id && cur.mesh_id !== expected.meshID) {
      notifyMenuToast("This cell moved to another mesh while the menu was open. Open the menu again.", "warn");
      return false;
    }
    return true;
  }
  if (expected.kind === "session") {
    const cur = sessionIndex.get(expected.sessionID);
    if (!cur || (expected.unattached && cur.cell)) {
      notifyMenuToast("This chat changed while the menu was open. Open the menu again.", "warn");
      return false;
    }
    if (expected.host && currentHost && currentHost.toLowerCase() !== expected.host.toLowerCase()) {
      notifyMenuToast("Host changed while the menu was open. Open the menu again.", "warn");
      return false;
    }
    return true;
  }
  return false;
}

function buildLocalBackupMenuSection(chatObj, kind, targetId, expectedBinding) {
  if (!SAVED_BACKUP_UI_ENABLED) return [];
  const menuApi = window.A4SXSidebarMenu;
  if (!menuApi || typeof menuApi.buildBackupGroup !== "function") return [];
  const hasPerChatDaily = Boolean(chatObj && chatObj._fromTree);
  const dailyOn = hasPerChatDaily
    ? Boolean(chatObj.daily_save)
    : Boolean(dailyAutoSaveState && dailyAutoSaveState.enabled);
  const saveMethod = kind === "cell" ? "SaveCell" : "SaveChat";
  const check = () => recheckActionBinding(expectedBinding, { requireLocal: kind === "cell" });
  return menuApi.buildBackupGroup(chatObj, {
    parentMenuEl: $("#ctx-menu"),
    dailySave: dailyOn,
    recheckBinding: check,
    onSaveNow: async () => {
      if (!check()) return;
      try {
        const res = await call(saveMethod, targetId);
        if (!res || !res.ok) {
          notifyMenuToast((res && res.error) || `Could not save ${kind} right now.`, "bad");
          return;
        }
        notifyMenuToast(res.message || "Saved privately on this computer.", "ok");
        if (typeof loadSavedItems === "function") loadSavedItems();
        if (typeof menuApi.refresh === "function") menuApi.refresh();
      } catch (err) {
        notifyMenuToast(safeErrorText(err && err.message ? err.message : err) || `Could not save ${kind} right now.`, "bad");
      }
    },
    onToggleDailySave: async () => {
      if (!check()) return;
      const next = !dailyOn;
      if (chatObj && chatObj.id) {
        try { await call("SidebarSetDailySave", chatObj.id, next); } catch (_) {}
      }
      await setDailyAutoSave(next);
      notifyMenuToast(next ? "Save every day turned on." : "Save every day turned off.", "ok");
      if (typeof menuApi.refresh === "function") menuApi.refresh();
    },
    onSaveAsFile: () => {
      if (!check()) return;
      openSaveSessionModal(kind, targetId, "file");
    },
  });
}

function openCellMoreSubmenu(items, triggerBtn, focusFirst, dropBelow) {
  const menuApi = window.A4SXSidebarMenu;
  if (!menuApi || typeof menuApi.openSubmenu !== "function") return;
  const nodes = [];
  for (const it of items) {
    if (!it) {
      nodes.push(domEl("div", { class: "cs-menu-sep", role: "separator" }));
      continue;
    }
    nodes.push(
      menuApi.buildMenuItem({
        label: it.label,
        icon: it.icon || "",
        danger: !!it.danger,
        disabled: !!it.disabled || (!it.onClick && !it.hasSubmenu),
        hasSubmenu: !!it.hasSubmenu,
        onActivate: it.onClick
          ? () => {
              closeCtxMenu();
              it.onClick();
            }
          : undefined,
        onOpenSubmenu: it.onOpenSubmenu,
      })
    );
  }
  menuApi.openSubmenu(triggerBtn, "More actions", "More", nodes, focusFirst, "", dropBelow, {
    parentMenuEl: $("#ctx-menu"),
  });
}

function cellMenuItems(name, meshIDOverride, peerRec, instanceID) {
  const c = localCellAt(name, meshIDOverride, instanceID || (peerRec && peerRec.instance_id));
  const isLocal = isConfirmedLocalCell(c, peerRec);
  const meshID = meshIDOverride || (c && c.mesh_id) || (peerRec && peerRec.mesh_id) || "";
  const iid = (c && c.instance_id) || (peerRec && peerRec.instance_id) || "";
  const pid = (c && c.pid) || 0;
  const sessPid = (c && c.session_pid) || 0;
  const policy = (c && c.policy_url) || "";
  const mURL = meshPageURL(meshID);
  const cellRef = iid || name;
  const back = isLocal ? cellBackOf(name, c) : null;
  const localHost = (snap && snap.host) ? String(snap.host).trim() : "";
  const liveSess = isLocal && c.sessions && c.sessions.find((r) => r.session_id);
  const expectedBinding = {
    kind: "cell",
    host: localHost,
    meshID,
    instanceID: iid,
    local: isLocal,
    cellName: name,
    sessionID: (liveSess && liveSess.session_id) || "",
  };

  const menuApi = window.A4SXSidebarMenu;
  const matchedChat =
    isLocal && menuApi && typeof menuApi.findChatByBinding === "function"
      ? menuApi.findChatByBinding(expectedBinding)
      : null;

  let backupEntries = [];
  if (isLocal) {
    const chatObj = matchedChat
      ? { ...matchedChat, _fromTree: true }
      : {
          id: `cell:${meshID}/${name}`,
          title: name,
          is_cell: true,
          local_confirmed: true,
          host: localHost,
          cell_name: name,
          mesh_id: meshID,
          instance_id: iid,
          program: (c && c.harness_label) || "",
          daily_save: Boolean(dailyAutoSaveState && dailyAutoSaveState.enabled),
        };
    backupEntries = buildLocalBackupMenuSection(chatObj, "cell", name, expectedBinding);
  }

  const moreItems = [
    ...(isLocal && focusSupported && cellWindowMayBe(back, c)
      ? [{ label: "Bring window to front", onClick: () => focusSession(sessPid, name, c.session_harness || (c.harness_kind !== "unknown" ? c.harness_kind : ""), c.cwd || "") }]
      : []),
    ...(back && back.open ? [{ label: "Open", onClick: () => runCellAction("open", name, { meshID, instanceID: iid }) }] : back && back.connect ? [{ label: "Connect again", onClick: () => runCellAction("attach", name, { meshID, instanceID: iid }) }]
      : cellBackText(back, c) ? [{ label: "How to open", onClick: () => selectEntity({ kind: "cell", id: name, meshID }, true) }] : []),
    ...(isLocal ? [{ label: "Rename cell…", onClick: () => openRenameCellModal(name, meshID) }] : []),
    ...(isLocal && cellsLifecycleEnabled() ? [{ label: "Move to mesh…", onClick: () => openMoveCellModal([{ name, mesh_id: meshID }]) }] : []),
    ...(isLocal && cellsLifecycleEnabled() && !c.running ? [{ label: "Detach from this computer…", onClick: () => confirmDetachCellAction(name, meshID) }] : []),
    ...(isLocal ? [{ label: "View conversation…", onClick: () => openConversationModal(name) }] : []),
    null,
    ...(policy ? [{ label: "Open policy page ↗", onClick: () => openHttpsURL(policy) }] : []),
    ...(mURL ? [{ label: "Open mesh on website ↗", onClick: () => openHttpsURL(mURL) }] : []),
    ...(isLocal ? [{ label: "Open log folder", onClick: () => openCellStateFolder(name) }] : []),
    ...(isLocal && c.cwd ? [{ label: "Open folder", onClick: () => openFolderPath(c.cwd) }] : []),
    null,
    ...(name ? [{ label: "Copy cell name", onClick: () => copyText(name, "cell name") }] : []),
    ...(iid ? [{ label: "Copy instance ID", onClick: () => copyText(iid, "instance ID") }] : []),
    ...(isLocal && pid ? [{ label: "Copy process ID", onClick: () => copyText(String(pid), "process ID") }] : []),
  ].filter((it, idx, arr) => it !== null || (idx > 0 && idx < arr.length - 1 && arr[idx - 1] !== null));

  const isPending = Boolean(meshID && peerRec && String(peerRec.status || peerRec.state || "").toLowerCase() === "pending");

  return [
    {
      label: "Inspect in side panel",
      icon: "open",
      primary: true,
      onClick: () => selectEntity({ kind: isLocal ? "cell" : "peer", id: name, meshID }, true),
    },
    {
      label: "Messages",
      icon: "chat",
      onClick: () => (isLocal ? openConversationModal(name) : selectEntity({ kind: "peer", id: name, meshID }, true)),
    },
    ...(isLocal
      ? [
          {
            label: "Show on This computer",
            icon: "folder",
            onClick: () => {
              showCellOnHome(name);
              if (menuApi && typeof menuApi.revealLocalChat === "function") {
                menuApi.revealLocalChat(expectedBinding);
              }
            },
          },
        ]
      : []),
    null,
    { label: "Filter traffic", icon: "pulse", onClick: () => setTrafficFilter(isLocal ? "cell" : "peer", name) },
    {
      label: "Edit traffic rules",
      icon: "edit",
      onClick: meshID
        ? () => {
            meshSel = meshID;
            switchView("mesh");
            switchMeshSubTab("rules");
            $("#rule-from").value = name;
            $("#matrix-search").value = name;
            matrixFilter = name;
            renderMesh();
          }
        : null,
    },
    ...(backupEntries.length ? [null, ...backupEntries] : []),
    null,
    ...(isLocal && hasMacReducedIsolationConsentFor(meshID, name)
      ? [
          {
            label: "Don't allow reduced isolation",
            icon: "stop",
            onClick: () => revokeMacReducedIsolationFor(meshID, name),
          },
        ]
      : []),
    {
      label: "Diagnose cell",
      icon: "alert",
      onClick: isLocal ? () => runCellAction("diagnose", name) : null,
    },
    {
      label: "More",
      icon: "dots",
      hasSubmenu: true,
      onOpenSubmenu: (btn, focus, dropBelow) => openCellMoreSubmenu(moreItems, btn, focus, dropBelow),
    },
    null,
    ...(isPending
      ? [
          { label: "Approve cell", onClick: () => approveMeshCellAction(meshID, cellRef, name) },
          { label: "Deny cell…", danger: true, onClick: () => confirmDenyCellAction(meshID, cellRef, name) },
        ]
      : []),
    ...(isLocal
      ? [
          {
            label: "Stop cell…",
            icon: "stop",
            danger: true,
            onClick: c.canStop
              ? () => {
                  if (recheckActionBinding(expectedBinding, { requireLocal: true })) confirmStopCellAction(name, { meshID, instanceID: iid });
                }
              : null,
          },
        ]
      : [{ label: "Start or attach", icon: "start", onClick: null }]),
    {
      label: "Forget cell…",
      icon: "box",
      danger: true,
      onClick: isLocal
        ? () => {
            if (recheckActionBinding(expectedBinding, { requireLocal: true })) confirmForgetCellAction(name, meshID);
          }
        : null,
    },
    {
      label: "Revoke cell…",
      icon: "trash",
      danger: true,
      onClick: meshID
        ? () => {
            if (recheckActionBinding(expectedBinding, { requireLocal: false })) confirmRevokeCellAction(meshID, cellRef, name);
          }
        : null,
    },
  ];
}

function sessionMenuItems(s) {
  const cell = s.cell || "";
  const c = cell ? cellIndex.get(cell) : null;
  const isLocalCell = isConfirmedLocalCell(c, null);
  const isUnattached = !cell;
  const canAttach = !!(s.live && !cell);
  const localHost = (snap && snap.host) ? String(snap.host).trim() : "";
  const headItems = [];
  if (isUnattached) {
    const menuApi = window.A4SXSidebarMenu;
    const expectedBinding = {
      kind: "session",
      host: localHost,
      sessionID: s.session_id || "",
      unattached: true,
    };
    const matchedChat =
      menuApi && typeof menuApi.findChatByBinding === "function"
        ? menuApi.findChatByBinding(expectedBinding)
        : null;
    const harn = (s.harness || s.entrypoint || "claude").toLowerCase();
    const sessChat = matchedChat
      ? { ...matchedChat, _fromTree: true }
      : {
          id: `chat:${harn}:${s.session_id || ""}`,
          title: displaySessionTitle(s),
          program: s.harness || s.entrypoint || "",
          harness: harn,
          host: localHost,
          local_confirmed: Boolean(localHost),
          session_id: s.session_id || "",
          folder: s.cwd || "",
          is_cell: false,
          live: !!s.live,
          daily_save: Boolean(dailyAutoSaveState && dailyAutoSaveState.enabled),
        };
    headItems.push({
      label: "Launch as cell",
      icon: "start",
      primary: true,
      hasSubmenu: true,
      onOpenSubmenu: (btn, focus, dropBelow) => {
        if (!recheckActionBinding(expectedBinding, { requireLocal: false })) return;
        if (menuApi && typeof menuApi.openProgramsSubmenu === "function") {
          menuApi.openProgramsSubmenu(sessChat, btn, false, focus, dropBelow, { parentMenuEl: $("#ctx-menu") });
        }
      },
    });
    headItems.push(null, ...buildLocalBackupMenuSection(sessChat, "chat", s.session_id || "", expectedBinding), null);
  }
  return [
    ...headItems,
    { label: "Inspect in side panel", onClick: () => selectEntity({ kind: "session", id: s.session_id }, true) },
    ...(focusSupported ? [{ label: "Bring to front", onClick: s.live ? () => focusSession(s.pid || 0, cell, s.harness || s.entrypoint || "", s.cwd || "") : null }] : []),
    { label: "Make this session a cell…", onClick: canAttach ? () => openAttachModal({ session: s }) : null },
    { label: "Copy attach prompt", onClick: canAttach ? () => copyText("Connect this session to my a4sx mesh: run `a4sx cell attach --json`, then do exactly what its `next` field says.", "attach prompt") : null },
    null,
    { label: cell ? `Diagnose cell ${cell}` : "Diagnose cell", onClick: isLocalCell ? () => runCellAction("diagnose", cell) : null },
    { label: cell ? `Stop cell ${cell}…` : "Stop cell…", danger: true, onClick: isLocalCell && c.canStop ? () => confirmStopCellAction(cell) : null },
    { label: "Show its cell", onClick: isLocalCell ? () => showCellOnHome(cell) : null },
    null,
    { label: "Open folder", onClick: s.cwd ? () => openFolderPath(s.cwd) : null },
    { label: "Copy folder path", onClick: s.cwd ? () => copyText(s.cwd, "folder path") : null },
    { label: "Copy session ID", onClick: s.session_id ? () => copyText(s.session_id, "session ID") : null },
    { label: "Copy process ID", onClick: s.pid ? () => copyText(String(s.pid), "process ID") : null },
  ];
}

function peerMenuItems(p) {
  return cellMenuItems(p.name || "", p.mesh_id || "", p);
}

function meshMenuItems(meshID) {
  const m = meshesOf(snap).find((x) => x.mesh_id === meshID);
  if (!m) return null;
  return [
    { label: "Open mesh", onClick: () => { meshSel = meshID; selectEntity({ kind: "mesh", id: meshID }); switchView("mesh"); } },
    { label: "Add cell to this mesh…", onClick: () => openCreateCellModal(meshID) },
    { label: "Traffic rules matrix", onClick: () => { meshSel = meshID; switchView("mesh"); switchMeshSubTab("rules"); } },
    { label: "Requests & approvals", onClick: () => { meshSel = meshID; switchView("mesh"); switchMeshSubTab("approvals"); } },
    { label: "Create invite", onClick: () => { meshSel = meshID; switchView("mesh"); switchMeshSubTab("invites"); } },
    { label: "Mesh settings", onClick: () => { meshSel = meshID; switchView("mesh"); switchMeshSubTab("settings"); } },
    null,
    { label: "Open on website ↗", onClick: () => openHttpsURL(meshPageURL(meshID)) },
    { label: "Copy mesh ID", onClick: () => copyText(meshID, "mesh ID") },
    { label: "Copy mesh JSON", onClick: () => copyText(JSON.stringify(m, null, 2), "mesh JSON") },
  ];
}

function openSidebarTreeRowMenu(treeRow, x, y, triggerEl = null) {
  if (!treeRow || !treeRow.dataset) return false;
  const kind = treeRow.dataset.selectKind || treeRow.dataset.ctxKind || "";
  const id = treeRow.dataset.selectId || treeRow.dataset.ctxId || "";
  if (!kind || !id) return false;
  const meshID = treeRow.dataset.meshId || "";
  if (kind === "mesh") {
    const items = meshMenuItems(id);
    if (items) { openCtxMenu(`Mesh · ${meshNameById(id)}`, items, x, y, triggerEl); return true; }
  } else if (kind === "cell") {
    openCtxMenu(`Cell · ${id}`, cellMenuItems(id, meshID, null, treeRow.dataset.instanceId), x, y, triggerEl);
    return true;
  } else if (kind === "peer") {
    const p = peerCellAt(id, meshID, treeRow.dataset.instanceId) || { name: id, mesh_id: meshID };
    openCtxMenu(`Peer · ${p.name}`, peerMenuItems(p), x, y, triggerEl);
    return true;
  } else if (kind === "session") {
    const s = sessionIndex.get(id);
    if (s) { openCtxMenu(`Session · ${displaySessionTitle(s)}`, sessionMenuItems(s), x, y, triggerEl); return true; }
  }
  return false;
}

function openSidebarScopeMenu(scopeBtn, x, y, triggerEl = null) {
  if (!scopeBtn || !scopeBtn.dataset) return false;
  const mid = scopeBtn.dataset.scopeMesh;
  if (!mid || mid === "__local__") return false;
  const items = meshMenuItems(mid);
  if (!items) return false;
  const m = meshesOf(snap).find((item) => item.mesh_id === mid);
  const labelEl = scopeBtn.querySelector(".sidebar-scope-label");
  const title = m ? meshDisplayName(m) : ((labelEl && labelEl.textContent) || mid);
  openCtxMenu(`Mesh · ${title}`, items, x, y, triggerEl);
  return true;
}

document.addEventListener("contextmenu", (e) => {
  const targetEl = e.target && typeof e.target.closest === "function"
    ? e.target
    : (e.target && e.target.parentElement ? e.target.parentElement : null);
  const scopeBtn = targetEl && targetEl.closest("#sidebar-scopes [data-scope-mesh]");
  if (scopeBtn) {
    e.preventDefault();
    openSidebarScopeMenu(scopeBtn, e.clientX, e.clientY, scopeBtn);
    return;
  }
  const treeRow = targetEl && targetEl.closest("#sidebar-tree [data-select-kind]");
  if (treeRow) {
    e.preventDefault();
    openSidebarTreeRowMenu(treeRow, e.clientX, e.clientY, treeRow);
    return;
  }
  const cellTr = targetEl && targetEl.closest("#home-table tr[data-cell]");
  if (cellTr) { e.preventDefault(); openCtxMenu(`Cell · ${cellTr.dataset.cell}`, cellMenuItems(cellTr.dataset.cell, cellTr.dataset.meshId, null, cellTr.dataset.instanceId), e.clientX, e.clientY); return; }

  const sessEl = targetEl && targetEl.closest("[data-session]");
  if (sessEl) {
    const s = sessionIndex.get(sessEl.dataset.session);
    if (s) { e.preventDefault(); openCtxMenu(`Session · ${displaySessionTitle(s)}`, sessionMenuItems(s), e.clientX, e.clientY); return; }
  }
  const peerTr = targetEl && targetEl.closest("#peer-table tr[data-peer]");
  if (peerTr) {
    const p = peerCellAt(peerTr.dataset.peer, peerTr.dataset.meshId, peerTr.dataset.instanceId);
    if (p) { e.preventDefault(); openCtxMenu(`Peer · ${p.name}`, peerMenuItems(p), e.clientX, e.clientY); return; }
  }
  if (targetEl === $("#traffic")) {
    const hit = traffic.hitTest(e.clientX, e.clientY);
    if (hit) {
      e.preventDefault();
      if (hit.kind === "cell") openCtxMenu(`Cell · ${hit.name}`, cellMenuItems(hit.name), e.clientX, e.clientY);
      else openCtxMenu(`Peer · ${hit.name}`, peerMenuItems({ name: hit.name }), e.clientX, e.clientY);
      return;
    }
  }
  const inEditable = targetEl && (
    targetEl.isContentEditable ||
    targetEl.closest('input, textarea, [contenteditable]:not([contenteditable="false"])')
  );
  if (!inEditable) {
    e.preventDefault();
  }
});

document.addEventListener("scroll", () => { closeCtxMenu(); closeMatrixPopover(); }, true);
window.addEventListener("resize", () => {
  closeCtxMenu();
  closeMatrixPopover();
  if (!$("#account-popover").hidden) positionAccountPopover();
});
window.addEventListener("blur", () => { closeCtxMenu(); closeAccountPopover(); closeMatrixPopover(); });

// ---- Modals (Create Mesh, Create Cell, Attach Session, Rename Cell, Confirm Action)
function populateMeshSelect(selEl, inpEl, preferredMeshID, fieldEl) {
  const meshes = meshesOf(snap);
  const has = meshes.length > 0;
  selEl.hidden = !has;
  inpEl.hidden = has;
  // Only ask which mesh when the user does not have a single known mesh.
  if (fieldEl) fieldEl.hidden = meshes.length === 1;
  if (has) {
    selEl.replaceChildren(...meshes.map((m) => domEl("option", { value: m.mesh_id, text: formatMeshOptionLabel(m, meshes) })));
    if (preferredMeshID && meshes.some((m) => m.mesh_id === preferredMeshID)) selEl.value = preferredMeshID;
    else if (meshSel && meshes.some((m) => m.mesh_id === meshSel)) selEl.value = meshSel;
    else selEl.value = meshes[0].mesh_id;
  } else {
    inpEl.value = preferredMeshID || "";
  }
  return has;
}

// 0) Join Mesh Modal (invite code/link with preview, request access, or workspace)
function setJoinCodeVisible(visible) {
  const inp = $("#jmesh-code");
  const tog = $("#jmesh-code-toggle");
  if (!inp || !tog) return;
  inp.type = visible ? "text" : "password";
  tog.textContent = visible ? "Hide" : "Show";
  tog.setAttribute("aria-label", visible ? "Hide invite code or link" : "Show invite code or link");
  tog.setAttribute("aria-pressed", visible ? "true" : "false");
}
function showInviteModalError(errEl, res, fallback, onRetry) {
  const rawErr = safeErrorText(res && (res.error_message || res.error));
  const rawSum = safeErrorText(res && res.summary);
  const rawDetail = safeErrorText(res && (res.error_detail || res.error));
  const invCls = classifyInviteErrorReason(`${rawErr} ${rawSum}`);
  if (invCls.message) {
    const actions = [];
    if (invCls.kind === "wrong_account" && typeof beginLogin === "function") {
      actions.push(makeActionBtn("Sign in again", () => {
        closeJoinMeshModal();
        beginLogin();
      }));
    }
    if (["expired", "used", "revoked", "not_found"].includes(invCls.kind)) {
      actions.push(makeActionBtn("Paste another link", () => {
        $("#jmesh-code").value = "";
        setJoinCodeVisible(false);
        clearModalError(errEl);
        $("#jmesh-code").oninput();
        $("#jmesh-code").focus();
      }));
    }
    renderInlineErrorBox(errEl, invCls.message, { detail: rawDetail !== invCls.message ? rawDetail : "", actions });
    return;
  }
  showModalError(errEl, res, { fallback, onRetry, onClose: closeJoinMeshModal });
}
// An invite can be joined once it was checked, as it stands in the field: the button then names its mesh.
function syncJoinSubmit() {
  $("#jmesh-submit").disabled = joinMeshBusy || (joinMeshMode === "invite" && (!joinMeshChecked || $("#jmesh-code").value.trim() !== joinMeshChecked));
}
function setJoinMeshMode(mode) {
  clearJoinMeshAutoPreview();
  joinMeshMode = (mode === "request" || mode === "workspace") ? mode : "invite";
  for (const b of $$("#jmesh-mode-seg .seg-btn")) {
    const on = b.dataset.jmode === joinMeshMode;
    b.classList.toggle("on", on);
    b.setAttribute("aria-pressed", on ? "true" : "false");
  }
  $("#jmesh-invite-pane").hidden = joinMeshMode !== "invite";
  $("#jmesh-request-pane").hidden = joinMeshMode !== "request";
  $("#jmesh-workspace-pane").hidden = joinMeshMode !== "workspace";
  $("#jmesh-preview-btn").hidden = joinMeshMode !== "invite";
  $("#jmesh-submit").textContent = joinMeshMode === "invite" ? "Join mesh" : (joinMeshMode === "request" ? "Send request" : "Join via workspace");
  clearModalError($("#jmesh-err"));
  $("#jmesh-code").oninput(); // checks an invite that is still there again
}
function openJoinMeshModal(mode = "invite", opts = {}) {
  rememberModalTrigger();
  setJoinMeshMode(mode);
  $("#jmesh-code").value = "";
  setJoinCodeVisible(false);
  $("#jmesh-preview-box").hidden = true;
  $("#jmesh-preview-box").replaceChildren();
  $("#jmesh-req-mesh").value = (opts && opts.meshRef) || "";
  $("#jmesh-req-msg").value = "";
  $("#jmesh-ws-mesh").value = (opts && opts.meshRef) || "";
  $("#jmesh-ws-name").value = (opts && opts.workspace) || "";
  clearModalError($("#jmesh-err"));
  $("#modal-join-mesh").hidden = false;
  (joinMeshMode === "invite" ? $("#jmesh-code") : (joinMeshMode === "request" ? $("#jmesh-req-mesh") : $("#jmesh-ws-mesh"))).focus();
}
function clearJoinMeshAutoPreview() {
  if (joinMeshAutoTimer) {
    clearTimeout(joinMeshAutoTimer);
    joinMeshAutoTimer = null;
  }
}
function closeJoinMeshModal() {
  if (joinMeshBusy) return;
  clearJoinMeshAutoPreview();
  $("#jmesh-code").value = "";
  setJoinCodeVisible(false);
  $("#jmesh-preview-box").hidden = true;
  $("#jmesh-preview-box").replaceChildren();
  $("#jmesh-submit").textContent = joinMeshMode === "invite" ? "Join mesh" : (joinMeshMode === "request" ? "Send request" : "Join via workspace");
  $("#modal-join-mesh").hidden = true;
  restoreModalFocus();
}
if ($("#jmesh-code-toggle")) {
  $("#jmesh-code-toggle").onclick = () => {
    setJoinCodeVisible($("#jmesh-code").type === "password");
    $("#jmesh-code").focus();
  };
}
$("#jmesh-mode-seg").onclick = (e) => {
  const b = e.target.closest("button[data-jmode]");
  if (!b || joinMeshBusy) return;
  setJoinMeshMode(b.dataset.jmode);
};
$("#jmesh-close").onclick = closeJoinMeshModal;
$("#jmesh-cancel").onclick = closeJoinMeshModal;
$("#modal-join-mesh").onclick = (e) => { if (e.target === $("#modal-join-mesh")) closeJoinMeshModal(); };
$("#jmesh-code").oninput = () => {
  clearJoinMeshAutoPreview();
  joinMeshChecked = "";
  syncJoinSubmit();
  $("#jmesh-preview-box").hidden = true;
  $("#jmesh-preview-box").replaceChildren();
  if (joinMeshMode === "invite") $("#jmesh-submit").textContent = "Join mesh";
  $("#jmesh-err").hidden = true;
  const val = $("#jmesh-code").value.trim();
  if (joinMeshMode === "invite" && !joinMeshBusy && /a4sx_minv_[A-Za-z0-9_-]{16,}/.test(val)) {
    joinMeshAutoTimer = setTimeout(() => {
      joinMeshAutoTimer = null;
      if (joinMeshMode === "invite" && !joinMeshBusy && !$("#modal-join-mesh").hidden && $("#jmesh-code").value.trim() === val) {
        $("#jmesh-preview-btn").click();
      }
    }, 200);
  }
};
$("#jmesh-preview-btn").onclick = async () => {
  clearJoinMeshAutoPreview();
  if (joinMeshBusy) return;
  const target = $("#jmesh-code").value.trim();
  const errEl = $("#jmesh-err");
  const pvBox = $("#jmesh-preview-box");
  if (!target) { renderInlineErrorBox(errEl, "Enter an invite code or invite link."); $("#jmesh-code").focus(); return; }
  clearModalError(errEl);
  pvBox.hidden = true;
  joinMeshBusy = true;
  const pvBtn = $("#jmesh-preview-btn");
  pvBtn.disabled = true;
  $("#jmesh-submit").disabled = true;
  pvBtn.textContent = "Checking…";
  let res;
  try {
    res = await call("PreviewMeshInvite", target);
  } catch (err) {
    res = { ok: false, status: "error", summary: "Could not check that invite right now.", error: safeErrorText((err && err.message) || err) };
  } finally {
    joinMeshBusy = false;
    pvBtn.disabled = false;
    syncJoinSubmit();
    pvBtn.textContent = "Preview invite";
  }
  if ($("#jmesh-code").value.trim() !== target) { $("#jmesh-code").oninput(); return; } // another invite by now
  if (!res || !res.ok) {
    showInviteModalError(errEl, res, "Could not check that invite right now.", () => $("#jmesh-preview-btn").click());
    return;
  }
  const d = res.data || {};
  const card = d.card || {};
  const mName = card.name || card.mesh_id || "this mesh";
  const metaParts = [];
  if (d.role) metaParts.push(`Role: ${d.role}`);
  if (d.expires_at) {
    const exp = formatInviteExpiry(d.expires_at);
    if (exp) metaParts.push(`Expires ${exp}`);
  }
  const children = [domEl("div", { class: "jmesh-preview-title", text: `Join ${quoteOf(mName)}?` })];
  if (metaParts.length) children.push(domEl("div", { class: "jmesh-preview-meta", text: metaParts.join(" · ") }));
  if (d.note) children.push(foreignLine("Note from the person who invited you:", d.note));
  pvBox.replaceChildren(...children);
  pvBox.hidden = false;
  joinMeshChecked = target;
  syncJoinSubmit();
  if (card.name) $("#jmesh-submit").textContent = `Join ${quoteOf(card.name)}`;
  else $("#jmesh-submit").textContent = "Join mesh";
};
function maybePromptAddChatAfterJoin(joinedID, joinedName) {
  if (!joinedID || typeof openAddChatModal !== "function") return;
  const hasCellInMesh = cellsOf(snap).some((c) => c && c.mesh_id === joinedID);
  if (!hasCellInMesh) openAddChatModal(joinedID, joinedName || "");
}
$("#jmesh-submit").onclick = async () => {
  if (joinMeshBusy) return;
  if (joinMeshMode === "invite" && (!joinMeshChecked || $("#jmesh-code").value.trim() !== joinMeshChecked)) return;
  const errEl = $("#jmesh-err");
  clearModalError(errEl);
  const btn = $("#jmesh-submit");
  const pvBtn = $("#jmesh-preview-btn");
  if (joinMeshMode === "invite") {
    clearJoinMeshAutoPreview();
    const target = $("#jmesh-code").value.trim();
    if (!target) { renderInlineErrorBox(errEl, "Enter an invite code or invite link."); $("#jmesh-code").focus(); return; }
    const prevLabel = btn.textContent;
    joinMeshBusy = true;
    btn.disabled = true;
    pvBtn.disabled = true;
    btn.textContent = "Joining…";
    let res;
    try {
      res = await call("JoinMeshByInvite", target);
    } catch (err) {
      res = { ok: false, status: "error", summary: "Could not join the mesh.", error: safeErrorText((err && err.message) || err) };
    } finally {
      joinMeshBusy = false;
      pvBtn.disabled = false;
      if ($("#jmesh-code").value.trim() === target) { btn.textContent = prevLabel || "Join mesh"; syncJoinSubmit(); }
      else $("#jmesh-code").oninput();
    }
    if (!res || !res.ok) {
      showInviteModalError(errEl, res, "Could not join the mesh.", () => $("#jmesh-submit").click());
      if (mayHaveChanged(res)) loadSnap();
      return;
    }
    closeJoinMeshModal();
    showToast(res, false);
    const joinedID = res.data && (res.data.mesh_id || res.data.id);
    const joinedName = (res.data && res.data.name) || "";
    if (joinedID) { meshSel = joinedID; selectEntity({ kind: "mesh", id: joinedID }); switchView("mesh"); }
    loadSnap();
    maybePromptAddChatAfterJoin(joinedID, joinedName);
    return;
  }
  if (joinMeshMode === "workspace") {
    const meshRef = $("#jmesh-ws-mesh").value.trim();
    const ws = $("#jmesh-ws-name").value.trim();
    if (!meshRef) { renderInlineErrorBox(errEl, "Enter a mesh ID or mesh name."); $("#jmesh-ws-mesh").focus(); return; }
    if (!ws) { renderInlineErrorBox(errEl, "Enter a workspace ID or name."); $("#jmesh-ws-name").focus(); return; }
    joinMeshBusy = true;
    btn.disabled = true;
    btn.textContent = "Joining…";
    let res;
    try {
      res = await call("JoinMeshByWorkspace", meshRef, ws);
    } catch (err) {
      res = { ok: false, status: "error", summary: "Could not join the mesh.", error: safeErrorText((err && err.message) || err) };
    } finally {
      joinMeshBusy = false;
      btn.disabled = false;
      btn.textContent = "Join via workspace";
    }
    if (!res || !res.ok) {
      showModalError(errEl, res, { fallback: "Could not join the mesh.", onRetry: () => $("#jmesh-submit").click(), onClose: closeJoinMeshModal });
      if (mayHaveChanged(res)) loadSnap();
      return;
    }
    closeJoinMeshModal();
    showToast(res, false);
    const joinedID = res.data && (res.data.mesh_id || res.data.id);
    const joinedName = (res.data && res.data.name) || "";
    if (joinedID) { meshSel = joinedID; selectEntity({ kind: "mesh", id: joinedID }); switchView("mesh"); }
    loadSnap();
    maybePromptAddChatAfterJoin(joinedID, joinedName);
    return;
  }
  const meshRef = $("#jmesh-req-mesh").value.trim();
  const msg = $("#jmesh-req-msg").value.trim();
  if (!meshRef) { renderInlineErrorBox(errEl, "Enter a mesh ID or mesh name."); $("#jmesh-req-mesh").focus(); return; }
  joinMeshBusy = true;
  btn.disabled = true;
  btn.textContent = "Sending…";
  let res;
  try {
    res = await call("RequestJoinMesh", meshRef, msg);
  } catch (err) {
    res = { ok: false, status: "error", summary: "Couldn't send join request.", error: safeErrorText((err && err.message) || err) };
  } finally {
    joinMeshBusy = false;
    btn.disabled = false;
    btn.textContent = "Send request";
  }
  if (!res || !res.ok) {
    showModalError(errEl, res, { fallback: "Could not send your join request.", onRetry: () => $("#jmesh-submit").click(), onClose: closeJoinMeshModal });
    if (mayHaveChanged(res)) loadSnap();
    return;
  }
  closeJoinMeshModal();
  showToast(res, false);
  loadSnap();
};

// 1) Create Mesh Modal
function openCreateMeshModal() {
  rememberModalTrigger();
  createMeshPolicy = "own";
  createMeshJoinPolicy = "invite";
  for (const b of $$("#cmesh-policy-seg .seg-btn")) {
    const on = b.dataset.val === createMeshPolicy;
    b.classList.toggle("on", on);
    b.setAttribute("aria-pressed", on ? "true" : "false");
  }
  const cmeshPolDesc = $("#cmesh-policy-desc");
  if (cmeshPolDesc) cmeshPolDesc.textContent = presetDescription(createMeshPolicy);
  for (const b of $$("#cmesh-join-policy-seg .seg-btn")) {
    const on = b.dataset.jpol === createMeshJoinPolicy;
    b.classList.toggle("on", on);
    b.setAttribute("aria-pressed", on ? "true" : "false");
  }
  $("#cmesh-name").value = "";
  $("#cmesh-desc").value = "";
  $("#cmesh-visibility").value = "private";
  $("#cmesh-protocol").value = "";
  $("#cmesh-protocol-ver").value = "";
  $("#cmesh-manifest-digest").value = "";
  $("#cmesh-manifest-ref").value = "";
  $("#cmesh-advanced").open = false;
  clearModalError($("#cmesh-err"));
  $("#modal-create-mesh").hidden = false;
  $("#cmesh-name").focus();
}
function closeCreateMeshModal() {
  if (createMeshBusy) return;
  $("#modal-create-mesh").hidden = true;
  restoreModalFocus();
}
$("#cmesh-policy-seg").onclick = (e) => {
  const b = e.target.closest("button[data-val]");
  if (!b) return;
  createMeshPolicy = b.dataset.val;
  for (const x of $$("#cmesh-policy-seg .seg-btn")) {
    const on = x.dataset.val === createMeshPolicy;
    x.classList.toggle("on", on);
    x.setAttribute("aria-pressed", on ? "true" : "false");
  }
  const cmeshPolDesc = $("#cmesh-policy-desc");
  if (cmeshPolDesc) cmeshPolDesc.textContent = presetDescription(createMeshPolicy);
};
$("#cmesh-join-policy-seg").onclick = (e) => {
  const b = e.target.closest("button[data-jpol]");
  if (!b) return;
  createMeshJoinPolicy = b.dataset.jpol;
  for (const x of $$("#cmesh-join-policy-seg .seg-btn")) {
    const on = x.dataset.jpol === createMeshJoinPolicy;
    x.classList.toggle("on", on);
    x.setAttribute("aria-pressed", on ? "true" : "false");
  }
};
$("#cmesh-close").onclick = closeCreateMeshModal;
$("#cmesh-cancel").onclick = closeCreateMeshModal;
$("#modal-create-mesh").onclick = (e) => { if (e.target === $("#modal-create-mesh")) closeCreateMeshModal(); };
const MANIFEST_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const MANIFEST_REF_BAD_CHAR_RE = /[\u0000-\u0020\u007f-\u009f\s\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0d\ufeff\uffa0\ufff0-\ufffb\u{1bca0}-\u{1bca3}\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}]/u;
function validateCreateMeshManifest(digest, ref) {
  if (digest && !MANIFEST_DIGEST_RE.test(digest)) {
    return { field: "#cmesh-manifest-digest", message: "Manifest digest must be sha256: followed by 64 lowercase hex characters." };
  }
  if (ref) {
    if (ref.startsWith("-")) {
      return { field: "#cmesh-manifest-ref", message: "Manifest reference must be an https:// URL (max 512 characters)." };
    }
    if (ref.length > 512) {
      return { field: "#cmesh-manifest-ref", message: "Manifest reference must be an https:// URL of at most 512 characters." };
    }
    if (MANIFEST_REF_BAD_CHAR_RE.test(ref)) {
      return { field: "#cmesh-manifest-ref", message: "Manifest reference can't contain spaces, control characters, or hidden characters." };
    }
    if (!ref.startsWith("https://")) {
      return { field: "#cmesh-manifest-ref", message: "Manifest reference must be an https:// URL (max 512 characters)." };
    }
    try {
      const u = new URL(ref);
      if (u.protocol !== "https:" || !u.host) {
        return { field: "#cmesh-manifest-ref", message: "Manifest reference must be an https:// URL (max 512 characters)." };
      }
    } catch {
      return { field: "#cmesh-manifest-ref", message: "Manifest reference must be an https:// URL (max 512 characters)." };
    }
  }
  return null;
}
$("#cmesh-submit").onclick = async () => {
  if (createMeshBusy) return;
  const name = $("#cmesh-name").value.trim();
  const desc = $("#cmesh-desc").value.trim();
  const vis = $("#cmesh-visibility").value || "private";
  const proto = $("#cmesh-protocol").value.trim();
  const protoVer = $("#cmesh-protocol-ver").value.trim();
  const manifestDigest = $("#cmesh-manifest-digest").value.trim();
  const manifestRef = $("#cmesh-manifest-ref").value.trim();
  const errEl = $("#cmesh-err");
  if (!name) { renderInlineErrorBox(errEl, "Enter a mesh name."); $("#cmesh-name").focus(); return; }
  const manifestErr = validateCreateMeshManifest(manifestDigest, manifestRef);
  if (manifestErr) {
    $("#cmesh-advanced").open = true;
    renderInlineErrorBox(errEl, manifestErr.message);
    $(manifestErr.field).focus();
    return;
  }
  clearModalError(errEl);
  createMeshBusy = true;
  const btn = $("#cmesh-submit");
  btn.disabled = true;
  btn.textContent = "Creating…";
  let res;
  try {
    res = (manifestDigest || manifestRef)
      ? await call("CreateMeshWithManifest", name, desc, createMeshPolicy, createMeshJoinPolicy, vis, proto, protoVer, manifestDigest, manifestRef)
      : await call("CreateMeshWithOptions", name, desc, createMeshPolicy, createMeshJoinPolicy, vis, proto, protoVer);
  } catch (err) {
    res = { ok: false, status: "error", summary: "Could not create the mesh.", error: safeErrorText((err && err.message) || err) };
  } finally {
    createMeshBusy = false;
    btn.disabled = false;
    btn.textContent = "Create mesh";
  }
  if (!res || !res.ok) {
    showModalError(errEl, res, { fallback: "Could not create the mesh.", onRetry: () => $("#cmesh-submit").click(), onClose: closeCreateMeshModal });
    if (mayHaveChanged(res)) loadSnap();
    return;
  }
  closeCreateMeshModal();
  showToast(res, false);
  const newID = res.data && (res.data.mesh_id || res.data.id);
  const createdName = (res.data && typeof res.data.name === "string" && res.data.name.trim()) || name;
  if (newID) {
    if (typeof rememberCreatedMesh === "function") rememberCreatedMesh(newID, createdName, createMeshPolicy);
    pendingCreatedMeshID = newID;
    pendingCreatedMeshUntil = Date.now() + 15000;
    meshSel = newID;
    selectEntity({ kind: "mesh", id: newID });
    switchView("mesh");
  }
  loadSnap();
};

// 2) Create Cell Modal
function signedInAppAccount() {
  return accountIdentity(snap && snap.me);
}
function browserConfirmWaitingHint() {
  const acct = signedInAppAccount();
  if (acct) {
    return `Waiting for browser confirmation… Make sure your browser is signed in as ${acct}. Click Cancel to stop waiting.`;
  }
  return "Waiting for browser confirmation… Make sure your browser is signed in with the same a4sx account as this app. Click Cancel to stop waiting.";
}
// after a timeout nobody knows whether the change went through: the page is loaded again as after a yes
function mayHaveChanged(res) {
  return !!res && (res.ok || res.status === "timeout");
}
function formatBrowserConfirmError(res, fallbackMsg) {
  const rawErr = String((res && res.error) || "");
  const rawSum = String((res && res.summary) || "");
  const combined = `${rawErr} ${rawSum}`.toLowerCase();
  const isTimeout = !!(res && res.status === "timeout");
  const isMismatch = /different account|wrong user|wrong account|account mismatch|signed in as another|other account/.test(combined);
  if (isTimeout || isMismatch) {
    const acct = signedInAppAccount();
    if (isTimeout) {
      const general = "Browser confirmation timed out. If your browser is signed in with a different a4sx account than this app, switch to the same account in your browser and try again.";
      const hint = acct ? `Browser confirmation timed out. If your browser is signed in with a different a4sx account than ${acct}, switch to ${acct} in your browser and try again.` : general;
      if (rawErr.includes(hint)) return rawErr;
      if (rawErr.includes(general)) return rawErr.replace(general, () => hint);
      return rawErr ? `${rawErr} ${hint}` : hint; // "It may have gone through anyway …" comes first
    }
    if (acct) {
      return `Browser account mismatch. Make sure your browser is signed in as ${acct} and try again.`;
    }
    return "Browser account mismatch. Make sure your browser is signed in with the same a4sx account as this app and try again.";
  }
  return rawErr || rawSum || fallbackMsg;
}
function renderCreateCellWakeAsk() {
  const wrap = $("#ccell-wake-ask");
  if (!wrap) { createCellWakeWidget = null; return; }
  if (!CELL_WAKING_UI_ENABLED) {
    createCellWakeWidget = null;
    wrap.hidden = true;
    wrap.replaceChildren();
    return;
  }
  wrap.hidden = false;
  const sel = $("#ccell-program-select");
  const prog = sel ? String(sel.value || "").trim().toLowerCase() : "";
  const widget = createWakeAskComponent(prog, {
    idPrefix: "ccell-wake",
    programLabel: prog ? undefined : "AI",
  });
  createCellWakeWidget = widget;
  wrap.replaceChildren(widget.el);
}
if ($("#ccell-program-select")) {
  $("#ccell-program-select").addEventListener("change", renderCreateCellWakeAsk);
}
function openCreateCellModal(meshID) {
  rememberModalTrigger();
  const signedIn = isSignedIn(snap && snap.me);
  const hasMeshes = signedIn && populateMeshSelect($("#ccell-mesh-select"), $("#ccell-mesh-input"), meshID, $("#ccell-mesh-field"));
  const noMeshBox = $("#ccell-no-mesh-box");
  const noMeshMsg = $("#ccell-no-mesh-msg");
  const noMeshCTA = $("#ccell-no-mesh-cta");
  const fieldsBox = $("#ccell-fields");
  const submitBtn = $("#ccell-submit");
  if (!signedIn || !hasMeshes) {
    if (fieldsBox) fieldsBox.hidden = true;
    if (submitBtn) submitBtn.hidden = true;
    if (noMeshBox) noMeshBox.hidden = false;
    if (!signedIn) {
      if (noMeshMsg) noMeshMsg.textContent = "Sign in to a4sx to create a cell.";
      if (noMeshCTA) {
        noMeshCTA.textContent = "Sign in to a4sx";
        noMeshCTA.onclick = () => { closeCreateCellModal(); beginLogin(); };
      }
    } else {
      if (noMeshMsg) noMeshMsg.textContent = "Create a mesh first so this cell has a group to join.";
      if (noMeshCTA) {
        noMeshCTA.textContent = "Create a mesh";
        noMeshCTA.onclick = () => { closeCreateCellModal(); openCreateMeshModal(); };
      }
    }
    $("#ccell-hint").textContent = "";
    $("#ccell-hint").hidden = true;
    clearModalError($("#ccell-err"));
    $("#modal-create-cell").hidden = false;
    if (noMeshCTA && typeof noMeshCTA.focus === "function") noMeshCTA.focus();
    return;
  }
  if (fieldsBox) fieldsBox.hidden = false;
  if (submitBtn) submitBtn.hidden = false;
  if (noMeshBox) noMeshBox.hidden = true;
  $("#ccell-name").value = "";
  if ($("#ccell-ttl-wrap")) $("#ccell-ttl-wrap").hidden = !cellsLifecycleEnabled();
  if ($("#ccell-ttl")) $("#ccell-ttl").value = "";
  if ($("#ccell-program-select")) $("#ccell-program-select").value = "";
  renderCreateCellWakeAsk();
  $("#ccell-hint").textContent = "";
  $("#ccell-hint").hidden = true;
  clearModalError($("#ccell-err"));
  $("#ccell-submit").disabled = false;
  $("#ccell-submit").textContent = "Add cell";
  $("#modal-create-cell").hidden = false;
  $("#ccell-name").focus();
}
function closeCreateCellModal() {
  if (createCellBusy) {
    createCellSeq++;
    createCellBusy = false;
    $("#ccell-submit").disabled = false;
    $("#ccell-submit").textContent = "Add cell";
    call("CancelPendingAction").catch(() => {});
  }
  $("#ccell-hint").textContent = "";
  $("#ccell-hint").hidden = true;
  clearModalError($("#ccell-err"));
  $("#modal-create-cell").hidden = true;
  restoreModalFocus();
}
$("#ccell-close").onclick = closeCreateCellModal;
$("#ccell-cancel").onclick = closeCreateCellModal;
$("#modal-create-cell").onclick = (e) => { if (e.target === $("#modal-create-cell")) closeCreateCellModal(); };
$("#ccell-submit").onclick = async () => {
  if (createCellBusy) return;
  const sel = $("#ccell-mesh-select"), inp = $("#ccell-mesh-input");
  const meshID = (sel.hidden ? inp.value : sel.value).trim();
  const cellName = $("#ccell-name").value.trim();
  const errEl = $("#ccell-err");
  const hintEl = $("#ccell-hint");
  if (!/^msh_[A-Za-z0-9]+$/.test(meshID)) { renderInlineErrorBox(errEl, "Select a mesh first."); (sel.hidden ? inp : sel).focus(); return; }
  if (!isNewCellName(cellName)) {
    renderInlineErrorBox(errEl, NEW_CELL_NAME_RULE);
    $("#ccell-name").focus();
    return;
  }
  let ttlMinutes = 0;
  if (cellsLifecycleEnabled() && $("#ccell-ttl") && $("#ccell-ttl").value.trim() !== "") {
    const parsedTTL = Number($("#ccell-ttl").value.trim());
    if (!Number.isInteger(parsedTTL) || parsedTTL < 5 || parsedTTL > 60) {
      renderInlineErrorBox(errEl, "Enter a code lifetime between 5 and 60 minutes.");
      $("#ccell-ttl").focus();
      return;
    }
    ttlMinutes = parsedTTL;
  }
  const preWakeChoice = (CELL_WAKING_UI_ENABLED && createCellWakeWidget) ? createCellWakeWidget.getState() : null;
  if (CELL_WAKING_UI_ENABLED && preWakeChoice && preWakeChoice.enabled === true && preWakeChoice.consented !== true) {
    renderInlineErrorBox(errEl, "Tick both consent boxes under automatic waking, or untick automatic waking to continue.");
    return;
  }
  clearModalError(errEl);
  hintEl.textContent = browserConfirmWaitingHint();
  hintEl.hidden = false;
  const seq = ++createCellSeq;
  createCellBusy = true;
  const btn = $("#ccell-submit");
  btn.disabled = true;
  btn.textContent = "Creating…";
  let res;
  try {
    res = ttlMinutes > 0
      ? await call("CreateCellWithTTL", meshID, cellName, ttlMinutes)
      : await call("CreateCell", meshID, cellName);
  } catch (err) {
    res = { ok: false, status: "error", summary: "Could not create the cell.", error: safeErrorText((err && err.message) || err) };
  }
  if (seq !== createCellSeq) return;
  createCellBusy = false;
  btn.disabled = false;
  btn.textContent = "Add cell";
  hintEl.textContent = "";
  hintEl.hidden = true;
  if (res && res.status === "cancelled") return;
  if (!res || !res.ok) {
    showModalError(errEl, res, { fallback: "Could not create the cell.", onRetry: () => $("#ccell-submit").click(), onClose: closeCreateCellModal });
    if (mayHaveChanged(res)) loadSnap();
    return;
  }
  const wakeChoice = (CELL_WAKING_UI_ENABLED && createCellWakeWidget) ? createCellWakeWidget.getState() : null;
  closeCreateCellModal();
  if (CELL_WAKING_UI_ENABLED && wakeChoice && wakeChoice.consented === true) {
    try {
      const wres = await call("SetCellAutoWake", cellName, meshID, "on");
      if (wres && !wres.ok) showToast(wres, !!(wres.output || wres.error));
    } catch (err) {
      showToast({ ok: false, action: "cell-wake", status: "error", summary: "Couldn't turn on waking", error: String((err && err.message) || err) }, true);
    }
  }
  showActionDrawer(res, false);
  showToast(res, true);
  loadSnap();
  loadLive();
  setTimeout(() => { loadSnap(); loadLive(); }, 600);
};

// 3) Attach Session to Mesh Modal
function buildAttachPrompt() {
  const sel = $("#attach-mesh-select"), inp = $("#attach-mesh-input");
  const meshID = (sel.hidden ? inp.value : sel.value).trim();
  const cellName = $("#attach-cell-name").value.trim();
  const displayID = meshID || "<meshID>";
  const meshName = (meshID && meshNameById(meshID)) || displayID;
  let cmd = `a4sx cell attach --mesh ${displayID}`;
  if (cellName) cmd += ` --as ${cellName}`;
  cmd += " --json";
  if (cellName) {
    return `Attach this session to mesh "${meshName}" (${displayID}) as "${cellName}" by running: ${cmd}`;
  }
  return `Attach this session to mesh "${meshName}" (${displayID}) by running: ${cmd}`;
}
function updateAttachPromptPreview() {
  if (!$("#attach-prompt-wrap").hidden) {
    $("#attach-prompt-preview").textContent = buildAttachPrompt();
  }
}
function formatAttachSessionResult(res) {
  if (!res || !res.ok) return { result: res, openDrawer: true };
  const data = (res.data && typeof res.data === "object") ? res.data : {};
  const pluginLoaded = typeof res.plugin_loaded === "boolean"
    ? res.plugin_loaded
    : (typeof data.plugin_loaded === "boolean" ? data.plugin_loaded : null);
  const rawInbound = res.inbound_host_state || data.inbound_host_state || "";
  const inboundState = (rawInbound === "held_by_host" || rawInbound === "refused_by_host") ? rawInbound : "";
  const cellLabel = res.cell || data.cell || "";
  const subject = cellLabel ? `Cell ${cellLabel}` : "Session";

  if (pluginLoaded === false) {
    return {
      result: {
        ...res,
        status: "not_live",
        summary: `${subject} is attached, but can't receive messages yet. Restart that session.`,
      },
      openDrawer: true,
    };
  }
  if (inboundState === "held_by_host") {
    return {
      result: {
        ...res,
        status: "held_by_host",
        summary: `${subject} is attached, but the settings of its program hold back incoming messages`,
      },
      openDrawer: true,
    };
  }
  if (inboundState === "refused_by_host") {
    return {
      result: {
        ...res,
        status: "refused_by_host",
        summary: `${subject} is attached, but the settings of its program refuse incoming messages`,
      },
      openDrawer: true,
    };
  }
  return { result: res, openDrawer: false };
}
function enterAttachFallbackMode(note) {
  attachModalFallback = true;
  $("#attach-modal-sub").textContent = note ||
    "The a4sx on this computer is too old to do this by itself. Copy this prompt and focus the session's input box — then press " + PASTE_KEYS + ", Enter.";
  $("#attach-prompt-wrap").hidden = false;
  $("#attach-modal-copy").hidden = false;
  $("#attach-modal-copy").textContent = "Copy prompt only";
  $("#attach-modal-submit").textContent = "Copy prompt & focus session";
  clearModalError($("#attach-modal-err"));
  updateAttachPromptPreview();
}
// stopAddChatRequest: Cancel while the approval is still open. Go takes the request back where a4sx checks for that, and
// the answer says what is true now.
async function stopAddChatRequest(harness, sessionID, verifyURL) {
  let r = null;
  try { r = await call("CancelAddChat", String(harness || ""), String(sessionID || ""), String(verifyURL || "")); } catch (_) {}
  if (!r) r = { ok: false, status: "error", summary: "Couldn't stop the request. Until it expires it can still be approved, and this chat is then added to the mesh." };
  showToast({ ok: !!(r.ok || r.added), status: r.status, summary: r.summary }, false);
  if (r.added) loadSnap();
}

function stopAttachApprovalPoll() {
  if (attachApproveState && attachApproveState.pollTimer) {
    clearInterval(attachApproveState.pollTimer);
    attachApproveState.pollTimer = null;
  }
  attachApproveState = null;
}
const PINNED_APPROVE_ORIGIN = "https://session-exchange.com";
function configuredApproveOrigin() {
  try {
    const base = new URL(webBaseURL());
    if (base.protocol === "https:" && !base.username && !base.password && !base.port) {
      const host = base.hostname.toLowerCase();
      if (/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*session-exchange\.com$/.test(host)) {
        return base.origin;
      }
    }
  } catch (_) {}
  return PINNED_APPROVE_ORIGIN;
}
function isTrustedApproveURL(raw) {
  const s = String(raw || "").trim();
  if (!s || /[\s\x00-\x1f\x7f\\]/.test(s)) return false;
  try {
    const u = new URL(s);
    if (u.protocol !== "https:" || u.username || u.password || u.port || u.search) return false;
    if (u.origin !== configuredApproveOrigin()) return false;
    return u.pathname === "/meshes/claim";
  } catch (_) {
    return false;
  }
}
function approveInBrowserWaitingHint() {
  const acct = signedInAppAccount();
  if (acct) {
    return `Waiting for approval in your browser… Make sure your browser is signed in as ${acct}. Click Cancel to stop waiting.`;
  }
  return "Waiting for approval in your browser… Make sure your browser is signed in with the same a4sx account as this app. Click Cancel to stop waiting.";
}
function snapshotCellIsRunning(s, cellName) {
  if (!s || !cellName) return false;
  const c = cellsOf(s).find((x) => x && x.name === cellName);
  return isLocalCellRunning(c, s);
}
function sessionMatchesTarget(r, sessionID, pid) {
  if (!r) return false;
  if (sessionID && String(r.session_id || "") === sessionID) return true;
  if (pid > 0 && Number(r.pid) === pid) return true;
  return false;
}
function detectAttachApprovalDone(s, st) {
  if (!s || !st) return null;
  const cells = cellsOf(s);
  if (st.cellName) {
    const hit = cells.find((c) => c && c.name === st.cellName && (!st.meshID || !c.mesh_id || c.mesh_id === st.meshID));
    if (hit) {
      if (!st.baselineCells.has(st.cellName)) {
        return { cell: st.cellName };
      }
      if (st.existingCell && snapshotCellIsRunning(s, st.cellName) && !st.baselineRunning.has(st.cellName)) {
        return { cell: st.cellName };
      }
    }
  }
  if (st.sessionID || st.pid > 0) {
    const sessions = Array.isArray(s.sessions) ? s.sessions : [];
    const bound = sessions.find((r) => sessionMatchesTarget(r, st.sessionID, st.pid) && r.cell);
    if (bound) {
      return { cell: String(bound.cell || st.cellName || "") };
    }
  }
  if (st.hasBaseline) {
    const asked = String(st.cellName || "").trim().toLowerCase();
    const newCell = cells.find((c) => c && c.name && !st.baselineCells.has(c.name) && (!asked || c.name.toLowerCase() === asked) && (!st.meshID || !c.mesh_id || c.mesh_id === st.meshID));
    if (newCell) {
      return { cell: String(newCell.name) };
    }
  }
  if (st.wasUnattached && Array.isArray(s.sessions)) {
    const stillUnattached = s.sessions.some((r) => r && r.live && !r.cell && sessionMatchesTarget(r, st.sessionID, st.pid));
    if (!stillUnattached) {
      return { closed: true };
    }
  }
  return null;
}
async function pollAttachApproval(seq) {
  const st = attachApproveState;
  if (!st || st.seq !== seq || st.polling) return;
  if (Date.now() > st.expiresAtMs) {
    const prevCtx = attachModalCtx;
    stopAttachApprovalPoll();
    const errEl = $("#attach-modal-err");
    showModalError(errEl, { status: "timeout" }, {
      fallback: "Browser confirmation timed out.",
      onClose: closeAttachModal,
      extraActions: [makeActionBtn("Start again", () => {
        if (prevCtx) openAttachModal(prevCtx);
        else closeAttachModal();
      })],
    });
    $("#attach-approve-hint").textContent = "The approval request expired before it was confirmed.";
    return;
  }
  st.polling = true;
  try {
    call("Refresh").catch(() => {});
    const s = await call("Snapshot");
    if (!attachApproveState || attachApproveState.seq !== seq) return;
    if (s) {
      if (!snap || s.at !== snap.at) {
        snap = s;
        render();
        loadAccounts(false);
      }
      $("#attach-approve-hint").textContent = approveInBrowserWaitingHint();
      const completed = detectAttachApprovalDone(s, st);
      if (completed && completed.closed) {
        stopAttachApprovalPoll();
        $("#attach-approve-hint").textContent = "";
        renderInlineErrorBox($("#attach-modal-err"), "This chat was closed. Nothing was added.");
      } else if (completed) {
        const cellLabel = completed.cell || st.cellName || "";
        const prevRes = st.attachResult || {};
        const finalRes = {
          ok: true,
          action: prevRes.action || "attach-session",
          cell: cellLabel,
          status: "ok",
          summary: cellLabel ? `Cell ${cellLabel} attached to mesh` : "Attached to mesh",
          plugin_loaded: prevRes.plugin_loaded,
          inbound_host_state: prevRes.inbound_host_state,
          data: prevRes.data,
        };
        stopAttachApprovalPoll();
        closeAttachModal();
        const formatted = formatAttachSessionResult(finalRes);
        showActionDrawer(formatted.result, formatted.openDrawer);
        showToast(formatted.result, true);
        loadSnap();
        loadLive();
        setTimeout(() => { loadSnap(); loadLive(); }, 600);
      }
    }
  } catch (_) {
  } finally {
    if (attachApproveState && attachApproveState.seq === seq) {
      attachApproveState.polling = false;
    }
  }
}
function enterAttachApproveMode(res, opts = {}) {
  stopAttachApprovalPoll();
  const data = (res && res.data && typeof res.data === "object") ? res.data : {};
  const verificationURL = String(data.verification_url || "").trim();
  const userCode = String(data.user_code || "").trim();
  const errEl = $("#attach-modal-err");
  if (!isTrustedApproveURL(verificationURL) || !/^[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(userCode)) {
    const sess = opts.session || (attachModalCtx && attachModalCtx.session) || null;
    const harness = String((sess && (sess.harness || sess.entrypoint)) || data.harness || "").trim();
    const sessionID = String((sess && sess.session_id) || data.session_id || "").trim();
    if (sessionID && verificationURL && typeof call === "function") {
      call("CancelAddChat", harness, sessionID, verificationURL).catch(() => {});
    }
    const rawDetail = `verification_url=${verificationURL || "(missing)"}, user_code=${userCode || "(missing)"}`;
    renderInlineErrorBox(
      errEl,
      "Couldn't start the browser approval: the a4sx CLI sent invalid details. Nothing was attached.",
      { detail: rawDetail }
    );
    return false;
  }

  const seq = ++attachModalSeq;
  const sess = opts.session || (attachModalCtx && attachModalCtx.session) || null;
  const meshID = String(opts.meshID || data.mesh_id || "").trim();
  const cellName = String(opts.cellName || (res && res.cell) || "").trim();
  const sessionID = String((sess && sess.session_id) || data.session_id || "").trim();
  const pid = Number(sess && sess.pid) || 0;
  const baselineSnap = opts.baselineSnap || snap;
  const baselineCells = new Set(cellsOf(baselineSnap).map((c) => c && c.name).filter(Boolean));
  const baselineRunning = new Set(
    cellsOf(baselineSnap)
      .map((c) => c && c.name)
      .filter((name) => name && snapshotCellIsRunning(baselineSnap, name))
  );
  const wasUnattached = !!(
    baselineSnap &&
    Array.isArray(baselineSnap.sessions) &&
    (sessionID || pid > 0) &&
    baselineSnap.sessions.some((r) => r && r.live && !r.cell && sessionMatchesTarget(r, sessionID, pid))
  );
  const expiresInSec = Number(data.expires_in);
  const expiresAtMs = (Number.isFinite(expiresInSec) && expiresInSec > 0)
    ? Date.now() + expiresInSec * 1000
    : Date.now() + 10 * 60 * 1000;

  attachApproveState = {
    seq,
    verificationURL,
    userCode,
    meshID,
    cellName,
    sessionID,
    harness: String((sess && (sess.harness || sess.entrypoint)) || ""),
    pid,
    existingCell: !!opts.existingCell,
    hasBaseline: !!baselineSnap,
    baselineCells,
    baselineRunning,
    wasUnattached,
    attachResult: res,
    expiresAtMs,
    polling: false,
    pollTimer: null,
  };

  $("#attach-modal-title").textContent = "Approve in your browser";
  $("#attach-modal-sub").textContent = "Confirm this code in your browser to finish attaching.";
  $("#attach-mesh-field").hidden = true;
  $("#attach-cell-field").hidden = true;
  $("#attach-prompt-wrap").hidden = true;
  $("#attach-modal-copy").hidden = true;
  $("#attach-modal-submit").hidden = true;
  $("#attach-modal-hint").textContent = "";
  $("#attach-modal-hint").hidden = true;

  $("#attach-approve-code").textContent = userCode;
  $("#attach-approve-hint").textContent = approveInBrowserWaitingHint();
  $("#attach-approve-wrap").hidden = false;

  if (data.browser_open_error) {
    renderInlineErrorBox(errEl, "Couldn't open your browser automatically — click Open approval page to continue.", {
      actions: [makeActionBtn("Open approval page", () => {
        if (attachApproveState && attachApproveState.verificationURL) openHttpsURL(attachApproveState.verificationURL);
      }, { primary: true })],
    });
  } else {
    clearModalError(errEl);
  }

  $("#attach-modal").hidden = false;
  $("#attach-approve-open").focus();

  attachApproveState.pollTimer = setInterval(() => {
    pollAttachApproval(seq);
  }, 2000);
  return true;
}
function openAttachModal(opts) {
  rememberModalTrigger();
  stopAttachApprovalPoll();
  attachModalCtx = opts || {};
  attachModalFallback = false;
  const hasMeshes = populateMeshSelect($("#attach-mesh-select"), $("#attach-mesh-input"), attachModalCtx.meshID, $("#attach-mesh-field"));
  const singleMesh = hasMeshes && meshesOf(snap).length === 1;
  const s = attachModalCtx.session;
  $("#attach-modal-title").textContent = s ? "Make this session a cell" : "Attach cell to mesh";
  $("#attach-modal-sub").textContent = singleMesh
    ? (s
      ? "Optional cell name. Your browser will open to confirm making this session a cell."
      : "Optional cell name.")
    : (s
      ? "Choose a mesh and optional cell name. Your browser will open to confirm making this session a cell."
      : "Choose a target mesh and optional cell name.");
  $("#attach-cell-field").hidden = false;
  $("#attach-prompt-wrap").hidden = true;
  $("#attach-approve-wrap").hidden = true;
  $("#attach-approve-code").textContent = "";
  $("#attach-approve-hint").textContent = "";
  $("#attach-modal-copy").hidden = true;
  $("#attach-modal-copy").textContent = "Copy prompt only";
  $("#attach-modal-submit").hidden = false;
  $("#attach-modal-submit").disabled = false;
  $("#attach-modal-submit").textContent = s ? "Make cell" : "Attach to mesh";
  $("#attach-cell-name").value = "";
  $("#attach-modal-hint").textContent = "";
  $("#attach-modal-hint").hidden = true;
  clearModalError($("#attach-modal-err"));
  $("#attach-modal").hidden = false;
  (hasMeshes ? $("#attach-cell-name") : $("#attach-mesh-input")).focus();
}
function closeAttachModal() {
  const waiting = attachApproveState;
  if (waiting && waiting.sessionID && !waiting.existingCell) {
    stopAddChatRequest(waiting.harness, waiting.sessionID, waiting.verificationURL);
  }
  stopAttachApprovalPoll();
  if (attachModalBusy) {
    attachModalSeq++;
    attachModalBusy = false;
    const s = attachModalCtx && attachModalCtx.session;
    $("#attach-modal-submit").disabled = false;
    $("#attach-modal-submit").textContent = s ? "Make cell" : "Attach to mesh";
    call("CancelPendingAction").catch(() => {});
  } else {
    attachModalSeq++;
  }
  $("#attach-mesh-field").hidden = false;
  $("#attach-cell-field").hidden = false;
  $("#attach-approve-wrap").hidden = true;
  $("#attach-approve-code").textContent = "";
  $("#attach-approve-hint").textContent = "";
  $("#attach-modal-submit").hidden = false;
  $("#attach-modal-hint").textContent = "";
  $("#attach-modal-hint").hidden = true;
  clearModalError($("#attach-modal-err"));
  $("#attach-modal").hidden = true;
  attachModalCtx = null;
  attachModalFallback = false;
  restoreModalFocus();
}
function validateAttachInputs() {
  const sel = $("#attach-mesh-select"), inp = $("#attach-mesh-input");
  const meshID = (sel.hidden ? inp.value : sel.value).trim();
  const cellName = $("#attach-cell-name").value.trim();
  const errEl = $("#attach-modal-err");
  if (!/^msh_[A-Za-z0-9]+$/.test(meshID)) {
    renderInlineErrorBox(errEl, "Select a mesh first.");
    (sel.hidden ? inp : sel).focus();
    return null;
  }
  if (cellName && !isNewCellName(cellName)) {
    renderInlineErrorBox(errEl, NEW_CELL_NAME_RULE);
    $("#attach-cell-name").focus();
    return null;
  }
  clearModalError(errEl);
  return { meshID, cellName };
}
function copyAttachPromptFromModal() {
  if (!validateAttachInputs()) return;
  copyText(buildAttachPrompt(), "attach prompt");
}
$("#attach-mesh-select").onchange = updateAttachPromptPreview;
$("#attach-mesh-input").oninput = updateAttachPromptPreview;
$("#attach-cell-name").oninput = updateAttachPromptPreview;
$("#attach-modal-close").onclick = closeAttachModal;
$("#attach-modal-cancel").onclick = closeAttachModal;
$("#attach-modal-copy").onclick = copyAttachPromptFromModal;
$("#attach-approve-copy").onclick = () => {
  if (!attachApproveState || !attachApproveState.userCode) return;
  copyText(attachApproveState.userCode, "approval code");
};
$("#attach-approve-open").onclick = () => {
  if (!attachApproveState || !attachApproveState.verificationURL) return;
  openHttpsURL(attachApproveState.verificationURL);
};
$("#attach-modal").onclick = (e) => { if (e.target === $("#attach-modal")) closeAttachModal(); };
$("#attach-modal-submit").onclick = async () => {
  if (attachModalBusy) return;
  const vals = validateAttachInputs();
  if (!vals) return;
  const { meshID, cellName } = vals;
  const sess = attachModalCtx && attachModalCtx.session;

  // Unattached session fallback flow (older CLI < 0.59.195 or unsupported harness):
  // copy exact prompt and focus the target session's input box.
  if (sess && attachModalFallback) {
    const prompt = buildAttachPrompt();
    try {
      await navigator.clipboard.writeText(prompt);
    } catch (_) {
      showToast({ ok: false, status: "error", summary: "Couldn't copy prompt to clipboard" }, false);
      return;
    }
    closeAttachModal();
    let focusRes = null;
    if (focusSupported) {
      try {
        focusRes = await call(
          "FocusSession",
          Number(sess.pid) || 0,
          String(sess.title || sess.name || ""),
          String(sess.harness || sess.entrypoint || ""),
          String(sess.cwd || "")
        );
      } catch (_) {}
    }
    if (!focusSupported || (focusRes && focusRes.ok === false)) {
      showToast({
        ok: true,
        status: "ok",
        summary: `Prompt copied — switch to your session and press ${PASTE_KEYS}, Enter to attach`,
      }, false);
    } else {
      showToast({
        ok: true,
        status: "ok",
        summary: `Prompt copied & session focused — press ${PASTE_KEYS}, Enter to attach`,
      }, false);
    }
    return;
  }

  // Unattached session 1-click flow: invoke AttachSessionToMesh directly (opening browser for fresh approval).
  if (sess) {
    const baselineSnap = snap;
    const seq = ++attachModalSeq;
    attachModalBusy = true;
    const btn = $("#attach-modal-submit");
    const errEl = $("#attach-modal-err");
    const hintEl = $("#attach-modal-hint");
    btn.disabled = true;
    btn.textContent = "Waiting for browser approval…";
    clearModalError(errEl);
    hintEl.textContent = browserConfirmWaitingHint();
    hintEl.hidden = false;
    let res;
    try {
      res = await call(
        "AttachSessionToMesh",
        sess.pid ? String(sess.pid) : "",
        String(sess.session_id || ""),
        String(sess.harness || sess.entrypoint || ""),
        meshID,
        cellName
      );
    } catch (err) {
      res = { ok: false, action: "attach-session", status: "error", summary: "Could not turn this chat into a cell.", error: safeErrorText((err && err.message) || err) };
    }
    if (seq !== attachModalSeq) { // closed meanwhile: a request that was sent all the same is stopped like in "Add a cell"
      const url = res && res.status === "approve_in_browser" && res.data && res.data.verification_url;
      if (url) stopAddChatRequest(sess.harness || sess.entrypoint, sess.session_id, url);
      else if (res && res.ok) { showToast(res, false); loadSnap(); }
      return;
    }
    attachModalBusy = false;
    btn.disabled = false;
    hintEl.textContent = "";
    hintEl.hidden = true;
    if (res && res.status === "cancelled") {
      btn.textContent = "Make cell";
      return;
    }
    if (res && res.needs_fallback) {
      const note = res.summary
        ? `${res.summary}. Copy this prompt and focus the session's input box — then press ${PASTE_KEYS}, Enter.`
        : "";
      enterAttachFallbackMode(note);
      return;
    }
    btn.textContent = "Make cell";
    if (res && res.status === "approve_in_browser") {
      showActionDrawer(res, false);
      enterAttachApproveMode(res, { session: sess, meshID, cellName, baselineSnap });
      return;
    }
    if (!res || !res.ok) {
      showModalError(errEl, res, { fallback: "Could not turn this chat into a cell.", onRetry: () => $("#attach-modal-submit").click(), onClose: closeAttachModal });
      if (mayHaveChanged(res)) loadSnap();
      if (res) showActionDrawer(res, false);
      return;
    }
    closeAttachModal();
    const formatted = formatAttachSessionResult(res);
    showActionDrawer(formatted.result, formatted.openDrawer);
    showToast(formatted.result, true);
    loadSnap();
    loadLive();
    setTimeout(() => { loadSnap(); loadLive(); }, 600);
    return;
  }

  // Existing stored cell flow: attach directly via CLI
  const baselineSnap = snap;
  const seq = ++attachModalSeq;
  attachModalBusy = true;
  const btn = $("#attach-modal-submit");
  const errEl = $("#attach-modal-err");
  const hintEl = $("#attach-modal-hint");
  btn.disabled = true;
  btn.textContent = "Attaching…";
  clearModalError(errEl);
  hintEl.textContent = browserConfirmWaitingHint();
  hintEl.hidden = false;
  let res;
  try { res = await call("AttachToMesh", meshID, cellName); }
  catch (err) { res = { ok: false, action: "attach-mesh", status: "error", summary: "Could not attach this cell to the mesh.", error: safeErrorText((err && err.message) || err) }; }
  if (seq !== attachModalSeq) return;
  attachModalBusy = false;
  btn.disabled = false;
  btn.textContent = "Attach to mesh";
  hintEl.textContent = "";
  hintEl.hidden = true;
  if (res && res.status === "cancelled") return;
  if (res && res.status === "approve_in_browser") {
    showActionDrawer(res, false);
    enterAttachApproveMode(res, { meshID, cellName, baselineSnap });
    return;
  }
  if (!res || !res.ok) {
    showModalError(errEl, res, { fallback: "Could not attach this cell to the mesh.", onRetry: () => $("#attach-modal-submit").click(), onClose: closeAttachModal });
    if (mayHaveChanged(res)) loadSnap();
    if (res) showActionDrawer(res, false);
    return;
  }
  closeAttachModal();
  showActionDrawer(res, true);
  showToast(res, true);
  loadSnap();
  loadLive();
  setTimeout(() => { loadSnap(); loadLive(); }, 600);
};

// 4) Rename Cell Modal
function renamePreconditionIssue(name, meshID) {
  const normMesh = meshID && meshID !== "standalone" ? meshID : "";
  if (!normMesh) {
    return { code: "standalone", message: "Standalone cells can't be renamed yet.", blockSubmit: true, offerStop: false };
  }
  if (snap && cellsOf(snap).some((c) => c.name === name && ((c.mesh_id && c.mesh_id !== "standalone") ? c.mesh_id : "") !== normMesh)) {
    return { code: "shared", message: "Another cell on this computer uses this name. Rename must be done from the command line.", blockSubmit: true, offerStop: false };
  }
  const c = findLocalCell(name, normMesh);
  if (c && isLocalCellRunning(c, snap)) {
    return { code: "running", message: "Stop this cell before renaming it.", blockSubmit: true, offerStop: true };
  }
  return null;
}

function openRenameCellModal(oldName, meshID) {
  rememberModalTrigger();
  const normMesh = meshID && meshID !== "standalone" ? meshID : "";
  renameCellCtx = { oldName, meshID: normMesh };
  $("#rcell-sub").textContent = `Rename local cell "${oldName}"${normMesh ? ` in ${meshNameById(normMesh)}` : ""}.`;
  $("#rcell-name").value = oldName;
  const issue = renamePreconditionIssue(oldName, normMesh);
  const hintEl = $("#rcell-hint");
  const stopFirstBtn = $("#rcell-stop-first");
  clearModalError($("#rcell-err"));
  $("#rcell-submit").textContent = "Rename cell";
  if (issue) {
    if (hintEl) { hintEl.textContent = issue.message; hintEl.hidden = false; }
    $("#rcell-name").disabled = true;
    $("#rcell-submit").disabled = true;
    if (stopFirstBtn) stopFirstBtn.hidden = !issue.offerStop;
  } else {
    if (hintEl) { hintEl.textContent = ""; hintEl.hidden = true; }
    $("#rcell-name").disabled = false;
    $("#rcell-submit").disabled = false;
    if (stopFirstBtn) stopFirstBtn.hidden = true;
  }
  $("#modal-rename-cell").hidden = false;
  if (issue) {
    $("#rcell-cancel").focus();
  } else {
    $("#rcell-name").focus();
    $("#rcell-name").select();
  }
}
function closeRenameCellModal() {
  if (renameCellBusy) {
    renameCellSeq++;
    renameCellBusy = false;
    $("#rcell-submit").disabled = false;
    $("#rcell-submit").textContent = "Rename cell";
    call("CancelPendingAction").catch(() => {});
  }
  $("#rcell-name").disabled = false;
  if ($("#rcell-stop-first")) $("#rcell-stop-first").hidden = true;
  if ($("#rcell-hint")) { $("#rcell-hint").textContent = ""; $("#rcell-hint").hidden = true; }
  clearModalError($("#rcell-err"));
  $("#modal-rename-cell").hidden = true;
  renameCellCtx = null;
  restoreModalFocus();
}
if ($("#rcell-stop-first")) {
  $("#rcell-stop-first").onclick = () => {
    const old = renameCellCtx && renameCellCtx.oldName, meshID = renameCellCtx && renameCellCtx.meshID;
    closeRenameCellModal();
    if (old) confirmStopCellAction(old, { meshID });
  };
}
$("#rcell-close").onclick = closeRenameCellModal;
$("#rcell-cancel").onclick = closeRenameCellModal;
$("#modal-rename-cell").onclick = (e) => { if (e.target === $("#modal-rename-cell")) closeRenameCellModal(); };
$("#rcell-submit").onclick = async () => {
  if (renameCellBusy || !renameCellCtx) return;
  const issue = renamePreconditionIssue(renameCellCtx.oldName, renameCellCtx.meshID);
  if (issue) {
    if ($("#rcell-hint")) { $("#rcell-hint").textContent = issue.message; $("#rcell-hint").hidden = false; }
    return;
  }
  const newName = $("#rcell-name").value.trim();
  const errEl = $("#rcell-err");
  const hintEl = $("#rcell-hint");
  if (!isNewCellName(newName)) {
    renderInlineErrorBox(errEl, NEW_CELL_NAME_RULE);
    $("#rcell-name").focus();
    return;
  }
  if (newName === renameCellCtx.oldName) { closeRenameCellModal(); return; }
  const dupInMesh = snap && cellsOf(snap).some((c) => c.name === newName && ((c.mesh_id && c.mesh_id !== "standalone") ? c.mesh_id : "") === renameCellCtx.meshID);
  if (dupInMesh) {
    renderInlineErrorBox(errEl, `A cell named "${newName}" already exists in ${meshNameById(renameCellCtx.meshID)}. Choose a different name.`);
    $("#rcell-name").focus();
    $("#rcell-name").select();
    return;
  }
  clearModalError(errEl);
  if (hintEl) { hintEl.textContent = browserConfirmWaitingHint(); hintEl.hidden = false; }
  const seq = ++renameCellSeq;
  const old = renameCellCtx.oldName;
  const mesh = renameCellCtx.meshID;
  renameCellBusy = true;
  const btn = $("#rcell-submit");
  btn.disabled = true;
  btn.textContent = "Renaming…";
  let res;
  try {
    res = await call("RenameCell", renameCellCtx.oldName, newName, renameCellCtx.meshID);
  } catch (err) {
    res = { ok: false, status: "error", summary: "Could not rename this cell.", error: safeErrorText((err && err.message) || err) };
  }
  if (seq !== renameCellSeq) return;
  renameCellBusy = false;
  btn.disabled = false;
  btn.textContent = "Rename cell";
  if (hintEl) { hintEl.textContent = ""; hintEl.hidden = true; }
  if (res && res.status === "cancelled") return;
  if (!res || !res.ok) {
    const formatted = res ? formatCellActionError(res, "rename", old, old) : null;
    showModalError(errEl, formatted || res, { fallback: `Couldn't rename ${friendlyCellLabel(old, old)}.`, onRetry: () => $("#rcell-submit").click(), onClose: closeRenameCellModal });
    if (mayHaveChanged(res)) loadSnap();
    return;
  }
  closeRenameCellModal();
  const oldKey = cellKey(mesh, old);
  if (selectedCellKeys.has(oldKey)) {
    selectedCellKeys.delete(oldKey);
    selectedCellKeys.add(cellKey(mesh, newName));
  }
  if (selectedItem && selectedItem.id === old) selectedItem.id = newName;
  showToast(res, false);
  loadSnap();
  loadLive();
};

// 4b) Move Cell to Mesh Modal (Option A honest guard)
function syncMoveCellState() {
  if (!moveCellCtx) return;
  const { targets, hasStandalone, srcMeshes } = moveCellCtx;
  const destSel = $("#mcell-dest");
  const destWrap = $("#mcell-dest-wrap");
  const noteEl = $("#mcell-note");
  const createBtn = $("#mcell-create-mesh");
  const submitBtn = $("#mcell-submit");
  const forgetWrap = $("#mcell-forget-wrap");
  const forgetChk = $("#mcell-forget-source");
  const forgetLbl = $("#mcell-forget-label");
  const dst = destSel ? destSel.value : "";

  if (hasStandalone) {
    if (destWrap) destWrap.hidden = true;
    if (forgetWrap) forgetWrap.hidden = true;
    if (createBtn) createBtn.hidden = true;
    if (noteEl) {
      noteEl.textContent = "Standalone cells can't be moved to another mesh yet.";
      noteEl.hidden = false;
    }
    if (submitBtn) submitBtn.disabled = true;
    return;
  }

  const hasValidDest = destSel && destSel.options.length > 0;
  if (destWrap) destWrap.hidden = !hasValidDest;
  if (createBtn) createBtn.hidden = hasValidDest;
  if (!hasValidDest) {
    if (forgetWrap) forgetWrap.hidden = true;
    if (noteEl) {
      noteEl.textContent = "Create another mesh first. Moving a cell directly between meshes isn't available yet.";
      noteEl.hidden = false;
    }
    if (submitBtn) submitBtn.disabled = true;
    return;
  }

  if (srcMeshes.has(dst)) {
    if (noteEl) { noteEl.textContent = "Choose a different mesh."; noteEl.hidden = false; }
    if (submitBtn) submitBtn.disabled = true;
    return;
  }

  if (forgetWrap && forgetChk && forgetLbl) {
    forgetWrap.hidden = false;
    forgetLbl.textContent = targets.length === 1
      ? `Also forget ${targets[0].name} from its source mesh (not performed automatically)`
      : `Also forget ${targets.length} cells from their source meshes (not performed automatically)`;
  }
  if (noteEl) {
    noteEl.textContent = "Moving a cell directly between meshes isn't available yet. Your existing cell key stays safe in its source mesh.";
    noteEl.hidden = false;
  }
  if (submitBtn) submitBtn.disabled = false;
}

function openMoveCellModal(rawTargets) {
  if (!cellsLifecycleEnabled()) return;
  const targets = (rawTargets || []).filter((t) => t && t.name);
  if (!targets.length) return;
  rememberModalTrigger();
  const hasStandalone = targets.some((t) => !t.mesh_id || t.mesh_id === "standalone");
  const srcMeshes = new Set(targets.map((t) => (t.mesh_id && t.mesh_id !== "standalone" ? t.mesh_id : "")).filter(Boolean));
  moveCellCtx = { targets, hasStandalone, srcMeshes };

  const titleEl = $("#mcell-title");
  const descEl = $("#mcell-desc");
  const destSel = $("#mcell-dest");
  const forgetChk = $("#mcell-forget-source");
  if (titleEl) titleEl.textContent = targets.length === 1 ? `Move "${targets[0].name}" to mesh` : `Move ${targets.length} cells to mesh`;
  if (descEl) {
    descEl.textContent = "Moving a cell directly between meshes isn't available yet. No cell keys will be removed automatically.";
  }
  if (forgetChk) forgetChk.checked = false;
  clearModalError($("#mcell-err"));

  if (destSel) {
    const meshes = snap ? meshesOf(snap).filter((m) => m && m.mesh_id && !srcMeshes.has(m.mesh_id)) : [];
    destSel.replaceChildren(...meshes.map((m) => domEl("option", { value: m.mesh_id, text: meshDisplayName(m) })));
  }
  syncMoveCellState();
  $("#modal-move-cell").hidden = false;
  if (hasStandalone || !destSel || !destSel.options.length) {
    ($("#mcell-create-mesh") && !$("#mcell-create-mesh").hidden ? $("#mcell-create-mesh") : $("#mcell-cancel")).focus();
  } else {
    destSel.focus();
  }
}

function closeMoveCellModal() {
  clearModalError($("#mcell-err"));
  $("#modal-move-cell").hidden = true;
  moveCellCtx = null;
  restoreModalFocus();
}
if ($("#mcell-close")) $("#mcell-close").onclick = closeMoveCellModal;
if ($("#mcell-cancel")) $("#mcell-cancel").onclick = closeMoveCellModal;
if ($("#modal-move-cell")) $("#modal-move-cell").onclick = (e) => { if (e.target === $("#modal-move-cell")) closeMoveCellModal(); };
if ($("#mcell-dest")) $("#mcell-dest").onchange = syncMoveCellState;
if ($("#mcell-create-mesh")) {
  $("#mcell-create-mesh").onclick = () => {
    closeMoveCellModal();
    openCreateMeshModal();
  };
}
if ($("#mcell-submit")) {
  $("#mcell-submit").onclick = () => {
    if (!moveCellCtx) return;
    const { targets, hasStandalone, srcMeshes } = moveCellCtx;
    const dst = $("#mcell-dest") ? $("#mcell-dest").value : "";
    if (hasStandalone || !dst || srcMeshes.has(dst)) { syncMoveCellState(); return; }
    const dstName = meshNameById(dst);
    const srcNames = [...srcMeshes].map((id) => meshNameById(id)).join(", ");
    const finishNotice = () => {
      closeMoveCellModal();
      showToast({
        ok: false,
        status: "not_live",
        summary: `Moving a cell directly between meshes isn't available yet. Your cell key stayed safe in ${srcNames}.`,
      }, false);
    };
    if (targets.length > 1) {
      openConfirmModal({
        title: `Move ${targets.length} cells to ${dstName}?`,
        body: `Source mesh: ${srcNames}. Destination mesh: ${dstName}. Moving a cell directly between meshes isn't available yet, so no cell keys will be removed.`,
        confirmLabel: "Acknowledge",
        onConfirm: finishNotice,
      });
      return;
    }
    finishNotice();
  };
}

// 5) Confirm Action Modal (zero confirm()/alert())
// A key confirms only when it was pressed in the question itself: not while it is held, and not when it was down before.
let confirmKey = "";
function guardConfirmKey(e) {
  if ((e.key !== "Enter" && e.key !== " ") || e.target.tagName !== "BUTTON") return;
  if (e.type === "keydown") {
    if (e.repeat) e.preventDefault();
    else confirmKey = e.key;
    return;
  }
  if (confirmKey !== e.key) e.preventDefault(); // Space clicks when it is let go
  confirmKey = "";
}
$("#modal-confirm").addEventListener("keydown", guardConfirmKey);
$("#modal-confirm").addEventListener("keyup", guardConfirmKey);
let confirmModalCancel = null;
function openConfirmModal({ title, body, confirmLabel = "Confirm", confirmClass = "btn-danger", showReason = false, reasonLabel = "Reason (optional)", onConfirm, onCancel = null }) {
  if ($("#modal-confirm").hidden) rememberModalTrigger();
  confirmModalBusy = false; // a question that takes the place of the one being done
  confirmModalAction = onConfirm;
  confirmModalCancel = typeof onCancel === "function" ? onCancel : null;
  confirmKey = "";
  $("#confirm-title").textContent = title;
  $("#confirm-body").textContent = body;
  const subBtn = $("#confirm-submit");
  subBtn.textContent = confirmLabel;
  subBtn.className = "btn " + confirmClass;
  subBtn.disabled = false;
  const rWrap = $("#confirm-reason-wrap");
  const rInp = $("#confirm-reason-input");
  rWrap.hidden = !showReason;
  $("#confirm-reason-label").textContent = reasonLabel;
  rInp.value = "";
  $("#modal-confirm").hidden = false;
  // what removes, revokes or signs out starts on Cancel
  (confirmClass === "btn-danger" ? $("#confirm-cancel") : (showReason ? rInp : subBtn)).focus();
}
function closeConfirmModal(runCancel = true) {
  if (confirmModalBusy) return;
  const modal = $("#modal-confirm");
  if (modal.hidden) return;
  const cancelFn = confirmModalCancel;
  modal.hidden = true;
  confirmModalAction = null;
  confirmModalCancel = null;
  if (runCancel && cancelFn) cancelFn();
  restoreModalFocus();
}
$("#confirm-close").onclick = () => closeConfirmModal(true);
$("#confirm-cancel").onclick = () => closeConfirmModal(true);
$("#modal-confirm").onclick = (e) => { if (e.target === $("#modal-confirm")) closeConfirmModal(true); };
$("#confirm-submit").onclick = async () => {
  if (confirmModalBusy || !confirmModalAction) return;
  const fn = confirmModalAction;
  const reason = $("#confirm-reason-wrap").hidden ? "" : $("#confirm-reason-input").value.trim();
  confirmModalBusy = true;
  $("#confirm-submit").disabled = true;
  try {
    await fn(reason);
  } finally {
    if (confirmModalAction === fn) { // else another question stands there by now
      confirmModalBusy = false;
      $("#confirm-submit").disabled = false;
      closeConfirmModal(false);
    }
  }
};

$("#home-new-cell").onclick = () => openCreateCellModal(meshSel || "");

// ---- Modal focus management (remember trigger, trap Tab inside open modal, restore trigger on close)
const MODAL_STACK = [
  "matrix-popover",
  "modal-confirm",
  "modal-saved-bring-back",
  "modal-saved-rename",
  "modal-saved-open",
  "modal-save-session",
  "modal-grok-perm",
  "modal-wake-ask",
  "modal-help-me",
  "modal-add-chat",
  "modal-diagnose",
  "modal-conversation",
  "modal-policy-history",
  "modal-policy-tools",
  "modal-again",
  "modal-move-cell",
  "modal-rename-cell",
  "attach-modal",
  "modal-create-cell",
  "modal-join-mesh",
  "modal-create-mesh",
  "settings-overlay",
];
const modalTriggers = [];
function rememberModalTrigger() {
  const el = document.activeElement;
  if (el && el !== document.body && el !== document.documentElement) modalTriggers.push(el);
  else modalTriggers.push(null);
}
function restoreModalFocus() {
  const el = modalTriggers.pop();
  if (el && el.isConnected && typeof el.focus === "function") {
    try { el.focus(); } catch (_) {}
  }
}
function topOpenModal() {
  for (const id of MODAL_STACK) {
    const el = document.getElementById(id);
    if (el && !el.hidden) return el;
  }
  return null;
}
function trapModalTab(e) {
  const modal = topOpenModal();
  if (!modal) return false;
  const focusSel = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
  const focusables = [...modal.querySelectorAll(focusSel)].filter((el) => {
    if (el.hidden || el.closest("[hidden]")) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  });
  if (!focusables.length) { e.preventDefault(); return true; }
  const first = focusables[0], last = focusables[focusables.length - 1];
  const active = document.activeElement;
  if (!modal.contains(active)) {
    e.preventDefault();
    (e.shiftKey ? last : first).focus();
    return true;
  }
  if (e.shiftKey && active === first) {
    e.preventDefault();
    last.focus();
    return true;
  }
  if (!e.shiftKey && active === last) {
    e.preventDefault();
    first.focus();
    return true;
  }
  return false;
}

// ---- Keyboard shortcuts (Ctrl+,, Tab trap, Esc, Enter/Space on interactive rows, context menu arrows)
(function updateSettingsShortcutHint() {
  const hint = document.getElementById("popover-settings-hint");
  if (!hint) return;
  const plat = String((typeof navigator !== "undefined" && (navigator.platform || navigator.userAgent)) || "");
  hint.textContent = /Mac/i.test(plat) ? "⌘," : "Ctrl+,";
})();
// Enter in a text field presses the main button of these dialogs. #modal-confirm isn't one of them: what it asks about
// often deletes something, so it needs a click, or the keyboard focus on its button.
const ENTER_DIALOGS = {
  "modal-create-mesh": "cmesh-submit",
  "modal-create-cell": "ccell-submit",
  "modal-join-mesh": "jmesh-submit",
  "attach-modal": "attach-modal-submit",
  "modal-rename-cell": "rcell-submit",
  "modal-saved-rename": "saved-rename-submit",
  "modal-saved-bring-back": "saved-bb-submit",
  "modal-diagnose": "diag-run-btn",
  "modal-policy-tools": "ptools-exp-btn",
};
// The id of the button that Enter presses, or "". Not for a key held down (it may come from the dialog before), and not
// while an input method composes a character (WebKit says 229 there).
function enterSubmitID(e) {
  if (e.key !== "Enter" || e.repeat || e.isComposing || e.keyCode === 229) return "";
  if (e.ctrlKey || e.metaKey || e.altKey || e.shiftKey) return "";
  const t = e.target;
  if (!t || t.tagName !== "INPUT" || t.type !== "text") return "";
  const dlg = t.closest(".modal-backdrop");
  return (dlg && !dlg.hidden && ENTER_DIALOGS[dlg.id]) || "";
}
document.addEventListener("keydown", (e) => {
  if (e.key === "Tab" && trapModalTab(e)) return;

  const submitID = enterSubmitID(e);
  if (submitID) {
    e.preventDefault();
    const btn = document.getElementById(submitID);
    if (!btn || btn.offsetParent === null) return;
    if (!btn.disabled && !btn.hidden) btn.click();
    return;
  }
  if ((e.ctrlKey || e.metaKey) && e.key === ",") {
    e.preventDefault();
    if (layout4Enabled()) {
      openSettings("general");
    } else {
      if ($("#settings-overlay").hidden) openSettings();
      else closeSettings();
    }
    return;
  }
  if ((e.ctrlKey || e.metaKey) && String(e.key || "").toLowerCase() === "k") {
    const searchEl = $("#sidebar-search");
    if (searchEl) {
      e.preventDefault();
      searchEl.focus();
      if (typeof searchEl.select === "function") searchEl.select();
    }
    return;
  }
  if (e.altKey && e.key === "ArrowLeft" && !e.ctrlKey && !e.metaKey) {
    const activeTag = document.activeElement && document.activeElement.tagName;
    if (activeTag !== "INPUT" && activeTag !== "TEXTAREA" && trafficBackStack.length > 0) {
      e.preventDefault();
      popTrafficNavState();
      return;
    }
  }

  const menu = $("#ctx-menu");
  if (!menu.hidden) {
    const items = [...menu.querySelectorAll(".ctx-item:not(:disabled)")];
    const idx = items.indexOf(document.activeElement);
    if (e.key === "Escape") { if (document.querySelector(".cs-submenu")) return; e.preventDefault(); closeCtxMenu(true); return; }
    if (e.key === "ArrowRight" && document.activeElement && document.activeElement._openSubmenu) { e.preventDefault(); document.activeElement._openSubmenu(true); return; }
    if (e.key === "ArrowDown" && items.length) { e.preventDefault(); items[(idx + 1) % items.length].focus(); return; }
    if (e.key === "ArrowUp" && items.length) { e.preventDefault(); items[(idx - 1 + items.length) % items.length].focus(); return; }
    if (e.key === "Home" && items.length) { e.preventDefault(); items[0].focus(); return; }
    if (e.key === "End" && items.length) { e.preventDefault(); items[items.length - 1].focus(); return; }
  }

  const acctPop = $("#account-popover");
  if (acctPop && !acctPop.hidden) {
    const items = [...acctPop.querySelectorAll(".popover-item:not(:disabled)")];
    const idx = items.indexOf(document.activeElement);
    if (e.key === "ArrowDown" && items.length) { e.preventDefault(); items[(idx + 1) % items.length].focus(); return; }
    if (e.key === "ArrowUp" && items.length) { e.preventDefault(); items[(idx - 1 + items.length) % items.length].focus(); return; }
    if (e.key === "Home" && items.length) { e.preventDefault(); items[0].focus(); return; }
    if (e.key === "End" && items.length) { e.preventDefault(); items[items.length - 1].focus(); return; }
  }

  if (e.key === "Escape") {
    if (!$("#matrix-popover").hidden) { closeMatrixPopover(true); return; }
    if (!$("#account-popover").hidden) { closeAccountPopover(); $("#account-pill").focus(); return; }
    if (!$("#modal-confirm").hidden) { closeConfirmModal(); return; }
    if ($("#modal-saved-bring-back") && !$("#modal-saved-bring-back").hidden) { closeSavedBringBackModal(); return; }
    if ($("#modal-saved-rename") && !$("#modal-saved-rename").hidden) { closeSavedRenameModal(); return; }
    if ($("#modal-saved-open") && !$("#modal-saved-open").hidden) { closeSavedOpenModal(); return; }
    if ($("#modal-save-session") && !$("#modal-save-session").hidden) { closeSaveSessionModal(); return; }
    if ($("#modal-grok-perm") && !$("#modal-grok-perm").hidden) { declineGrokPermModal(); return; }
    if ($("#modal-wake-ask") && !$("#modal-wake-ask").hidden) { closeWakeAskModal(); return; }
    if ($("#modal-help-me") && !$("#modal-help-me").hidden) { closeHelpMeModal(); return; }
    if ($("#modal-add-cell-wizard") && !$("#modal-add-cell-wizard").hidden) { if ($("#wizard-cancel")) $("#wizard-cancel").click(); else closeAddCellWizardModal(); return; }
    if ($("#modal-add-chat") && !$("#modal-add-chat").hidden) { closeAddChatModal(); return; }
    if ($("#modal-diagnose") && !$("#modal-diagnose").hidden) { closeDiagnoseModal(); return; }
    if ($("#modal-conversation") && !$("#modal-conversation").hidden) { closeConversationModal(); return; }
    if ($("#modal-policy-history") && !$("#modal-policy-history").hidden) { closePolicyHistoryModal(); return; }
    if ($("#modal-policy-tools") && !$("#modal-policy-tools").hidden) { closePolicyToolsModal(); return; }
    if (!$("#modal-again").hidden) { closeAgainModal(); return; }
    if ($("#modal-move-cell") && !$("#modal-move-cell").hidden) { closeMoveCellModal(); return; }
    if (!$("#modal-rename-cell").hidden) { closeRenameCellModal(); return; }
    if (!$("#attach-modal").hidden) { closeAttachModal(); return; }
    if (!$("#modal-create-cell").hidden) { closeCreateCellModal(); return; }
    if ($("#modal-join-mesh") && !$("#modal-join-mesh").hidden) { closeJoinMeshModal(); return; }
    if (!$("#modal-create-mesh").hidden) { closeCreateMeshModal(); return; }
    if (!$("#settings-overlay").hidden) { closeSettings(); return; }
    if (closeStayingToast()) return;
    closeOverlayDrawers();
    return;
  }

  if (e.key === "Enter" || e.key === " ") {
    const t = e.target;
    if (t && !t.closest("button, a, input, select, textarea")) {
      const row = t.closest(".tree-row[tabindex], #home-table tbody tr[tabindex], #peer-table tbody tr[tabindex], .session-card[tabindex]");
      if (row && t === row) {
        e.preventDefault();
        row.click();
      }
    }
  }
});

// ---- Traffic Canvas View (with ResizeObserver + responsive HUD + click-to-inspect)
const traffic = (() => {
  const cv = $("#traffic"), g = cv.getContext("2d");
  const nodeBar = $("#traffic-nodes");
  const signalsChk = $("#traffic-show-signals");
  let showSignals = false;
  if (signalsChk) {
    signalsChk.checked = false;
    signalsChk.addEventListener("change", () => {
      showSignals = !!signalsChk.checked;
      syncAnim();
    });
  }
  const SIGNAL_OPS = new Set(["announce", "withdraw", "rcpt", "ping", "pong"]);
  const isSignalEvent = (e) => !!e && (e.kind === "in" || e.kind === "out") && SIGNAL_OPS.has(e.op);
  let W = 0, H = 0, nodes = new Map(), center = [0, 0, 100, 80], cellsHere = [], peers = [], particles = [], pulses = [], linkGlows = [], liveTickerHits = [], lastT = 0;
  let lastAriaLabel = "", lastNodeSig = "", rafId = 0;
  const host = () => (snap && snap.host) || "this computer";
  const tickerWidth = (w) => (w < 680 ? 0 : Math.min(320, w * 0.3));

  function syncAccessibleNodes() {
    const hostName = host();
    const aria = `Traffic graph for ${hostName}: ${plural(cellsHere.length, "running local cell")}, ${plural(peers.length, "peer")}.`;
    if (aria !== lastAriaLabel) {
      cv.setAttribute("aria-label", aria);
      lastAriaLabel = aria;
    }
    if (!nodeBar) return;
    const entries = [
      ...cellsHere.map((n) => ({ kind: "cell", id: n, label: n, tag: "local" })),
      ...peers.map((n) => ({ kind: "peer", id: n, label: n, tag: "peer" })),
    ];
    const sig = entries.map((x) => `${x.kind}:${x.id}`).join("\n");
    if (sig !== lastNodeSig) {
      lastNodeSig = sig;
      if (!entries.length) {
        nodeBar.hidden = true;
        nodeBar.replaceChildren();
      } else {
        const kids = [domEl("span", { class: "traffic-nodes-label", text: "Nodes:" })];
        for (const it of entries) {
          const b = domEl("button", {
            type: "button",
            class: "traffic-node-btn",
            "aria-label": `Inspect ${it.tag === "local" ? "local cell" : "peer"} ${it.label}`,
            dataset: { tkind: it.kind, tid: it.id },
          },
            domEl("span", { class: it.kind === "cell" ? "dot good" : "dot", "aria-hidden": "true" }),
            domEl("span", { text: it.label })
          );
          b.onclick = () => selectEntity({ kind: it.kind, id: it.id }, true);
          kids.push(b);
        }
        nodeBar.replaceChildren(...kids);
        nodeBar.hidden = false;
      }
    }
    const selKey = selectedItem ? `${selectedItem.kind}:${selectedItem.id}` : "";
    for (const b of nodeBar.querySelectorAll(".traffic-node-btn")) {
      const on = `${b.dataset.tkind}:${b.dataset.tid}` === selKey;
      b.classList.toggle("selected", on);
      b.setAttribute("aria-pressed", on ? "true" : "false");
    }
  }

  function fitText(text, maxW) {
    if (maxW <= 0) return { text: "", truncated: text.length > 0 };
    if (g.measureText(text).width <= maxW) return { text, truncated: false };
    const ell = "…";
    const ellW = g.measureText(ell).width;
    if (ellW > maxW) return { text: "", truncated: true };
    let lo = 0, hi = text.length;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (g.measureText(text.slice(0, mid)).width + ellW <= maxW) lo = mid;
      else hi = mid - 1;
    }
    return { text: text.slice(0, lo).trimEnd() + ell, truncated: true };
  }

  function resize() {
    const r = cv.getBoundingClientRect(), dpr = window.devicePixelRatio || 1;
    if (!r.width || !r.height) return;
    cv.width = Math.round(r.width * dpr);
    cv.height = Math.round(r.height * dpr);
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    W = r.width;
    H = r.height;
    layout();
    syncAnim();
  }

  function layout() {
    if (!snap || !W || !H) return;
    cellsHere = cellsOf(snap).filter((c) => isLocalCellRunning(c, snap)).map((c) => c.name).sort();
    const ps = new Set();
    for (const x of (live && live.links) || []) ps.add(label(x.peer));
    for (const x of (live && live.seen) || []) ps.add(label(x.peer));
    for (const c of cellsHere) ps.delete(c);
    peers = [...ps].sort().slice(0, 18);

    const compactW = W < 680;
    const compactH = H < 430;
    const hasRecent = !!(live && Array.isArray(live.recent) && live.recent.length);
    const reserveTicker = !compactW && (hasRecent || peers.length > 0);
    const tickerW = reserveTicker ? tickerWidth(W) : 0;
    const gx1 = W - tickerW;
    const gy0 = compactH ? 58 : 82;
    const gy1 = H - (compactH ? 76 : 112);
    const cx = gx1 / 2;
    const cy = (gy0 + gy1) / 2;
    const rx = Math.max(54, gx1 / 2 - (compactW ? 64 : 110));
    const ry = Math.max(40, (gy1 - gy0) / 2 - 20);
    center = [cx, cy, rx, ry];

    const hostR = compactH || compactW ? 22 : 28;
    nodes = new Map([["@host", [cx, cy, hostR]]]);
    cellsHere.forEach((n, i) => {
      const a = -Math.PI / 2 + (2 * Math.PI * i) / Math.max(cellsHere.length, 1);
      nodes.set("c:" + n, [cx + rx * 0.44 * Math.cos(a), cy + ry * 0.56 * Math.sin(a), compactW ? 9 : 11]);
    });
    peers.forEach((n, i) => {
      const a = -Math.PI / 2 + Math.PI / peers.length + (2 * Math.PI * i) / peers.length;
      nodes.set("p:" + n, [cx + rx * Math.cos(a), cy + ry * Math.sin(a), compactW ? 6 : 7]);
    });
    syncAccessibleNodes();
  }

  const node = (n) => nodes.get("p:" + n) || nodes.get("c:" + n);
  function take(l) {
    if (!l) return;
    const now = Date.now() / 1000;
    for (const e of l.recent || []) {
      if (e.t <= lastT) continue;
      if (now - e.t < 6) spawn(e);
    }
    if ((l.recent || []).length) lastT = Math.max(lastT, l.recent[l.recent.length - 1].t);
    layout();
    syncAnim();
  }

  function spawn(e) {
    if (!canAnimate()) return;
    const cell = nodes.get("c:" + e.cell);
    if (!cell) return;
    // Never guess a target: only resolve a real peer node when e.peer is present.
    const far = e.peer ? node(label(e.peer)) : null;
    const isMsgIn = e.kind === "delivered" || (e.kind === "in" && e.op === "msg");
    const isMsgOut = e.kind === "sent" || (e.kind === "out" && e.op === "msg");
    const col = isMsgIn ? C.msgIn : isMsgOut ? C.msgOut : ({ in: C.in, out: C.out, drop: C.bad, up: C.good, down: C.warn, refused: C.bad }[e.kind] || C.accent);
    const now = performance.now();
    if (isMsgIn || isMsgOut) {
      // ONLY real messages ("msg") fly visibly, in their own distinct colour.
      // If target is unknown (legacy /v1/status), pulse at the cell only.
      if (far) {
        particles.push({
          a: isMsgIn ? far : cell,
          b: isMsgIn ? cell : far,
          bend: isMsgIn ? 0.18 : -0.18,
          t0: now,
          col,
        });
      }
      pulses.push({ x: cell[0], y: cell[1], r: cell[2], t0: now, dur: 900, col, grow: 15 });
      return;
    }
    if (e.kind === "in" || e.kind === "out") {
      // Connection signals (announce, withdraw, rcpt, ping, pong) and generic frames never fly
      // unless "Show connection signals" is enabled; default is at most a quiet link glow.
      if (far) {
        if (showSignals && isSignalEvent(e)) {
          particles.push({
            a: e.kind === "in" ? far : cell,
            b: e.kind === "in" ? cell : far,
            bend: e.kind === "in" ? 0.18 : -0.18,
            t0: now,
            col,
          });
        } else {
          linkGlows.push({ a: cell, b: far, t0: now, dur: 1200, col });
        }
      }
      return;
    }
    pulses.push({ x: cell[0], y: cell[1], r: cell[2], t0: now, dur: 900, col, grow: 15 });
  }

  const bez = (p, s) => {
    const [ax, ay] = p.a, [bx, by] = p.b, mx = (ax + bx) / 2, my = (ay + by) / 2;
    const cx = mx - (by - ay) * p.bend, cy = my + (bx - ax) * p.bend, u = 1 - s;
    return [u * u * ax + 2 * u * s * cx + s * s * bx, u * u * ay + 2 * u * s * cy + s * s * by];
  };

  function glow(x, y, r, col, n, step, a0) {
    for (let k = n; k > 0; k--) {
      g.beginPath();
      g.arc(x, y, r + k * step, 0, Math.PI * 2);
      g.fillStyle = col;
      g.globalAlpha = (a0 * (n + 1 - k)) / n;
      g.fill();
    }
    g.globalAlpha = 1;
  }

  function canAnimate() {
    if (typeof document !== "undefined" && document.hidden) return false;
    if (cv && cv.closest && cv.closest("[hidden]")) return false;
    const view = $("#view-traffic");
    return !!(view && view.classList.contains("on") && W && H);
  }

  function syncAnim() {
    if (canAnimate()) {
      if (!rafId) rafId = requestAnimationFrame(frame);
    } else {
      if (rafId) {
        cancelAnimationFrame(rafId);
        rafId = 0;
      }
      particles = [];
      pulses = [];
      linkGlows = [];
    }
  }

  function frame(ts) {
    rafId = 0;
    if (!canAnimate()) return;
    rafId = requestAnimationFrame(frame);
    g.clearRect(0, 0, W, H);
    g.fillStyle = C.bg;
    g.fillRect(0, 0, W, H);

    // Subtle background grid
    g.strokeStyle = C.grid;
    g.lineWidth = 1;
    g.beginPath();
    for (let x = 0; x < W; x += 32) { g.moveTo(x, 0); g.lineTo(x, H); }
    for (let y = 0; y < H; y += 32) { g.moveTo(0, y); g.lineTo(W, y); }
    g.stroke();

    const [cx, cy, rx, ry] = center;
    g.setLineDash([2, 6]);
    g.strokeStyle = C.orbit;
    for (const [ax, ay] of [[rx * 0.44, ry * 0.56], [rx, ry]]) {
      g.beginPath();
      g.ellipse(cx, cy, Math.max(10, ax), Math.max(10, ay), 0, 0, Math.PI * 2);
      g.stroke();
    }
    g.setLineDash([]);

    // Links
    g.strokeStyle = C.spoke;
    for (const n of cellsHere) {
      const p = nodes.get("c:" + n);
      if (!p) continue;
      g.beginPath(); g.moveTo(cx, cy); g.lineTo(p[0], p[1]); g.stroke();
    }
    for (const x of (live && live.links) || []) {
      const peerLbl = label(x.peer);
      if (trafficFilter && x.cell !== trafficFilter.name && peerLbl !== trafficFilter.name) continue;
      const a = nodes.get("c:" + x.cell), b = node(peerLbl);
      if (!a || !b) continue;
      g.setLineDash(x.transport === "relay" ? [3, 4] : []);
      g.strokeStyle = trafficFilter ? C.edgeFocus : C.edge;
      g.beginPath(); g.moveTo(a[0], a[1]); g.lineTo(b[0], b[1]); g.stroke();
    }
    g.setLineDash([]);

    // Quiet link glow for keepalive/frame activity (no flying dots)
    const nowGlow = performance.now();
    linkGlows = linkGlows.filter((lg) => {
      const s = (nowGlow - lg.t0) / lg.dur;
      if (s >= 1) return false;
      g.strokeStyle = lg.col;
      g.globalAlpha = 0.35 * (1 - s);
      g.lineWidth = 3.5;
      g.beginPath();
      g.moveTo(lg.a[0], lg.a[1]);
      g.lineTo(lg.b[0], lg.b[1]);
      g.stroke();
      g.globalAlpha = 1;
      return true;
    });

    // Nodes
    for (const [k, [x, y, r]] of nodes) {
      if (k === "@host") {
        const b = 0.5 + 0.5 * Math.sin(ts / 650);
        glow(x, y, r, C.accent, 4, 4, 0.07);
        g.beginPath();
        for (let i = 0; i < 6; i++) {
          const a = Math.PI / 6 + (i * Math.PI) / 3;
          g.lineTo(x + r * Math.cos(a), y + r * Math.sin(a));
        }
        g.closePath();
        g.fillStyle = C.panel2;
        g.fill();
        g.strokeStyle = C.accent;
        g.lineWidth = 2;
        g.stroke();
        g.beginPath();
        g.arc(x, y, r + 6 + 3 * b, 0, Math.PI * 2);
        g.strokeStyle = `rgba(${C.pulseRGB},${0.2 + 0.25 * b})`;
        g.lineWidth = 1;
        g.stroke();
        g.fillStyle = C.accent;
        g.font = "600 9px 'Segoe UI', sans-serif";
        g.textAlign = "center";
        g.fillText("HOST", x, y - 2);
        g.fillStyle = C.fg;
        g.font = "8.5px 'Segoe UI', sans-serif";
        g.fillText(host().slice(0, 12), x, y + 10);
        continue;
      }
      const isCell = k.startsWith("c:"), nm = k.slice(2);
      const isFocused = (trafficFilter && nm === trafficFilter.name) || (selectedItem && (selectedItem.kind === "cell" || selectedItem.kind === "peer") && selectedItem.id === nm);
      const col = isFocused ? C.good : (isCell ? C.accent : C.link);
      glow(x, y, r, col, isFocused ? 4 : 3, 3, isFocused ? 0.14 : 0.07);
      g.beginPath();
      g.arc(x, y, r, 0, Math.PI * 2);
      g.fillStyle = C.panel2;
      g.fill();
      g.strokeStyle = col;
      g.lineWidth = isFocused ? 2.5 : (isCell ? 2 : 1.2);
      g.stroke();
      const ox = x - cx, oy = y - cy, d = Math.hypot(ox, oy) || 1;
      g.textAlign = ox > 8 ? "left" : ox < -8 ? "right" : "center";
      g.textBaseline = "middle";
      g.fillStyle = isFocused ? C.fgStrong : (isCell ? C.fg : C.muted);
      g.font = `${isCell || isFocused ? 11.5 : 10.5}px "Segoe UI", sans-serif`;
      g.fillText(nm.slice(0, 22), x + (ox / d) * (r + 12), y + (oy / d) * (r + 10));
      g.textBaseline = "alphabetic";
    }

    // Particles & pulses
    const now = performance.now();
    particles = particles.filter((p) => {
      const s = (now - p.t0) / 1100;
      if (s >= 1) return false;
      const e = s * s * (3 - 2 * s), [x, y] = bez(p, e), [tx, ty] = bez(p, Math.max(0, e - 0.12));
      g.strokeStyle = p.col; g.globalAlpha = 0.5; g.lineWidth = 2;
      g.beginPath(); g.moveTo(tx, ty); g.lineTo(x, y); g.stroke();
      g.globalAlpha = 1; g.fillStyle = p.col;
      g.beginPath(); g.arc(x, y, 3.2, 0, Math.PI * 2); g.fill();
      return true;
    });
    pulses = pulses.filter((q) => {
      const s = (now - q.t0) / q.dur;
      if (s >= 1) return false;
      g.strokeStyle = q.col; g.globalAlpha = 1 - s; g.lineWidth = 2;
      g.beginPath(); g.arc(q.x, q.y, q.r + q.grow * s, 0, Math.PI * 2); g.stroke();
      g.globalAlpha = 1;
      return true;
    });

    hud();
  }

  function hud() {
    const l = live || { hour: {}, links: [], series: [], recent: [] };
    const compactW = W < 680;
    const compactH = H < 430;
    const relay = (l.links || []).filter((x) => x.transport === "relay").length;

    const stats = [
      ["▼ IN / MIN", String(l.msg_rate_in || 0), C.msgIn, `${(l.hour && l.hour.delivered) || 0} msgs in 1h`],
      ["▲ OUT / MIN", String(l.msg_rate_out || 0), C.msgOut, `${(l.hour && l.hour.sent) || 0} msgs in 1h`],
      ["LINKS UP", String((l.links || []).length), C.good, `${relay} relay · ${(l.links || []).length - relay} direct`],
    ];
    if (!compactW) {
      stats.splice(2, 0, ["MESSAGES 1H", `${(l.hour && l.hour.delivered) || 0} · ${(l.hour && l.hour.sent) || 0}`, C.fg, "in · out"]);
    }
    const step = Math.min(185, (W - 36) / stats.length);
    stats.forEach(([h, v, col, sub], i) => {
      const x = 18 + i * step;
      g.textAlign = "left";
      g.fillStyle = C.muted;
      g.font = `600 ${compactH ? 9.5 : 10.5}px "Segoe UI", sans-serif`;
      g.fillText(h, x, compactH ? 18 : 24);
      g.fillStyle = col;
      g.font = `600 ${compactH ? 20 : 26}px "Segoe UI", sans-serif`;
      g.fillText(v, x, compactH ? 40 : 52);
      if (!compactH) {
        g.fillStyle = C.dim;
        g.font = "10.5px 'Segoe UI', sans-serif";
        g.fillText(sub, x, 68);
      }
    });

    // Bottom 60-min chart
    const s = l.series || [];
    const hasSeries = s.some(([a, b]) => a > 0 || b > 0);
    const chartH = compactH ? 52 : 84;
    const cy0 = H - chartH - 14, cy1 = H - 14, mid = (cy0 + cy1) / 2;
    const x0 = compactW ? 64 : 100, x1 = W - 16;
    const top = Math.max(1, ...s.flat()), bw = (x1 - x0) / Math.max(s.length, 1);
    g.fillStyle = C.muted;
    g.font = "600 9.5px 'Segoe UI', sans-serif";
    g.textAlign = "left";
    g.fillText("LAST 60M", 16, cy0 - 5);
    if (hasSeries) {
      s.forEach(([a, b], i) => {
        const x = x0 + i * bw, fade = 0.35 + (0.65 * (i + 1)) / Math.max(s.length, 1);
        if (a) { const h = ((mid - cy0 - 3) * a) / top; g.globalAlpha = fade; g.fillStyle = C.msgIn; g.fillRect(x + 1, mid - h, Math.max(1, bw - 2), h); }
        if (b) { const h = ((cy1 - mid - 3) * b) / top; g.globalAlpha = fade; g.fillStyle = C.msgOut; g.fillRect(x + 1, mid + 1, Math.max(1, bw - 2), h); }
      });
      g.globalAlpha = 1;
      g.textAlign = "right";
      g.fillStyle = C.msgIn; g.fillText(`msgs in ${top}`, x0 - 8, mid - 8);
      g.fillStyle = C.msgOut; g.fillText("msgs out", x0 - 8, mid + 16);
    } else {
      g.globalAlpha = 1;
      g.strokeStyle = C.grid;
      g.beginPath(); g.moveTo(16, mid); g.lineTo(x1, mid); g.stroke();
      g.fillStyle = C.dim;
      g.font = "11px 'Segoe UI', sans-serif";
      g.fillText("No messages in the last 60 minutes.", 16, Math.min(H - 18, mid + 18));
    }

    // Live ticker (only when wide enough and traffic/peers exist)
    liveTickerHits = [];
    if (!compactW && ((l.recent || []).length > 0 || peers.length > 0)) {
      const tx = W - tickerWidth(W) + 10;
      const rightPad = 14;
      let y = 108;
      g.textAlign = "left";
      g.fillStyle = C.accent;
      g.font = "600 10.5px 'Segoe UI', sans-serif";
      g.fillText("LIVE", tx, 90);
      const sym = { in: ["▼", C.in], out: ["▲", C.out], delivered: ["✉", C.msgIn], sent: ["➤", C.msgOut], drop: ["✕", C.bad], up: ["●", C.good], down: ["○", C.warn], refused: ["⊘", C.bad] };
      const rows = [];
      for (const e of [...(l.recent || [])].reverse()) {
        if (y > cy0 - 16) break;
        if (!showSignals && (isSignalEvent(e) || ((e.kind === "in" || e.kind === "out") && e.op !== "msg"))) continue;
        const [sy, col] = sym[e.kind] || ["·", C.muted], who = label(e.peer || "");
        if (trafficFilter && e.cell !== trafficFilter.name && who !== trafficFilter.name) continue;
        const what = {
          in: `${e.cell} ← ${who}`, out: `${e.cell} → ${who}`, delivered: `msg for ${e.cell} ← ${who}`,
          sent: `${e.cell} → ${who}`, drop: `${e.cell} dropped ${e.why}`, up: `${e.cell} up ${who}`, down: `${e.cell} down ${who}`, refused: `${e.cell} refused ${who}`,
        }[e.kind] || e.kind;
        const tsText = new Date(e.t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
        const fullText = what + (e.op ? " · " + e.op : "");
        rows.push({ y, tsText, sy, col, fullText });
        y += 18;
      }
      g.font = "10px Consolas, monospace";
      let maxTimeW = g.measureText("00:00:00").width;
      for (const row of rows) {
        const w = g.measureText(row.tsText).width;
        if (w > maxTimeW) maxTimeW = w;
      }
      g.font = "11px sans-serif";
      let maxSymW = 10;
      for (const row of rows) {
        const w = g.measureText(row.sy).width;
        if (w > maxSymW) maxSymW = w;
      }
      const symX = tx + Math.ceil(maxTimeW) + 10;
      const textX = symX + Math.ceil(maxSymW) + 7;
      const maxTextW = Math.max(0, W - rightPad - textX);
      for (const row of rows) {
        g.fillStyle = C.dim;
        g.font = "10px Consolas, monospace";
        g.fillText(row.tsText, tx, row.y);
        g.fillStyle = row.col;
        g.font = "11px sans-serif";
        g.fillText(row.sy, symX, row.y);
        g.fillStyle = C.fg;
        g.font = "11px 'Segoe UI', sans-serif";
        const fitted = fitText(row.fullText, maxTextW);
        if (fitted.text) g.fillText(fitted.text, textX, row.y);
        liveTickerHits.push({ x: tx, y: row.y - 12, w: Math.max(0, W - rightPad - tx), h: 16, text: `${row.tsText} · ${row.fullText}` });
      }
    }
  }

  function hitTest(clientX, clientY) {
    const r = cv.getBoundingClientRect();
    const px = clientX - r.left, py = clientY - r.top;
    for (const [k, [x, y, rad]] of nodes) {
      if (k === "@host") continue;
      if (Math.hypot(px - x, py - y) <= rad + 10) {
        return { kind: k.startsWith("c:") ? "cell" : "peer", name: k.slice(2) };
      }
    }
    return null;
  }

  cv.addEventListener("click", (e) => {
    const hit = hitTest(e.clientX, e.clientY);
    if (hit) selectEntity({ kind: hit.kind, id: hit.name }, true);
  });
  cv.addEventListener("mousemove", (e) => {
    const hit = hitTest(e.clientX, e.clientY);
    if (hit) {
      cv.style.cursor = "pointer";
      if (cv.title) cv.title = "";
      return;
    }
    cv.style.cursor = "default";
    const r = cv.getBoundingClientRect();
    const px = e.clientX - r.left, py = e.clientY - r.top;
    const rowHit = liveTickerHits.find((h) => px >= h.x && px <= h.x + h.w && py >= h.y && py <= h.y + h.h);
    const nextTitle = rowHit ? rowHit.text : "";
    if (cv.title !== nextTitle) cv.title = nextTitle;
  });
  cv.addEventListener("mouseleave", () => {
    if (cv.title) cv.title = "";
  });

  if (typeof ResizeObserver !== "undefined") {
    new ResizeObserver(() => resize()).observe($("#view-traffic"));
  }
  window.addEventListener("resize", resize);
  syncAnim();
  return { resize, layout, take, hitTest, syncAnim };
})();

// ---- Phase 2 (trial 11 / Feedback 19): Sidebar scopes, Cells|Chats tabs, Back stack & Traffic V2
let trafficScopeMesh = null; // null = This computer, string = mesh_id
let trafficScopeCell = "";
let trafficMode = "list"; // "list" | "map"
const trafficBackStack = [];
let trafficRowsHovered = false;
let trafficFrozenOrder = [];
let trafficMapPinned = -1;
let trafficMapHover = -1;
let trafficMapNodes = [];
let trafficMapRows = [];

function applySidebarListVisibility(signedIn = !(snap && isSignedIn(snap.me) === false)) {
  const show = !!signedIn;
  const cellsHead = $("#l4-rail-cells-head");
  const chatsHead = $("#l4-rail-chats-head");
  if (layout4Enabled()) {
    const cellsTree = $("#sidebar-tree");
    const chatsDiv = $("#cs-chats-divider");
    const chatsBar = $("#cs-sidebar-bar");
    const chatsTree = $("#chat-sidebar-tree");
    const searchWrap = document.querySelector(".sidebar-search-wrap");
    const sidebarDiv = document.querySelector(".sidebar-divider");
    if (searchWrap) searchWrap.hidden = false;
    if (sidebarDiv) sidebarDiv.hidden = false;
    if (cellsHead) cellsHead.hidden = false;
    if (chatsHead) chatsHead.hidden = false;
    if (cellsTree) cellsTree.hidden = false;
    if (cellsTree && !show) {
      cellsTree.replaceChildren(domEl("div", { class: "tree-empty", text: "Sign in to see your cells." }));
    }
    if (chatsDiv) chatsDiv.hidden = true;
    if (chatsBar) chatsBar.hidden = true;
    if (chatsTree) chatsTree.hidden = false;
    return;
  }
  if (cellsHead) cellsHead.hidden = true;
  if (chatsHead) chatsHead.hidden = true;
  const showChats = sidebarKind === "chats";
  const showCells = !showChats;
  const cellsTree = $("#sidebar-tree");
  const chatsDiv = $("#cs-chats-divider");
  const chatsBar = $("#cs-sidebar-bar");
  const chatsTree = $("#chat-sidebar-tree");
  const searchWrap = document.querySelector(".sidebar-search-wrap");
  const sidebarDiv = document.querySelector(".sidebar-divider");
  if (searchWrap) searchWrap.hidden = false;
  if (sidebarDiv) sidebarDiv.hidden = false;
  if (cellsTree) cellsTree.hidden = !showCells;
  if (cellsTree && showCells && !show) {
    cellsTree.replaceChildren(domEl("div", { class: "tree-empty", text: "Sign in to see your cells." }));
  }
  if (chatsDiv) chatsDiv.hidden = !showChats;
  if (chatsBar) chatsBar.hidden = !showChats;
  if (chatsTree) {
    const collapsed = showChats &&
      typeof window !== "undefined" &&
      window.A4SXSidebarMenu &&
      typeof window.A4SXSidebarMenu.isChatsCollapsed === "function"
      ? !!window.A4SXSidebarMenu.isChatsCollapsed()
      : false;
    chatsTree.hidden = !showChats || collapsed;
  }
}
if (typeof window !== "undefined") {
  window.A4SXApplySidebarListVisibility = applySidebarListVisibility;
}

function setSidebarKind(kind, focusActive = false) {
  sidebarKind = kind === "chats" ? "chats" : "cells";
  const showChats = sidebarKind === "chats";
  applySidebarListVisibility();
  for (const btn of $$("#sidebar-kind-tabs [data-sidebar-kind]")) {
    const active = btn.dataset.sidebarKind === sidebarKind;
    btn.classList.toggle("on", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
    btn.setAttribute("aria-pressed", active ? "true" : "false");
    btn.setAttribute("tabindex", active ? "0" : "-1");
    if (active && focusActive && typeof btn.focus === "function") {
      try { btn.focus(); } catch (_) {}
    }
  }
  if (!showChats && !(snap && isSignedIn(snap.me) === false)) {
    renderSidebarTree();
  }
  if (showChats && typeof window !== "undefined" && window.A4SXSidebarMenu && typeof window.A4SXSidebarMenu.syncStatus === "function") {
    window.A4SXSidebarMenu.syncStatus();
  }
}

function updateTrafficBackBtn() {
  const btn = $("#traffic-back-btn");
  if (btn) btn.disabled = trafficBackStack.length === 0;
}

function pushTrafficNavState(activeLabel = "") {
  const viewEl = $("#view-traffic");
  const leftEl = $("#cs-sidebar-scroll");
  trafficBackStack.push({
    view: currentView,
    scopeMesh: trafficScopeMesh,
    scopeCell: trafficScopeCell,
    mode: trafficMode,
    scrollTop: viewEl ? viewEl.scrollTop : 0,
    leftScrollTop: leftEl ? leftEl.scrollTop : 0,
    activeLabel: String(activeLabel || (document.activeElement && document.activeElement.textContent) || "").trim(),
  });
  if (trafficBackStack.length > 40) trafficBackStack.shift();
  updateTrafficBackBtn();
}

function popTrafficNavState() {
  const detailPanel = document.getElementById("cs-chat-detail");
  const appShell = document.getElementById("app-shell");
  const chatDetailOpen = Boolean((detailPanel && !detailPanel.hidden) || (appShell && appShell.classList.contains("cs-chat-detail-open")));
  if (chatDetailOpen && typeof window.A4SXCloseChatDetail === "function") {
    window.A4SXCloseChatDetail();
    return true;
  }
  if (!trafficBackStack.length) return false;
  const prev = trafficBackStack.pop();
  updateTrafficBackBtn();
  trafficScopeMesh = prev.scopeMesh != null ? prev.scopeMesh : null;
  trafficScopeCell = prev.scopeCell || "";
  trafficMode = prev.mode === "map" ? "map" : "list";
  trafficMapPinned = -1;
  trafficMapHover = -1;
  trafficFrozenOrder = [];
  if (prev.scopeMesh) meshSel = prev.scopeMesh;
  renderSidebarScopes();
  renderSidebarTree();
  if (prev.view && prev.view !== currentView) {
    switchView(prev.view);
  } else {
    renderTrafficV2();
  }
  const viewEl = $("#view-traffic");
  const leftEl = $("#cs-sidebar-scroll");
  if (viewEl && typeof prev.scrollTop === "number") viewEl.scrollTop = prev.scrollTop;
  if (leftEl && typeof prev.leftScrollTop === "number") leftEl.scrollTop = prev.leftScrollTop;
  if (prev.activeLabel) {
    const candidates = [...$$("#view-traffic button, #sidebar-scopes button, #sidebar-tree .tree-row")];
    const match = candidates.find((el) => (el.textContent || "").trim() === prev.activeLabel);
    if (match && typeof match.focus === "function") {
      match.focus({ preventScroll: true });
      return true;
    }
  }
  const titleEl = $("#traffic-scope-title");
  if (titleEl && typeof titleEl.focus === "function") titleEl.focus({ preventScroll: true });
  return true;
}

function renderSidebarScopes(presSnapArg) {
  const wrap = $("#sidebar-scopes");
  if (!wrap) return;
  const presSnap = presSnapArg || presenceSnapshot(snap, live);
  const meshes = snap ? meshesOf(snap) : [];
  const localCells = presSnap.localCells;
  const localOnline = presSnap.unavailable ? 0 : localCells.filter((c) => presSnap.isCellOnline(c, c) === true).length;
  const activeMesh = currentView === "traffic" ? trafficScopeMesh : (currentView === "mesh" ? (meshSel || null) : null);
  const localActive = activeMesh === null && !trafficScopeCell;
  const localParent = activeMesh === null && !!trafficScopeCell && currentView === "traffic";
  const localCountText = (!snap || presSnap.unavailable) ? "—" : `${localOnline} / ${localCells.length}`;
  const localCountTitle = !snap ? "Unavailable" : (presSnap.unavailable ? "Status unavailable" : `${localOnline} online / ${localCells.length} total`);

  const nodes = [
    domEl("button", {
      type: "button",
      class: "sidebar-scope-btn" + (localActive ? " on" : "") + (localParent ? " has-parent" : ""),
      dataset: { scopeMesh: "__local__" },
      "aria-current": localActive ? "true" : "false",
      "aria-label": presSnap.unavailable ? "This computer, Status unavailable" : null,
    },
      domEl("span", { class: "sidebar-scope-label", text: "This computer" }),
      domEl("span", { class: "sidebar-scope-count", title: localCountTitle, text: localCountText })
    ),
  ];

  if (meshes.length || !snap) {
    nodes.push(
      domEl("div", { class: "sidebar-scope-heading" },
        domEl("span", { text: "Meshes" }),
        domEl("small", { text: presSnap.unavailable ? "Status unavailable" : "Online / total" })
      )
    );
  }
  const localByMeshName = presSnap.localByMeshName;
  for (const m of meshes) {
    const mid = m.mesh_id;
    const mName = meshDisplayName(m);
    const deferred = isMeshPeersDeferred(mid, snap);
    const roster = allMeshCells(mid, snap);
    let onlineCnt = 0;
    if (!presSnap.unavailable) {
      for (const c of roster) {
        const lc = sameLocalCell(localByMeshName.get(meshCellKey(c.mesh_id || mid, c.name)), c);
        if (presSnap.isCellOnline(c, lc) === true) onlineCnt++;
      }
    }
    const isSel = activeMesh === mid && !(currentView === "traffic" && trafficScopeCell);
    const isParent = currentView === "traffic" && activeMesh === mid && !!trafficScopeCell;
    const countText = (!snap || deferred || presSnap.unavailable) ? "—" : `${onlineCnt} / ${roster.length}`;
    const countTitle = deferred ? "Open to load its cells." : (presSnap.unavailable ? "Status unavailable" : countText);
    nodes.push(
      domEl("button", {
        type: "button",
        class: "sidebar-scope-btn" + (isSel ? " on" : "") + (isParent ? " has-parent" : ""),
        dataset: { scopeMesh: mid },
        "aria-current": isSel ? "true" : "false",
        "aria-label": presSnap.unavailable ? `${mName}, Status unavailable` : null,
      },
        domEl("span", { class: "sidebar-scope-label", text: mName }),
        domEl("span", { class: "sidebar-scope-count", title: countTitle, text: countText })
      )
    );
  }
  wrap.replaceChildren(...nodes);
}

function trafficQueuedCount(cellName) {
  if (!live || !live.proxies || !cellName) return 0;
  const ps = live.proxies[cellName];
  if (!ps || !ps.reachable) return 0;
  return (Number(ps.unread_count) || 0)
    + (Number(ps.waiting_reply_count) || 0)
    + (Number(ps.pending_sends_count) || 0);
}

function trafficScopeInfo() {
  const s = snap;
  const presSnap = presenceSnapshot(s, live);
  const localCells = presSnap.localCells;
  const localByMeshName = presSnap.localByMeshName;
  const meshes = s ? meshesOf(s) : [];
  const toNode = (c, meshID) => {
    const name = String(c.name || "");
    const resolvedMeshID = meshID || c.mesh_id || "";
    const lc = sameLocalCell(localByMeshName.get(meshCellKey(resolvedMeshID, name)), c);
    const isLocal = !!c.local || !!lc;
    const isOwnerUnknown = !isLocal && (c.owner_unknown === true || c.own === null);
    const isOwn = isOwnerUnknown ? null : c.own !== false;
    const online = presSnap.unavailable ? false : (presSnap.isCellOnline(c, lc) === true);
    const groupKey = isLocal ? "this_computer" : (isOwnerUnknown ? "owner_unknown" : (isOwn === false ? "other_members" : "my_other"));
    const groupOrder = groupKey === "this_computer" ? 0 : (groupKey === "my_other" ? 1 : (groupKey === "other_members" ? 2 : 3));
    return { name, meshID: resolvedMeshID, local: isLocal, own: isOwn, owner_unknown: isOwnerUnknown, online, groupKey, groupOrder };
  };

  if (trafficScopeMesh) {
    const mesh = meshes.find((m) => m.mesh_id === trafficScopeMesh) || null;
    const allCells = mesh ? allMeshCells(mesh.mesh_id, s).map((c) => toNode(c, mesh.mesh_id)) : [];
    const cellNode = trafficScopeCell ? (allCells.find((c) => c.name === trafficScopeCell) || null) : null;
    return {
      isLocal: false,
      isCell: !!trafficScopeCell,
      mesh,
      meshName: mesh ? meshDisplayName(mesh) : trafficScopeMesh,
      cellName: trafficScopeCell,
      cellNode,
      allCells,
      cells: cellNode ? [cellNode] : allCells,
      onlineCount: allCells.filter((c) => c.online).length,
    };
  }

  const allLocal = localCells.map((c) => toNode(Object.assign({ local: true }, c), c.mesh_id || ""));
  const cellNode = trafficScopeCell ? (allLocal.find((c) => c.name === trafficScopeCell) || null) : null;
  return {
    isLocal: true,
    isCell: !!trafficScopeCell,
    mesh: null,
    meshName: "This computer",
    cellName: trafficScopeCell,
    cellNode,
    allCells: allLocal,
    cells: cellNode ? [cellNode] : allLocal,
    onlineCount: allLocal.filter((c) => c.online).length,
  };
}

function trafficNodeKey(meshID, name) {
  return `${String(meshID || "")}\u0000${String(name || "")}`;
}

function trafficFilteredPairs(scope) {
  const raw = (live && Array.isArray(live.pairs)) ? live.pairs : [];
  const scopeSet = new Set(scope.allCells.map((c) => c.name));
  const localPairSet = new Set(scope.allCells.map((c) => trafficNodeKey(c.meshID, c.name)));
  const wantMeshID = scope.mesh ? String(scope.mesh.mesh_id || "") : "";
  if (!scope.isLocal && !scope.isCell && scopeSet.size === 0) return [];
  const out = [];
  for (const r of raw) {
    const from = String((r && r.from) || "");
    const to = String((r && r.to) || "");
    const meshID = String((r && r.mesh_id) || "");
    const sent = Number(r && r.sent) || 0;
    if (!from || !to || sent <= 0) continue;
    if (!scope.isLocal && wantMeshID) {
      // Strict mesh filter: if a pair carries no mesh_id or a different mesh_id, never show it here.
      if (!meshID || meshID !== wantMeshID) continue;
    }
    if (scope.isCell) {
      if (from !== scope.cellName && to !== scope.cellName) continue;
    } else if (scope.isLocal) {
      // Strict (mesh_id, cell_name) match: a remote namesake in another mesh contributes no local row.
      if (!localPairSet.has(trafficNodeKey(meshID, from)) && !localPairSet.has(trafficNodeKey(meshID, to))) continue;
    } else if (scopeSet.size > 0 && !scopeSet.has(from) && !scopeSet.has(to)) {
      continue;
    }
    out.push({ mesh_id: meshID, from, to, sent });
  }
  return out;
}

function trafficDrillCell(cellName, sourceLabel, rowMeshID) {
  if (!cellName) return;
  pushTrafficNavState(sourceLabel || cellName);
  const explicitMeshID = String(rowMeshID || "");
  if (explicitMeshID) {
    trafficScopeMesh = explicitMeshID;
  } else if (!trafficScopeMesh) {
    const cRec = cellIndex.get(cellName);
    if (cRec && cRec.mesh_id) {
      trafficScopeMesh = cRec.mesh_id;
    }
  }
  trafficScopeCell = cellName;
  trafficMapPinned = -1;
  trafficMapHover = -1;
  trafficFrozenOrder = [];
  renderSidebarScopes();
  renderSidebarTree();
  renderTrafficV2();
  const titleEl = $("#traffic-scope-title");
  if (titleEl && typeof titleEl.focus === "function") titleEl.focus({ preventScroll: true });
  announceSR(`${cellName} Traffic`);
}

function renderTrafficMapDetail(idx) {
  const detail = $("#traffic-map-detail");
  if (!detail) return;
  const activeIdx = idx >= 0 ? idx : trafficMapPinned;
  const nodes = trafficMapNodes;
  const rows = trafficMapRows;
  const picked = activeIdx >= 0 && activeIdx < nodes.length ? nodes[activeIdx] : null;
  const nr = (i) => String(i + 1).padStart(2, "0");

  const headPicked = $("#traffic-map-head-picked");
  if (headPicked) {
    if (picked) {
      const qCnt = trafficQueuedCount(picked.name);
      headPicked.hidden = false;
      headPicked.replaceChildren(
        domEl("span", { class: "traffic-v2-barhead-node", text: `${nr(activeIdx)} · ${picked.name}` }),
        qCnt > 0
          ? domEl("span", { class: "traffic-v2-wait-badge", text: `${qCnt} waiting` })
          : domEl("span", { class: "traffic-v2-barhead-queue", text: "0 waiting" })
      );
    } else {
      headPicked.hidden = true;
      headPicked.replaceChildren();
    }
  }

  if (picked) {
    const groupLabel = (MESH_CELL_GROUPS.find((g) => g.key === picked.groupKey) || { label: "Owner unknown" }).label;
    const pickedMesh = String(picked.meshID || "");
    const related = rows.filter((r) => String(r.mesh_id || "") === pickedMesh && (r.from === picked.name || r.to === picked.name));
    const meshObj = pickedMesh && snap ? meshesOf(snap).find((m) => m.mesh_id === pickedMesh) : null;
    const meshLabel = pickedMesh ? (meshObj ? meshDisplayName(meshObj) : pickedMesh) : "";
    const kids = [
      domEl("div", { class: "traffic-v2-map-detail-head" },
        domEl("strong", { text: `${nr(activeIdx)} · ${picked.name}` }),
        domEl("button", {
          type: "button",
          class: "btn btn-sm btn-ghost",
          "aria-label": "Clear selection",
          text: "×",
          onclick: () => {
            trafficMapPinned = -1;
            trafficMapHover = -1;
            updateTrafficMapHighlight(-1);
          },
        })
      ),
      domEl("div", { class: "traffic-v2-map-meta", text: `${groupLabel}${meshLabel ? ` · ${meshLabel}` : ""} · ${picked.online ? "Online" : "Offline"}` }),
    ];
    const qCnt = trafficQueuedCount(picked.name);
    kids.push(domEl("div", { class: "traffic-v2-map-meta" },
      qCnt > 0
        ? domEl("span", { class: "traffic-v2-wait-badge", text: `${qCnt} waiting` })
        : domEl("span", { text: "0 waiting" })
    ));
    if (related.length) {
      for (const r of related) {
        kids.push(
          domEl("div", { class: "traffic-v2-route" },
            domEl("div", { class: "traffic-v2-route-dir", text: `${r.from} → ${r.to}` }),
            domEl("div", { class: "traffic-v2-route-sent", text: `${r.sent} sent` })
          )
        );
      }
    } else {
      kids.push(domEl("p", { class: "traffic-v2-map-note", text: "No matching messages." }));
    }
    kids.push(
      domEl("button", {
        type: "button",
        class: "btn btn-sm btn-primary",
        text: "Open cell →",
        onclick: () => trafficDrillCell(picked.name, `Open cell ${picked.name}`, pickedMesh),
      })
    );
    detail.replaceChildren(...kids);
    return;
  }

  const kids = [domEl("h4", { text: `Cells · ${nodes.length}` })];
  for (const gm of MESH_CELL_GROUPS) {
    const part = nodes.map((n, i) => ({ n, i })).filter((x) => x.n.groupKey === gm.key);
    if (!part.length) continue;
    const range = part.length > 1 ? `${nr(part[0].i)}–${nr(part[part.length - 1].i)}` : nr(part[0].i);
    kids.push(
      domEl("div", { class: "traffic-v2-key" },
        domEl("b", { text: range }),
        domEl("span", { text: gm.label })
      )
    );
  }
  kids.push(domEl("p", { class: "traffic-v2-map-note", text: "Thicker lines mean more messages. ! marks a cell with waiting messages. A dotted circle is offline." }));
  const waits = nodes.map((n, i) => ({ n, i, q: trafficQueuedCount(n.name) })).filter((x) => x.q > 0);
  if (waits.length) {
    kids.push(domEl("strong", { text: "Waiting for a cell" }));
    for (const w of waits) {
      kids.push(
        domEl("div", { class: "traffic-v2-route" },
          domEl("span", { text: `${nr(w.i)} · ${w.n.name}` }),
          domEl("span", { class: "traffic-v2-wait-badge", text: String(w.q) })
        )
      );
    }
  } else if (rows.length) {
    kids.push(domEl("strong", { text: "Most active" }));
    for (const r of rows.slice(0, 2)) {
      kids.push(
        domEl("div", { class: "traffic-v2-route" },
          domEl("div", { class: "traffic-v2-route-dir", text: `${r.from} → ${r.to}` }),
          domEl("div", { class: "traffic-v2-route-sent", text: `${r.sent} sent` })
        )
      );
    }
  }
  kids.push(domEl("div", { class: "traffic-v2-map-meta", text: "Choose a cell to trace its messages." }));
  detail.replaceChildren(...kids);
}

function updateTrafficMapHighlight(hoverIdx) {
  const activeIdx = hoverIdx >= 0 ? hoverIdx : trafficMapPinned;
  const activeNode = activeIdx >= 0 && activeIdx < trafficMapNodes.length ? trafficMapNodes[activeIdx] : null;
  const activeMesh = activeNode ? String(activeNode.meshID || "") : "";
  const linked = new Set(activeNode ? [trafficNodeKey(activeNode.meshID, activeNode.name)] : []);
  const many = trafficMapNodes.length > 6;
  const svg = $("#traffic-map-svg-wrap svg");
  if (svg) {
    for (const w of svg.querySelectorAll(".traffic-v2-wire")) {
      const wm = w.getAttribute("data-mesh-id") || "";
      const from = w.getAttribute("data-from") || "";
      const to = w.getAttribute("data-to") || "";
      const on = activeNode && wm === activeMesh && (from === activeNode.name || to === activeNode.name);
      if (on) { linked.add(trafficNodeKey(wm, from)); linked.add(trafficNodeKey(wm, to)); }
      w.style.opacity = activeNode ? (on ? "1" : "0.08") : (many ? "0.34" : "0.68");
    }
    for (const el of svg.querySelectorAll(".traffic-v2-node")) {
      const k = Number(el.getAttribute("data-index"));
      const nk = trafficNodeKey(el.getAttribute("data-mesh-id") || "", el.getAttribute("data-cell") || "");
      el.style.opacity = activeNode && !linked.has(nk) ? "0.32" : "1";
      el.classList.toggle("picked", k === activeIdx);
      el.setAttribute("aria-pressed", k === trafficMapPinned ? "true" : "false");
    }
  }
  renderTrafficMapDetail(activeIdx);
}

function renderTrafficMap(scope, rows, maxSent) {
  const svgWrap = $("#traffic-map-svg-wrap");
  if (!svgWrap) return;
  const byKey = new Map();
  for (const c of scope.allCells) {
    byKey.set(trafficNodeKey(c.meshID, c.name), c);
  }
  for (const r of rows) {
    const rMesh = String(r.mesh_id || "");
    const fk = trafficNodeKey(rMesh, r.from);
    if (!byKey.has(fk)) {
      byKey.set(fk, { name: r.from, meshID: rMesh, local: false, own: null, owner_unknown: true, online: false, groupKey: "owner_unknown", groupOrder: 3 });
    }
    const tk = trafficNodeKey(rMesh, r.to);
    if (!byKey.has(tk)) {
      byKey.set(tk, { name: r.to, meshID: rMesh, local: false, own: null, owner_unknown: true, online: false, groupKey: "owner_unknown", groupOrder: 3 });
    }
  }
  const nodes = [...byKey.values()].sort((a, b) => a.groupOrder - b.groupOrder || a.name.localeCompare(b.name) || String(a.meshID || "").localeCompare(String(b.meshID || "")));
  trafficMapNodes = nodes;
  trafficMapRows = rows;
  if (trafficMapPinned >= nodes.length) trafficMapPinned = -1;

  const SVG_NS = "http://www.w3.org/2000/svg";
  const svgEl = (tag, attrs = {}, text = null) => {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v !== null && v !== undefined) el.setAttribute(k, String(v));
    }
    if (text !== null) el.textContent = String(text);
    return el;
  };

  const svg = svgEl("svg", {
    viewBox: "0 0 500 408",
    class: "traffic-v2-map-svg",
    role: "img",
    "aria-label": "Message connections in the last minute",
  });

  const many = nodes.length > 6;
  const presentGroups = MESH_CELL_GROUPS.filter((g) => nodes.some((n) => n.groupKey === g.key));
  const units = Math.max(1, nodes.length + presentGroups.length * 0.85);
  const step = (Math.PI * 2) / units;
  const pt = (a, r) => [250 + Math.cos(a) * r, 204 + Math.sin(a) * r];
  const pos = new Map();
  let angle = -Math.PI / 2 - 0.45;
  const nr = (i) => String(i + 1).padStart(2, "0");

  const arcLayer = svgEl("g");
  const wireLayer = svgEl("g");
  const nodeLayer = svgEl("g");
  svg.appendChild(arcLayer);
  svg.appendChild(wireLayer);
  svg.appendChild(nodeLayer);

  for (const gm of presentGroups) {
    const part = nodes.map((n, i) => ({ n, i })).filter((x) => x.n.groupKey === gm.key);
    if (!part.length) continue;
    const startA = angle - step * 0.29;
    const endA = angle + step * (part.length - 0.71);
    const rad = many ? 190 : 143;
    const [sx, sy] = pt(startA, rad);
    const [ex, ey] = pt(endA, rad);
    const largeArc = endA - startA > Math.PI ? 1 : 0;
    arcLayer.appendChild(svgEl("path", {
      d: `M${sx.toFixed(1)} ${sy.toFixed(1)} A${rad} ${rad} 0 ${largeArc} 1 ${ex.toFixed(1)} ${ey.toFixed(1)}`,
      fill: "none",
      stroke: "var(--muted)",
      opacity: "0.45",
      "stroke-width": "3",
      "stroke-linecap": "round",
    }));

    for (const item of part) {
      const c = item.n;
      const idx = item.i;
      const cMesh = String(c.meshID || "");
      const [x, y] = pt(angle, many ? 169 : 120);
      pos.set(trafficNodeKey(cMesh, c.name), [x, y]);
      const [tx, ty] = pt(angle, 178);
      const qCnt = trafficQueuedCount(c.name);
      const gNode = svgEl("g", {
        transform: `translate(${x.toFixed(1)} ${y.toFixed(1)})`,
        class: "traffic-v2-node",
        "data-index": idx,
        "data-cell": c.name,
        "data-mesh-id": cMesh,
        role: "button",
        tabindex: idx === 0 ? "0" : "-1",
        "aria-pressed": idx === trafficMapPinned ? "true" : "false",
        "aria-label": `${c.name}${cMesh ? ` (${cMesh})` : ""}, ${qCnt} waiting, ${gm.label}, ${c.online ? "online" : "offline"}`,
      });
      gNode.appendChild(svgEl("circle", {
        r: "14",
        class: "traffic-v2-node-ring",
        fill: "var(--bg-card)",
        stroke: qCnt > 0 ? "var(--warn)" : (c.online ? "var(--accent)" : "var(--muted)"),
        "stroke-width": "1.7",
        "stroke-dasharray": c.online ? null : "3 3",
      }));
      gNode.appendChild(svgEl("text", {
        "text-anchor": "middle",
        y: "4.5",
        class: "traffic-v2-node-num",
        "font-size": "13",
        "font-weight": "600",
      }, nr(idx)));
      if (qCnt > 0) {
        // Place the waiting badge radially outward on a contrasting disc, clear of interior edge wires.
        const bx = (22 * Math.cos(angle)).toFixed(1);
        const by = (22 * Math.sin(angle)).toFixed(1);
        const badge = svgEl("g", { transform: `translate(${bx} ${by})` });
        badge.appendChild(svgEl("circle", { cx: "0", cy: "0", r: "8.5", fill: "var(--warn)", stroke: "var(--bg-card)", "stroke-width": "2" }));
        badge.appendChild(svgEl("text", {
          y: "4",
          "text-anchor": "middle",
          fill: "var(--on-warn-solid)",
          "font-weight": "bold",
          "font-size": "12",
        }, "!"));
        gNode.appendChild(badge);
      }
      if (!many) {
        const lx = Math.max(69, Math.min(431, tx)) - x;
        const ly = ty - y + 5;
        gNode.appendChild(svgEl("text", {
          "text-anchor": "middle",
          class: "traffic-v2-node-name",
          "font-size": "14",
          "font-weight": "600",
          x: lx.toFixed(1),
          y: ly.toFixed(1),
        }, c.name));
      }

      gNode.addEventListener("mouseenter", () => {
        trafficMapHover = idx;
        updateTrafficMapHighlight(idx);
      });
      gNode.addEventListener("mouseleave", () => {
        trafficMapHover = -1;
        if (!gNode.matches(":focus-visible")) updateTrafficMapHighlight(-1);
      });
      gNode.addEventListener("focus", () => {
        for (const el of nodeLayer.querySelectorAll(".traffic-v2-node")) {
          el.setAttribute("tabindex", el === gNode ? "0" : "-1");
        }
        updateTrafficMapHighlight(idx);
      });
      gNode.addEventListener("blur", (ev) => {
        if (!ev.relatedTarget || !ev.relatedTarget.closest("#traffic-map-detail")) {
          updateTrafficMapHighlight(-1);
        }
      });
      gNode.addEventListener("click", () => {
        trafficMapPinned = trafficMapPinned === idx ? -1 : idx;
        updateTrafficMapHighlight(-1);
      });
      gNode.addEventListener("keydown", (ev) => {
        if (ev.key.startsWith("Arrow")) {
          ev.preventDefault();
          const items = [...nodeLayer.querySelectorAll(".traffic-v2-node")];
          const delta = (ev.key === "ArrowRight" || ev.key === "ArrowDown") ? 1 : -1;
          items[(idx + items.length + delta) % items.length].focus();
        } else if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          trafficMapPinned = trafficMapPinned === idx ? -1 : idx;
          updateTrafficMapHighlight(-1);
        }
      });
      nodeLayer.appendChild(gNode);
      angle += step;
    }
    angle += step * 0.85;
  }

  const rowEdgeSet = new Set(rows.map((r) => `${String(r.mesh_id || "")}\u0000${r.from}\u0000${r.to}`));
  for (const r of rows) {
    const rMesh = String(r.mesh_id || "");
    const p1 = pos.get(trafficNodeKey(rMesh, r.from));
    const p2 = pos.get(trafficNodeKey(rMesh, r.to));
    if (!p1 || !p2) continue;
    const [x, y] = p1;
    const [u, v] = p2;
    let cx = 250 + (x + u - 500) * 0.2;
    let cy = 204 + (y + v - 408) * 0.2;
    if (rowEdgeSet.has(`${rMesh}\u0000${r.to}\u0000${r.from}`)) {
      const dx = u - x;
      const dy = v - y;
      const len = Math.hypot(dx, dy) || 1;
      cx += (-dy / len) * 14;
      cy += (dx / len) * 14;
    }
    const w = 1.4 + (5 * r.sent) / Math.max(1, maxSent);
    wireLayer.appendChild(svgEl("path", {
      d: `M${x.toFixed(1)} ${y.toFixed(1)} Q${cx.toFixed(1)} ${cy.toFixed(1)} ${u.toFixed(1)} ${v.toFixed(1)}`,
      class: "traffic-v2-wire",
      "data-mesh-id": rMesh,
      "data-from": r.from,
      "data-to": r.to,
      fill: "none",
      stroke: "var(--accent)",
      "stroke-width": w.toFixed(2),
    }));
  }

  svgWrap.replaceChildren(svg);
  updateTrafficMapHighlight(trafficMapHover);
}

function trafficCellMeshLabel(cellName) {
  if (!cellName || !snap) return "";
  const meshes = meshesOf(snap);
  const meshByID = new Map(meshes.map((m) => [m.mesh_id, m]));
  const cRec = cellIndex.get(cellName);
  let meshID = cRec && cRec.mesh_id ? cRec.mesh_id : "";
  if (!meshID) {
    const lc = cellsOf(snap).find((c) => c.name === cellName);
    if (lc && lc.mesh_id) meshID = lc.mesh_id;
  }
  if (!meshID && snap.mesh_peers && typeof snap.mesh_peers === "object") {
    for (const [mid, list] of Object.entries(snap.mesh_peers)) {
      if (Array.isArray(list) && list.some((p) => p && p.name === cellName)) {
        meshID = mid;
        break;
      }
    }
  }
  if (!meshID) return "";
  const m = meshByID.get(meshID);
  return m ? meshDisplayName(m) : meshID;
}

function renderTrafficV2() {
  const eyebrow = $("#traffic-scope-eyebrow");
  const titleEl = $("#traffic-scope-title");
  const metricsEl = $("#traffic-metrics");
  const stateCard = $("#traffic-state-card");
  const stateTitle = $("#traffic-state-title");
  const stateSub = $("#traffic-state-sub");
  const retryBtn = $("#traffic-retry-btn");
  const overviewBtn = $("#traffic-overview-btn");
  const listPanel = $("#traffic-list-panel");
  const listRowsEl = $("#traffic-list-rows");
  const mapPanel = $("#traffic-map-panel");
  if (!metricsEl || !stateCard || !listPanel || !mapPanel) return;

  updateTrafficBackBtn();
  const scope = trafficScopeInfo();
  if (eyebrow) {
    eyebrow.textContent = scope.isCell
      ? (scope.isLocal ? "Local / Cell" : `${scope.meshName} / Cell`)
      : (scope.isLocal ? "Local" : "Mesh");
  }
  if (titleEl) {
    titleEl.textContent = scope.isCell ? scope.cellName : scope.meshName;
  }
  for (const btn of $$("#traffic-mode-switch [data-tmode]")) {
    const on = btn.dataset.tmode === trafficMode;
    btn.classList.toggle("on", on);
    btn.setAttribute("aria-pressed", on ? "true" : "false");
  }

  const unavailable = isPresenceUnavailable(snap, live);
  if (unavailable) {
    metricsEl.hidden = true;
    listPanel.hidden = true;
    mapPanel.hidden = true;
    stateCard.hidden = false;
    stateTitle.textContent = "Traffic data is unavailable right now.";
    stateSub.textContent = "The app can't read the traffic at the moment. Your cells may still be running.";
    if (retryBtn) retryBtn.hidden = false;
    if (overviewBtn) overviewBtn.hidden = true;
    return;
  }

  const rows = trafficFilteredPairs(scope);
  if (!rows.length) {
    metricsEl.hidden = true;
    listPanel.hidden = true;
    mapPanel.hidden = true;
    stateCard.hidden = false;
    if (retryBtn) retryBtn.hidden = true;
    if (overviewBtn) overviewBtn.hidden = false;
    if (!scope.allCells.length) {
      stateTitle.textContent = "No cells yet";
      stateSub.textContent = scope.isLocal
        ? "Add a chat to start seeing local traffic."
        : "Add a chat to this mesh to see its traffic.";
    } else if (scope.isCell && scope.cellNode && !scope.cellNode.online) {
      stateTitle.textContent = "Cell offline";
      stateSub.textContent = "Traffic will appear when this cell exchanges messages.";
    } else if (scope.allCells.some((c) => c.online)) {
      stateTitle.textContent = "No recent messages";
      stateSub.textContent = "Traffic will appear when cells exchange messages.";
    } else {
      stateTitle.textContent = "All cells offline";
      stateSub.textContent = "Traffic will appear when cells come online and exchange messages.";
    }
    return;
  }

  stateCard.hidden = true;
  metricsEl.hidden = false;

  const metricBox = (label, val, warn = false, titleText = "") => domEl("div", {
    class: "traffic-v2-metric",
    title: titleText || null,
    "aria-label": titleText ? `${label}: ${val}. ${titleText}` : null,
  },
    domEl("span", { class: "traffic-v2-metric-label", text: label }),
    domEl("b", { class: "traffic-v2-metric-val" + (warn ? " is-warn" : ""), text: String(val) })
  );

  if (scope.isLocal && !scope.isCell) {
    // Separate incoming and outgoing rates — never add them (avoids local-to-local double counting).
    const rateIn = Number(live && live.msg_rate_in) || 0;
    const rateOut = Number(live && live.msg_rate_out) || 0;
    metricsEl.replaceChildren(
      metricBox("Received / min", rateIn, false, "Messages received in the last 60 seconds (refreshes automatically)"),
      metricBox("Sent / min", rateOut, false, "Messages sent in the last 60 seconds (refreshes automatically)")
    );
  } else {
    const waiting = scope.cells.reduce((acc, c) => acc + trafficQueuedCount(c.name), 0);
    const firstLabel = scope.isCell ? "Cell" : "Online / total";
    const firstVal = scope.isCell
      ? (scope.cellNode && scope.cellNode.online ? "Online" : "Offline")
      : `${scope.onlineCount} / ${scope.allCells.length}`;
    metricsEl.replaceChildren(
      metricBox(firstLabel, firstVal),
      metricBox("Active routes", rows.length),
      metricBox(scope.isCell ? "Waiting for cell" : "Waiting for mesh", waiting, waiting > 0)
    );
  }

  const maxSent = Math.max(1, ...rows.map((r) => r.sent));

  if (trafficMode === "map") {
    listPanel.hidden = true;
    mapPanel.hidden = false;
    renderTrafficMap(scope, rows, maxSent);
    return;
  }

  mapPanel.hidden = true;
  listPanel.hidden = false;
  if (!listRowsEl) return;

  const rowKey = (r) => `${r.mesh_id || ""}\u0000${r.from}\u0000${r.to}`;
  let ordered = rows.slice();
  if (trafficRowsHovered && trafficFrozenOrder.length) {
    const orderIdx = new Map(trafficFrozenOrder.map((k, i) => [k, i]));
    ordered.sort((a, b) => {
      const ia = orderIdx.has(rowKey(a)) ? orderIdx.get(rowKey(a)) : 1e9;
      const ib = orderIdx.has(rowKey(b)) ? orderIdx.get(rowKey(b)) : 1e9;
      if (ia !== ib) return ia - ib;
      return b.sent - a.sent || (a.mesh_id || "").localeCompare(b.mesh_id || "") || a.from.localeCompare(b.from) || a.to.localeCompare(b.to);
    });
  } else {
    ordered.sort((a, b) => b.sent - a.sent || (a.mesh_id || "").localeCompare(b.mesh_id || "") || a.from.localeCompare(b.from) || a.to.localeCompare(b.to));
    trafficFrozenOrder = ordered.map(rowKey);
  }

  const showMeshTag = scope.isLocal && !scope.isCell;
  const meshNameForID = (mid) => {
    if (!mid) return "";
    const m = meshesOf(snap).find((x) => x.mesh_id === mid);
    return m ? meshDisplayName(m) : mid;
  };
  const makeEndpoint = (cellName, rowMeshID) => {
    const meshLabel = showMeshTag ? (meshNameForID(rowMeshID) || trafficCellMeshLabel(cellName)) : "";
    const btn = domEl("button", {
      type: "button",
      class: "traffic-v2-cell-link",
      title: meshLabel ? `Open ${cellName} (${meshLabel})` : `Open ${cellName}`,
      text: cellName,
      onclick: () => trafficDrillCell(cellName, cellName, rowMeshID),
    });
    if (!meshLabel) return btn;
    return domEl("span", { class: "traffic-v2-endpoint" },
      btn,
      domEl("span", { class: "traffic-v2-cell-mesh", text: meshLabel })
    );
  };

  const rowEls = ordered.map((r) => {
    const pct = Math.max(2, Math.round((100 * r.sent) / maxSent));
    const lane = domEl("span", { class: "traffic-v2-lane", "aria-hidden": "true" },
      domEl("span", { class: "traffic-v2-lane-track" },
        domEl("span", { class: "traffic-v2-lane-fill", style: `width:${pct}%` })
      ),
      domEl("span", { text: "→" })
    );
    return domEl("div", {
      class: "traffic-v2-pair traffic-v2-row",
      role: "listitem",
      "aria-label": `${r.sent} messages from ${r.from} to ${r.to}`,
    },
      makeEndpoint(r.from, r.mesh_id),
      lane,
      makeEndpoint(r.to, r.mesh_id),
      domEl("b", { class: "traffic-v2-sent-val", text: String(r.sent) })
    );
  });
  listRowsEl.replaceChildren(...rowEls);
}

(() => {
  const scopesEl = $("#sidebar-scopes");
  if (scopesEl) {
    scopesEl.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-scope-mesh]");
      if (!btn) return;
      const val = btn.dataset.scopeMesh;
      const nextMesh = val === "__local__" ? null : val;
      if (currentView === "traffic") {
        if (typeof window.A4SXCloseChatDetail === "function") window.A4SXCloseChatDetail();
        pushTrafficNavState(btn.textContent || "");
        trafficScopeMesh = nextMesh;
        trafficScopeCell = "";
        trafficMapPinned = -1;
        trafficMapHover = -1;
        trafficFrozenOrder = [];
        renderSidebarScopes();
        renderSidebarTree();
        renderTrafficV2();
        announceSR(`${nextMesh ? meshDisplayName(meshesOf(snap).find((m) => m.mesh_id === nextMesh) || { mesh_id: nextMesh }) : "This computer"} Traffic`);
      } else {
        trafficScopeMesh = nextMesh;
        trafficScopeCell = "";
        if (nextMesh) {
          meshSel = nextMesh;
          selectEntity({ kind: "mesh", id: nextMesh });
          switchMeshSubTab("cells");
          switchView("mesh");
        } else {
          switchView("home");
        }
        renderSidebarScopes();
        renderSidebarTree();
      }
      if (typeof btn.focus === "function") btn.focus({ preventScroll: true });
    });
    scopesEl.addEventListener("keydown", (e) => {
      if (e.key === "ContextMenu" || (e.shiftKey && e.key === "F10")) {
        const btn = e.target && typeof e.target.closest === "function"
          ? e.target.closest("[data-scope-mesh]")
          : null;
        if (!btn) return;
        e.preventDefault();
        const rect = btn.getBoundingClientRect();
        openSidebarScopeMenu(btn, rect.right - 8, rect.bottom + 2, btn);
      }
    });
  }

  const kindTabs = $("#sidebar-kind-tabs");
  if (kindTabs) {
    kindTabs.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-sidebar-kind]");
      if (!btn) return;
      setSidebarKind(btn.dataset.sidebarKind);
    });
    kindTabs.addEventListener("keydown", (e) => {
      const tabs = [...$$("#sidebar-kind-tabs [data-sidebar-kind]")];
      if (!tabs.length) return;
      const idx = tabs.indexOf(document.activeElement);
      if (idx < 0) return;
      let nextIdx = -1;
      if (e.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
      else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
      else if (e.key === "Home") nextIdx = 0;
      else if (e.key === "End") nextIdx = tabs.length - 1;
      if (nextIdx < 0) return;
      e.preventDefault();
      setSidebarKind(tabs[nextIdx].dataset.sidebarKind, true);
    });
  }

  const backBtn = $("#traffic-back-btn");
  if (backBtn) backBtn.addEventListener("click", () => popTrafficNavState());

  const modeSwitch = $("#traffic-mode-switch");
  if (modeSwitch) {
    modeSwitch.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-tmode]");
      if (!btn) return;
      const next = btn.dataset.tmode === "map" ? "map" : "list";
      if (next !== trafficMode) {
        trafficMode = next;
        renderTrafficV2();
      }
    });
  }

  const retryBtn = $("#traffic-retry-btn");
  if (retryBtn) {
    retryBtn.addEventListener("click", () => {
      refreshNow();
      loadLive();
    });
  }

  const overviewBtn = $("#traffic-overview-btn");
  if (overviewBtn) {
    overviewBtn.addEventListener("click", () => {
      pushTrafficNavState("View overview");
      if (trafficScopeMesh) {
        meshSel = trafficScopeMesh;
        switchMeshSubTab("cells");
        switchView("mesh");
      } else {
        switchView("home");
      }
    });
  }

  document.addEventListener("click", (e) => {
    const tab = e.target.closest("[data-scope-tab]");
    if (!tab) return;
    const target = tab.dataset.scopeTab;
    if (target === "traffic") {
      if (currentView === "traffic") return;
      pushTrafficNavState("Traffic");
      trafficScopeMesh = currentView === "mesh" ? (meshSel || null) : null;
      trafficScopeCell = "";
      trafficMapPinned = -1;
      trafficMapHover = -1;
      trafficFrozenOrder = [];
      switchView("traffic");
    } else if (target === "overview") {
      if (currentView === "home" || currentView === "mesh") return;
      const targetMesh = trafficScopeMesh;
      trafficScopeCell = "";
      if (targetMesh) {
        meshSel = targetMesh;
        selectEntity({ kind: "mesh", id: targetMesh });
        switchMeshSubTab("cells");
        switchView("mesh");
      } else {
        switchView("home");
      }
    }
  });

  const rowsEl = $("#traffic-list-rows");
  if (rowsEl) {
    rowsEl.addEventListener("pointerenter", () => { trafficRowsHovered = true; });
    rowsEl.addEventListener("pointerleave", () => {
      trafficRowsHovered = false;
      if (currentView === "traffic" && trafficMode === "list") renderTrafficV2();
    });
  }

  setSidebarKind("cells");
  renderSidebarScopes();
})();

// ---- Settings: autostart, host status, updates, notices
let lastDataInfoText = "";
function updateDataInfo() {
  if (!snap) return;
  const cells = cellsOf(snap);
  const cliSrc = snap.cli_source || (info && info.cli_source) || "amdx";
  const cliMeta = activeCLIInfo();
  const cliDesc = cliMeta.source && cliMeta.source !== "none" ? `${cliSrc} (${cliMeta.source})` : cliSrc;
  const cliPathPart = cliMeta.path ? ` · cli path: ${cliMeta.path}` : "";
  const liveSrc = (live && live.source) || snap.status_source || "proxy.log";
  const wvMode = info ? (info.release_webview ? "release on hide" : "keep warm") : "keep warm";
  const nextDataInfo = `${cliDesc} queries took ${snap.took_ms} ms${cliPathPart} · live data: ${liveSrc} · webview: ${wvMode} · ${plural((snap.sessions || []).length, "session")} · ${plural(cells.length, "cell")} stored here`;
  if (nextDataInfo !== lastDataInfoText) {
    lastDataInfoText = nextDataInfo;
    $("#data-info").textContent = nextDataInfo;
  }
  const unRow = $("#setting-uninstall-row");
  if (unRow) unRow.hidden = !(info && info.uninstall_enabled === true);
  const hmRow = $("#setting-help-me-row");
  if (hmRow) hmRow.hidden = !(info && info.help_me_bundle_enabled === true);
  const srRow = $("#setting-self-repair-row");
  if (srRow) srRow.hidden = !(info && info.self_repair_enabled === true);
  renderRunningVersions();
}

function noProgramText(name) { return `a4sx doesn't know which program «${name}» last ran in. Start it in a terminal the same way as before.`; }
// What the person does to bring a cell back that isn't open. null: it's open, or
// "Connect again" is there. cell: the row of the list.
function cellBackText(row, cell) {
  if (!row || row.connect || row.running || row.state === "open" || (cell && cell.running)) return null;
  const name = `«${row.name}»`;
  if (row.kind === "chat" || row.kind === "program") {
    if (row.stopped) return { text: `You stopped ${name}. Open its chat if it's closed, then run this in a terminal:`, line: row.command };
    if (row.kind === "program") return { text: `${name} belongs to a chat in ${AGAIN_APPS[row.app] || harnessLabel(row.app, row.app)}. Open that chat there.` };
    const chat = `${name} belongs to a Claude Code chat. When you open that chat again, the cell connects by itself.`;
    return row.command ? { text: `${chat} In a terminal, run this in the folder`, folder: row.folder, line: row.command } : { text: chat };
  }
  if (row.state === "unknown") return { text: "a4sx can't tell whether it's open." };
  const hk = String((cell && (cell.harness_kind || cell.harness)) || (row && row.app) || "").toLowerCase();
  if (hk === "cursor") {
    return {
      text: `Cursor connects through MCP (pull-only). Reload MCP servers in Cursor Settings → MCP and ask its chat to read its messages, or run:`,
      line: `a4sx cell attach --harness cursor --as ${row.name}${cell && cell.mesh_id ? " --mesh " + cell.mesh_id : ""} --json`,
    };
  }
  if (!row.command) return { text: `a4sx doesn't know which program ${name} last ran in. Start it the same way as before. If it belongs to a chat, run this in that chat:`, line: `a4sx cell attach --as ${row.name}` };
  const out = row.folder ? { text: `To open ${name} again with its last conversation, run this in a terminal, in the folder`, folder: row.folder, line: row.command }
    : { text: `a4sx can't find the folder ${name} last ran in. Run this in a terminal, in the folder you want:`, line: row.command };
  if (row.needs_mac_reduced_consent) {
    out.macReducedConsentNote = "On a Mac, this command doesn't start the cell until you allow reduced isolation for it.";
    out.macReducedConsent = { meshID: row.mesh_id || (cell && cell.mesh_id) || "", cellName: row.name };
  }
  return out;
}
// cellWindowMayBe: false only when the cell isn't open and no window can have it. Of a closed Claude Code chat that needs a
// program that has shown itself as one in a terminal: VS Code keeps its window without the chat.
function cellWindowMayBe(row, cell) {
  if (!row || row.state !== "closed") return true;
  const seen = (cell && cell.sessions) || [];
  return seen.some((r) => r.live) || (row.kind === "chat" && !(seen.length && seen.every((r) => r.entrypoint === "cli")));
}
function cellBackEl(back) {
  if (!back) return null;
  const allowBtn = back.macReducedConsent && back.macReducedConsent.meshID && back.macReducedConsent.cellName
    ? domEl("button", {
        class: "btn btn-xs",
        type: "button",
        text: "Allow reduced isolation…",
        onclick: () => confirmMacReducedIsolation(back.macReducedConsent.meshID, back.macReducedConsent.cellName),
      })
    : null;
  return domEl("div", { class: "insp-section cell-back" },
    domEl("div", {}, back.text, back.folder ? " " : null, back.folder ? domEl("code", { text: back.folder }) : null, back.folder ? ":" : null),
    back.line ? domEl("div", { class: "cell-back-line" }, domEl("code", { text: back.line }),
      domEl("button", { class: "btn btn-xs", type: "button", dataset: { copy: back.line, copyWhat: "command" }, "aria-label": "Copy the command", text: "Copy" })) : null,
    back.macReducedConsentNote ? domEl("div", { class: "muted cell-back-note" }, back.macReducedConsentNote, allowBtn ? " " : null, allowBtn) : null);
}

// "yes" only means that a4sx connects the cell again once its chat is open; a4sx opens no chat by itself.
function rebootRecoveryLabel(cell) {
  const state = cell.reboot_recovery;
  const kind = String(cell.harness_kind || "").toLowerCase();
  const pullOnly = state === "manual" || cell.wake_mode === "pull_only"
    || kind === "chatgpt" || kind === "codex" || kind === "opencode" || kind === "cursor" || kind === "grok"
    || /chatgpt/i.test(cell.harness_label || "");
  if (pullOnly && state !== "stopped_by_user") return "Not by itself. Connect it again after a restart.";
  if (state === "yes") return "Only once you open its chat again.";
  if (state === "stopped_by_user") return "No (you stopped it)";
  if (state === "watchdog_off") return "No (turned off for this computer)";
  return "Unknown (couldn't read the setting)";
}

const MOVE_APP_FIRST = "Move a4sx Mesh to your Applications folder first, then open it there. After that it can start when you sign in.";

// What the button's label goes by (renderHostSetup): with an error nobody knows, and it says "Turn on".
function watchdogIsOn(wd) {
  return !!(wd && wd.supported !== false && !wd.error && wd.enabled);
}

function renderHostSetup() {
  const hs = hostSetupState || (snap && snap.host_setup) || null;
  const plat = (typeof appPlatform === "string" && appPlatform) || "";
  const missingCLI = !!(snap && snap.missing_cli_notice && snap.missing_cli_notice.message);
  const missingCLINote = (snap && snap.missing_cli_notice && snap.missing_cli_notice.switches_note)
    || (plat === "linux" ? "This works again once a4sx is back." : "This works again once a4sx.exe is back.");
  const wd = (hs && hs.watchdog) || null;
  const wdUnsupported = !!(wd && wd.supported === false);
  const wdUnknown = !wd || !!wd.error;
  const wdOn = !wdUnsupported && !wdUnknown && !!wd.enabled; // the same as watchdogIsOn, for toggleWatchdog
  const wdStatusEl = $("#setup-watchdog-status");
  const wdBtn = $("#setup-watchdog-toggle");
  // A Mac without an installed a4sx: nothing there brings cells back, and the button could only fail.
  const wdNever = !!(wd && wd.no_cli && !wd.enabled);
  const wdChecking = !wd; // the first check isn't back yet: a button now could only fail or do the opposite of its label
  if (wdStatusEl) {
    wdStatusEl.textContent = wdChecking ? "Checking…" : wdUnsupported
      ? (plat === "linux"
        ? "Not supported on Linux (cells don't come back automatically after a restart)."
        : "Not supported on this system (cells don't come back automatically after a restart).")
      : wdNever
        ? (plat && plat !== "darwin"
          ? "On this computer, cells don't come back by themselves after a restart."
          : "On this Mac, cells don't come back by themselves after a restart.")
        : wdUnknown
          ? "Unknown (couldn't read the setting)"
          : (wdOn ? "After a restart, a4sx connects your cells again once you open their chats." : "Cells come back after a restart: off");
  }
  if (wdBtn) {
    wdBtn.hidden = missingCLI || wdNever || wdUnsupported || wdChecking;
    wdBtn.textContent = wdOn ? "Turn off" : "Turn on";
    wdBtn.disabled = watchdogBusy || autostartBusy || wdUnsupported;
  }
  if (wdStatusEl) wdStatusEl.parentElement.hidden = wdNever && !!(againView && againView.available); // "never" isn't true then

  const autoUnknown = autostartState && !!autostartState.error;
  const autoOn = !autoUnknown && !!(autostartState && autostartState.enabled);
  const l4Panel = $("#l4-more-restart-panel");
  if (l4Panel && l4Panel.hidden === false) setTimeout(renderLayout4MoreRestartPanel, 0); // it repeats what is said here
  const autoStatusEl = $("#setup-autostart-status");
  const autoBtn = $("#setup-autostart-toggle");
  // Opened from the .dmg or an ephemeral bundle: turning it on would start nothing at the next sign-in, or an older copy. Off always works.
  const autoMove = !autoOn && !!(autostartState && autostartState.needs_move);
  const moveAppText = plat && plat !== "darwin"
    ? "Move a4sx Mesh to a permanent folder first, then open it there before turning on start at sign-in."
    : MOVE_APP_FIRST;
  if (autoStatusEl) {
    autoStatusEl.textContent = !autostartState ? "Checking…" : autoMove ? moveAppText : autoUnknown
      ? "Unknown (couldn't read the setting)"
      : (autoOn ? "a4sx starts when you sign in: on" : "a4sx starts when you sign in: off");
  }
  if (autoBtn) {
    autoBtn.hidden = missingCLI || autoMove || !autostartState; // not read yet: the label could say the opposite
    autoBtn.textContent = autoOn ? "Turn off" : "Turn on";
    autoBtn.disabled = autostartBusy || watchdogBusy;
  }

  const errEl = $("#setup-restart-error");
  const wdRawErr = (wd && (wd.error_message || wd.error)) || "";
  const autoRawErr = (autostartState && (autostartState.error_message || autostartState.error)) || "";
  const rawErrCode = (wd && (wd.error_detail || wd.error)) || (autostartState && (autostartState.error_detail || autostartState.raw_error || autostartState.error)) || "";
  const errSource = wdRawErr ? "watchdog" : (autoRawErr ? "autostart" : "");
  const errMsg = wdRawErr || autoRawErr || "";
  if (errEl) {
    if (missingCLI) {
      if (typeof renderInlineErrorBox === "function" && typeof makeActionBtn === "function") {
        const actions = typeof openSettings === "function"
          ? [makeActionBtn("Open Settings", () => openSettings("host"))]
          : [];
        renderInlineErrorBox(errEl, missingCLINote, { actions });
      } else {
        errEl.hidden = false;
        errEl.textContent = missingCLINote;
      }
    } else if (!errMsg) {
      errEl.hidden = true;
      errEl.textContent = "";
    } else if (typeof renderInlineErrorBox === "function" && typeof makeActionBtn === "function") {
      const plat = (autostartState && autostartState.platform) || "";
      const mapped = typeof autostartErrorText === "function" ? autostartErrorText(rawErrCode || errMsg, plat) : "";
      const cls = typeof classifyErrorReason === "function" ? classifyErrorReason(errMsg) : { kind: "other", message: "" };
      const plain = mapped
        || ((typeof isPlainErrorSentence === "function" && isPlainErrorSentence(errMsg)) ? safeErrorText(errMsg) : "")
        || cls.message
        || (errSource === "watchdog"
          ? "Could not check or change the restart setting on this computer."
          : "Could not change the sign-in setting on this computer.");
      const detail = (typeof safeErrorText === "function" ? safeErrorText(rawErrCode || errMsg) : String(rawErrCode || errMsg));
      const actions = [];
      if (!missingCLI) {
        if (errSource === "watchdog" && typeof toggleWatchdog === "function") {
          actions.push(makeActionBtn("Retry", () => toggleWatchdog()));
        } else if (errSource === "autostart" && typeof toggleLoginAutostartCLI === "function") {
          actions.push(makeActionBtn("Retry", () => toggleLoginAutostartCLI()));
        }
        if (typeof openSettings === "function") {
          actions.push(makeActionBtn("Open Settings", () => openSettings("host")));
        }
      }
      renderInlineErrorBox(errEl, plain, { detail: detail !== plain ? detail : "", actions });
    } else {
      errEl.hidden = false;
      errEl.textContent = "⚠ " + errMsg;
    }
  }

  const tbody = $("#harnesses-table tbody");
  if (!tbody) return;
  const all = (hs && Array.isArray(hs.harnesses)) ? hs.harnesses : [];
  const list = all.filter((h) => !h.part_of); // that one is in the row of the program it's a part of
  const withParts = (h) => [h.name || h.id || "", ...all.filter((p) => p.part_of && p.part_of === h.id).map((p) => p.name)].join(" with ");
  if (typeof updateFirstCellProgramsText === "function") updateFirstCellProgramsText();
  if (!hs) {
    tbody.replaceChildren(
      domEl("tr", null, domEl("td", { colSpan: 3, class: "table-empty-cell", text: "Checking…" }))
    );
    return;
  }
  if (!list.length) {
    tbody.replaceChildren(
      domEl("tr", null, domEl("td", { colSpan: 3, class: "table-empty-cell", text: "No supported programs found on this computer yet." }))
    );
    return;
  }
  tbody.replaceChildren(...list.map((h) => {
    const instPill = h.installed
      ? domEl("span", { class: "pill pill-ok", text: "Installed" })
      : domEl("span", { class: "pill pill-dim", text: "Not found" });
    const plugPill = h.plugin_installed
      ? domEl("span", { class: "pill pill-ok", text: "a4sx plugin installed" })
      : domEl("span", { class: "pill pill-dim", text: "a4sx plugin not installed" });
    const wakePill = h.wake_mode === "auto"
      ? domEl("span", { class: "pill pill-accent", text: "Wakes by itself" })
      : (h.wake_mode === "pull_only" ? domEl("span", { class: "pill pill-dim", text: "Reads when asked" }) : null);
    return domEl("tr", { class: h.installed ? "" : "dim" },
      domEl("td", null, domEl("span", { class: "harness-name-cell" }, domEl("span", { text: withParts(h) }), instPill)),
      domEl("td", { class: "mono" }, h.version ? String(h.version) : domEl("span", { class: "muted", text: "—" })),
      domEl("td", null, domEl("span", { class: "harness-name-cell" }, plugPill, wakePill))
    );
  }));
}

function updateFirstCellProgramsText() {
  const el = $("#home-first-cell-programs");
  if (!el) return;
  const hs = hostSetupState || (snap && snap.host_setup) || null;
  if (!hs) {
    el.textContent = "Checking supported programs on this computer…";
    return;
  }
  const found = detectedChatPrograms();
  if (!found.length) {
    el.textContent = "No supported programs found on this computer yet.";
  } else {
    el.textContent = `Found on this computer: ${formatNameList(found, "and")}.`;
  }
  const emptyWrap = $("#home-first-empty");
  if (emptyWrap && !emptyWrap.hidden) {
    renderEmptyChatSteps($("#home-first-empty-steps"), $("#home-first-empty-lead"));
  }
}

// host setup: the texts, part 2
async function loadHostSetup(force = false) {
  if (hostSetupBusy) return;
  hostSetupBusy = true;
  const btn = $("#setup-harnesses-refresh");
  if (btn && force) { btn.disabled = true; btn.textContent = "Refreshing…"; }
  try {
    hostSetupState = await call(force ? "RefreshHostSetup" : "HostSetup");
    renderHostSetup();
    renderInspector();
  } catch (_) {}
  finally {
    hostSetupBusy = false;
    if (btn) { btn.disabled = false; btn.textContent = "Refresh"; }
  }
}

// host setup: the texts, part 2
async function toggleWatchdog() {
  if (watchdogBusy || autostartBusy) return; // one setting: never two changes at once
  const hs = hostSetupState || (snap && snap.host_setup) || null;
  const cur = watchdogIsOn(hs && hs.watchdog);
  watchdogBusy = true;
  renderHostSetup();
  try {
    const st = await call("SetWatchdog", !cur);
    if (!cur && st && st.needs_install) {
      openInstallA4SXModal();
      return;
    }
    if (!hostSetupState) hostSetupState = { harnesses: (hs && hs.harnesses) || [], watchdog: st };
    else hostSetupState.watchdog = st;
    if (st && st.error) {
      const plat = (autostartState && autostartState.platform) || "";
      const mapped = (typeof autostartErrorText === "function" ? autostartErrorText(st.error, plat) : "") || safeErrorText(st.error_message);
      if (mapped) {
        showToast({ ok: false, status: "error", summary: mapped, error: "" }, false);
      } else {
        showToast({ ok: false, status: "error", summary: "Couldn't change the restart setting. Try again.", error: safeErrorText(st.error) }, false);
      }
    }
    loadAutostart();
    loadSnap();
  } catch (err) {
    showToast({ ok: false, status: "error", summary: "Couldn't change the restart setting. Try again.", error: safeErrorText((err && err.message) || err) }, false);
  } finally {
    watchdogBusy = false;
    renderHostSetup();
    renderInspector();
  }
}

async function runInstallA4SX() {
  const defaultDir = (typeof appPlatform === "string" && appPlatform && appPlatform !== "windows") ? "the a4sx install folder" : "%LOCALAPPDATA%\\Programs\\a4sx\\native\\";
  const dir = (autostartState && autostartState.install_dir) || defaultDir;
  const title = (autostartState && autostartState.install_dialog_title) || "Install a4sx";
  autostartBusy = true;
  renderHostSetup();
  try {
    const res = await call("InstallAndEnableAutostart");
    if (res && res.ok) {
      showToast({ ok: true, status: "ok", summary: res.summary || "a4sx is installed and starts when you sign in." }, false);
    } else if (res && res.can_install_older && res.install_older_label) {
      setTimeout(() => openInstallOlderA4SXModal(title, res, dir), 0);
    } else {
      showToast({
        ok: false,
        status: "error",
        summary: (res && res.summary) || "Couldn't install a4sx: unexpected error. Nothing was changed. Try again.",
        error: (res && res.error) || "",
      }, false);
    }
    await loadAutostart();
    loadHostSetup();
    loadSnap();
  } catch (err) {
    const reason = String((err && err.message) || err);
    showToast({ ok: false, status: "error", summary: `Couldn't install a4sx: ${reason}. Some files may be left in ${dir}.`, error: reason }, false);
  } finally {
    autostartBusy = false;
    renderHostSetup();
  }
}

function openInstallA4SXModal() {
  const defaultDir = (typeof appPlatform === "string" && appPlatform && appPlatform !== "windows") ? "the a4sx install folder" : "%LOCALAPPDATA%\\Programs\\a4sx\\native\\";
  const dir = (autostartState && autostartState.install_dir) || defaultDir;
  const title = (autostartState && autostartState.install_dialog_title) || "Install a4sx";
  const body = (autostartState && autostartState.install_dialog_body)
    || `a4sx copies its four programs into a folder of your user account (${dir}) and starts by itself when you sign in. It first checks that the other three programs belong to this app, and that nobody else on this computer, apart from administrators, can change the folder they come from. You can turn the start at sign-in off here at any time.`;
  openConfirmModal({
    title,
    body,
    confirmLabel: "Install a4sx",
    confirmClass: "btn-primary",
    onConfirm: () => runInstallA4SX(),
  });
}

function openInstallOlderA4SXModal(title, prevRes, dir) {
  openConfirmModal({
    title,
    body: prevRes.summary || "",
    confirmLabel: prevRes.install_older_label,
    onConfirm: async () => {
      autostartBusy = true;
      renderHostSetup();
      try {
        const res = await call("InstallAndEnableAutostartAllowDowngrade");
        if (res && res.ok) {
          showToast({ ok: true, status: "ok", summary: res.summary || "a4sx is installed and starts when you sign in." }, false);
        } else {
          showToast({
            ok: false,
            status: "error",
            summary: (res && res.summary) || "Couldn't install a4sx: unexpected error. Nothing was changed. Try again.",
            error: (res && res.error) || "",
          }, false);
        }
        await loadAutostart();
        loadHostSetup();
        loadSnap();
      } catch (err) {
        const reason = String((err && err.message) || err);
        showToast({ ok: false, status: "error", summary: `Couldn't install a4sx: ${reason}. Some files may be left in ${dir}.`, error: reason }, false);
      } finally {
        autostartBusy = false;
        renderHostSetup();
      }
    },
  });
}

// Only for a Mac: Windows uses autostartErrorText.
function macLoginItemText(code, platform) {
  if (platform !== "darwin") return "";
  if (code === "move_app_first") return MOVE_APP_FIRST;
  if (code === "sign_in_entry_still_off") return "macOS keeps a4sx turned off at sign-in. Open System Settings > General > Login Items and turn on a4sx Mesh there.";
  if (code === "sign_in_entry_still_on") return "a4sx still starts when you sign in. Open System Settings > General > Login Items and turn off a4sx Mesh there.";
  return "";
}

function autostartErrorText(code, platform) {
  const macText = macLoginItemText(code, platform);
  if (macText) return macText;
  if (code === "scheduled_task_still_on") {
    return platform === "windows"
      ? "a4sx is still set to start in Windows Task Scheduler."
      : "a4sx is still set to start automatically in your system scheduler.";
  }
  if (code === "sign_in_entry_still_on") {
    return "a4sx is still set to start when you sign in.";
  }
  if (code === "sign_in_entry_still_off") {
    return platform === "windows"
      ? "Windows kept a4sx turned off at sign-in."
      : "Your system kept a4sx turned off at sign-in.";
  }
  if (code === "move_app_first") {
    return platform === "darwin"
      ? MOVE_APP_FIRST
      : "Move a4sx Mesh to a permanent folder first, then open it there before turning on start at sign-in.";
  }
  return "";
}

// host setup: the texts, part 2
async function toggleLoginAutostartCLI() {
  if (autostartBusy || watchdogBusy) return; // one setting: never two changes at once
  const cur = !!(autostartState && autostartState.enabled);
  if (!cur && autostartState && autostartState.needs_install) {
    openInstallA4SXModal();
    return;
  }
  autostartBusy = true;
  renderHostSetup();
  try {
    const st = await call("SetLoginAutostart", !cur);
    if (!cur && st && st.needs_install) {
      autostartState = Object.assign({}, autostartState || {}, { enabled: false, needs_install: true, error: "", raw_error: "" });
      openInstallA4SXModal();
      return;
    }
    autostartState = Object.assign({}, autostartState || {}, { enabled: !!(st && st.enabled), needs_install: !!(st && st.needs_install), error: (st && st.error) || "", raw_error: (st && st.error) || "" });
    if (st && st.error) {
      const mapped = autostartErrorText(st.error, autostartState.platform) || (st.error_message ? String(st.error_message) : "");
      if (mapped) autostartState.error = mapped;
      showToast({ ok: false, status: "error", summary: mapped || "Couldn't change the sign-in setting. Try again.", error: mapped ? "" : st.error }, false);
    }
    loadHostSetup();
    loadAutostart();
    loadSnap();
  } catch (err) {
    const raw = (err && err.message) || err;
    const msg = (raw !== undefined && raw !== null && String(raw) !== "null" && String(raw) !== "undefined" && String(raw) !== "NaN") ? String(raw) : "";
    showToast({ ok: false, status: "error", summary: "Couldn't change the sign-in setting. Try again.", error: msg }, false);
  } finally {
    autostartBusy = false;
    renderHostSetup();
  }
}

async function loadAutostart() {
  try {
    const st = await call("Autostart");
    if (st && typeof st === "object") {
      autostartState = st;
      renderHostSetup();
    }
  } catch (_) {}
}

// ---- Open chats again after a restart (hidden until the app says that it's available)
const AGAIN_APPS = { "claude-desktop": "Claude Desktop", "codex": "Codex", "codex-desktop": "Codex", "cursor": "Cursor", "opencode": "OpenCode", "chatgpt": "ChatGPT", "chatgpt-codex": "ChatGPT or Codex", "grok": "Grok Build", "agy-attach": "Antigravity", "claude-attach": "Claude Code", "codex-cli": "Codex", "grok-build": "Grok Build" };
const AGAIN_CANT_REOPEN = {
  "claude-attach": "a4sx can't reopen this attached Claude Code chat by itself yet. Open it yourself in your terminal with claude --resume.",
  "codex": "a4sx can't reopen this Codex chat by itself yet. Open it yourself in your terminal with codex resume.",
  "codex-cli": "a4sx can't reopen this Codex chat by itself yet. Open it yourself in your terminal with codex resume.",
  "codex-desktop": "a4sx can't reopen this Codex Desktop chat by itself yet. Open Codex yourself and pick the chat there.",
  "opencode": "a4sx can't reopen this OpenCode chat by itself yet. Open it yourself in your terminal with opencode --session.",
  "grok": "a4sx can't reopen this Grok Build chat by itself yet. Open it yourself in your terminal with grok --resume.",
  "grok-build": "a4sx can't reopen this Grok Build chat by itself yet. Open it yourself in your terminal with grok --resume.",
  "chatgpt": "a4sx can't reopen a specific ChatGPT chat by itself. Open ChatGPT yourself and pick the chat there.",
  "chatgpt-codex": "a4sx can't reopen a specific ChatGPT or Codex chat by itself. Open the app yourself and pick the chat there.",
};
const AGAIN_OPEN_NOW = ["closed", "stopped", "failed", "held", "not_open", "waiting"];
const AGAIN_MODES = { default: "normal, asks first", unnamed: "normal, asks first", plan: "plan", acceptEdits: "accept edits", auto: "auto", dontAsk: "only what's already allowed", bypassPermissions: "bypass permissions" };
const AGAIN_CHANGED = { folder: "folder", settings: "Claude Code settings folder", mode: "permission mode", sandbox: "sandbox", options: "options", kind: "not in a terminal window" };
// againTicks: the chosen cells. againFresh: for those ticked just now, the way of starting that stood there.
let againView = null, againTicks = new Set(), againFresh = new Map(), againBusy = false, againTimer = 0, againError = "", againErrorDetail = "", againErrorCode = "", againRetryCall = null;

function againAppName(row) {
  return row.app ? (Object.hasOwn(AGAIN_APPS, row.app) ? AGAIN_APPS[row.app] : row.app) : (row.terminal ? "Claude Code in a terminal" : "");
}
function againHow(row) {
  if (row.state === "cant") {
    if (row.app && Object.hasOwn(AGAIN_CANT_REOPEN, row.app)) return AGAIN_CANT_REOPEN[row.app];
    return row.app ? `a4sx can't open ${againAppName(row)} for you yet.` : "Start this chat once with a4sx, then you can choose it here.";
  }
  if (row.terminal) {
    return `Opens in a new terminal window${row.folder ? ` in ${row.folder}` : ""} and continues its last conversation.`
      + (row.mode ? againMode(row) + (row.unasked ? "" : " What its settings already allow, it does without asking.") : "");
  }
  return `a4sx opens ${againAppName(row)}. You choose the chat there.`;
}
function againMode(row) {
  if (row.mode === "unnamed") {
    return ` ${row.policy ? "As far as a4sx can tell, its" : "Its"} settings name no permission mode. Claude Code then chooses one itself, often auto mode. a4sx opens this chat in the normal mode, which asks first, even if you switch to another one.`;
  }
  return ` Permission mode${row.policy ? ", as far as a4sx can tell" : ""}: ${Object.hasOwn(AGAIN_MODES, row.mode) ? AGAIN_MODES[row.mode] : row.mode}. The chat comes back in this mode, even if you switch to another one.`
    + (row.mode === "auto" ? " If auto mode isn't available to you then, Claude Code uses the normal mode." : "");
}
function againLaunchCmd(row) {
  return `a4sx launch --cell ${row.name}` + (row.mesh_arg ? ` --mesh ${row.mesh_arg}` : "");
}
// How to get another mode when nobody has named one.
function againOther(row) {
  return row.terminal && row.mode === "unnamed" ? { text: "If you want another mode, start the chat once with it, then tick it again. For example:", line: `${againLaunchCmd(row)} -- --permission-mode auto` } : null;
}
// What the person has to know before they tick a cell that works by itself.
function againUnasked(row) {
  if (!row.unasked) return [];
  const say = ["This cell works without asking you first. After a restart it starts again the same way as soon as your account is signed in on this computer, even if you're not there. It then answers messages from its mesh."];
  if (!row.sandbox) say.push("It runs with your rights on this computer, so it could also change these settings itself.");
  return say;
}
// Which cells a4sx opened by itself since the last sign-in, and in which mode.
function againOpened(rows) {
  const names = rows.filter((r) => r.opened).map((r) => `«${r.name}»` + (r.mode ? ` (${Object.hasOwn(AGAIN_MODES, r.mode) ? AGAIN_MODES[r.mode] : r.mode})` : ""));
  return names.length ? `Opened by a4sx after you signed in: ${names.join(", ")}` : "";
}
function againOpenNow(row) { return AGAIN_OPEN_NOW.includes(row.state) && !row.no_program; }
// What stands below a cell's name.
function againLines(row) {
  if (!row.no_program) return [againHow(row), againState(row), againNever(row)].filter(Boolean);
  return AGAIN_OPEN_NOW.includes(row.state) ? [noProgramText(row.name)] : [againState(row)];
}
// A box that can't be ticked: a4sx can't open the cell, or doesn't know how it was started. A tick can always be taken away.
function againLocked(row) {
  return row.state === "cant" || (!!row.terminal && !row.start && !againTicks.has(row.cell));
}
// Why only the person may open it now.
function againHeld(row, why) {
  const reasons = {
    changed: `«${row.name}» waits, because it was last started with other settings: ${(row.changed || []).map((c) => Object.hasOwn(AGAIN_CHANGED, c) ? AGAIN_CHANGED[c] : c).join(", ") || "options"}. Start it, or tick it again.`,
    off: "Its connection is set not to come back after a restart, so a4sx won't open it by itself.",
    folder: "The folder it ran in isn't there any more, so a4sx won't open it.",
    swapped: "a4sx can't confirm that its folder is still the one you last started it in, so it won't open it by itself. Start it once, then tick it again.",
    often: "a4sx opened it three times within 10 minutes, so now it stays closed until you open it yourself or tick it again.",
    chat: "a4sx couldn't tell which conversation ran here last, so it doesn't open one by itself. Choose \"Open now\", then check in the window whether it's the right one. To choose another one there, type /resume.",
    asks: "It would ask you something when it starts, so a4sx won't open it by itself.",
    older: "The a4sx on this computer can't check how this cell would start, so the cell waits until you start it yourself. A newer a4sx may be able to.",
    policy: "Your organization's settings for Claude Code may decide its permission mode. So a4sx can't tell how this chat would start, and won't open it by itself.",
    settings: `Its Claude Code settings don't say clearly in which permission mode it starts. Start it once with the mode you want, then you can choose it here. For example: ${againLaunchCmd(row)} -- --permission-mode default`,
    damaged: `a4sx can't read this Claude Code settings file: ${row.bad_file}. ${row.bad_key ? `«${row.bad_key}» stands there twice. ` : ""}Repair it, then start the chat again, and you can choose it here.`,
    extras: "It was last started with something that a4sx doesn't write down, for example a first message or an option of your own. Start it once without that, then you can choose it here.",
    no_number: "On this drive, a4sx can't check later whether the chat's folder is still the same one. So it won't open the chat by itself.",
    background: "It was last started without a terminal window. Start it once in a terminal, then you can choose it here.",
  };
  return Object.hasOwn(reasons, why)
    ? reasons[why]
    : "a4sx doesn't know how it was last started, so it can't open it by itself. Start it once, then you can choose it here.";
}
// Why a4sx didn't make the start that it was to make by itself: what it knows for sure, then what to do.
function againRefused(row) {
  if (row.said === "sandbox") { // "Open now" would be refused too
    return `a4sx didn't open this chat: it ran in a sandbox before, and a4sx finds none on this computer now. If you want it without one, start it yourself in a terminal: ${againLaunchCmd(row)}${row.local_login ? " --local-login" : ""}`;
  }
  const known = {
    mode: "Claude Code's settings now start it in another permission mode.",
    folder: "a4sx can't confirm that its folder is still the same one.",
    settings: "It would now use another Claude Code settings folder.",
    unknown: "a4sx can't tell for sure in which permission mode it would start.",
    damaged: `a4sx can't read this Claude Code settings file: ${row.bad_file}.${row.bad_key ? ` «${row.bad_key}» stands there twice.` : ""}`,
  };
  return (Object.hasOwn(known, row.said) ? known[row.said] + " " : "")
    + "a4sx didn't open this chat by itself: it would start differently than when you ticked it, or a4sx can't tell. Choose \"Open now\" to start it yourself. After that you can tick it again if a4sx offers it.";
}
// Why a box can't be ticked, when the state doesn't say it already: a chat that's open has a reason too.
function againNever(row) {
  return row.never && row.state !== "held" ? againHeld(row, row.never) : "";
}
function againState(row) {
  switch (row.state) {
    case "open": return "It's open.";
    case "opening": return "Opening…";
    case "waiting": return "a4sx opens it in a few minutes if it isn't open by then.";
    case "closed": return "It was closed. a4sx won't open it again before your next sign-in.";
    case "stopped": return "You stopped it. a4sx won't open it until you start it.";
    case "not_open": return "It isn't open.";
    case "held": return againHeld(row, row.why);
    case "unknown": return "a4sx can't tell whether it's open.";
    case "failed": {
      if (row.why === "refused") return againRefused(row);
      const saidMsg = (typeof row.said_message === "string" && row.said_message.trim() && !["null", "undefined", "NaN"].includes(row.said_message.trim()))
        ? row.said_message.trim().replace(/\.$/, "")
        : "";
      const fails = { error: saidMsg || againSaid(row.said), no_start: "nothing started", ended: "it closed again at once" };
      const why = Object.hasOwn(fails, row.why) ? fails[row.why] : "";
      return "Couldn't open it" + (row.tries > 1 ? ` after ${row.tries} tries` : "") + (why ? `: ${why}.` : ".");
    }
  }
  return "";
}
// What a code of the app means: one of ours, at most with a number behind it. What the system said itself isn't shown: it's
// in the system's language and can hold anything.
function againSaid(code) {
  const [what, no] = String(code || "").split(":");
  const known = { gone: "a4sx doesn't know this chat any more", no_folder: "its folder isn't there any more", not_here: "it isn't on this computer", not_signed: "it isn't signed by its maker", no_answer: "the system gave no answer",
    ended: "it closed again at once", no_session: "nobody is signed in at the screen", no_target: "a4sx can't open this chat", no_program: "a4sx doesn't know which program ran there last",
    not_safe: "other people on this computer can change its files", older: "the a4sx on this computer can't do this",
    mac_reduced_isolation_required: "reduced isolation on macOS hasn't been allowed for this cell yet" };
  return Object.hasOwn(known, what) ? known[what] : "the system refused it" + (what === "refused" && /^-?\d+$/.test(no) ? ` (${no})` : "");
}
function againErrorText(v) {
  switch (v.error) {
    case "unreadable": return "Your last choice can't be read, so a4sx opens nothing. Choose again and save.";
    case "newer": return "A newer version of a4sx saved this choice. Update a4sx to change it here.";
    case "not_saved": return "Couldn't save your choice.";
    case "sign_in": return v.needs_move ? "Your choice is saved. " + MOVE_APP_FIRST
      : "Your choice is saved, but a4sx doesn't start when you sign in yet. Turn that on under \"After a restart\".";
    case "sign_in_other": return "Your choice is saved, but another copy of a4sx starts when you sign in, and it can't open your chats. To use this one, turn \"After a restart\" off and on again.";
    case "sign_in_old": return "Your choice is saved, but a4sx can't open your chats after you sign in yet. Install the newest a4sx, then save your choice again.";
    case "busy": return "a4sx is opening something else. Try again in a minute.";
    case "not_opened": return `Couldn't open it: ${againSaid(v.detail)}.`;
  }
  return "";
}
// What to say below the list. ticks: how many chats are chosen now.
function againNotes(v, ticks) {
  const notes = ["a4sx waits a few minutes after you sign in and then opens what's missing. It doesn't stop apps that start by themselves."];
  const perApp = Object.create(null);
  for (const r of v.rows) if (r.app && r.state !== "cant") perApp[r.app] = (Object.hasOwn(perApp, r.app) ? perApp[r.app] : 0) + 1;
  for (const [app, n] of Object.entries(perApp)) {
    if (n > 1) notes.push(`${Object.hasOwn(AGAIN_APPS, app) ? AGAIN_APPS[app] : app} is one app: choosing one of its chats opens it for all of them.`);
  }
  if (v.rows.some((r) => r.terminal && r.state !== "cant")) {
    notes.push("A chat in a terminal starts with its project's settings as they are at that moment.");
    notes.push("Variables that you set only in your terminal, for example ANTHROPIC_MODEL, aren't set when a4sx opens the chat.");
  }
  if (ticks && v.needs_move) notes.push(MOVE_APP_FIRST);
  else if (ticks && !v.starts_at_login) notes.push("Saving also makes a4sx start when you sign in.");
  return notes;
}

function againTick(row, on) {
  if (on && !againTicks.has(row.cell)) againFresh.set(row.cell, row.start || "");
  if (on) againTicks.add(row.cell);
  else { againTicks.delete(row.cell); againFresh.delete(row.cell); }
}

function renderAgainRow(row) {
  const locked = againLocked(row), id = `again-${row.cell}`;
  const box = domEl("input", { type: "checkbox", id, disabled: locked || againBusy, "aria-describedby": `${id}-how` });
  box.checked = !locked && againTicks.has(row.cell);
  box.onchange = () => {
    againTick(row, box.checked);
    renderAgain();
  };
  const app = againAppName(row);
  const label = domEl("label", { for: id, class: "again-name" }, domEl("strong", { text: row.name }),
    app ? domEl("span", { class: "muted", text: " · " + app }) : null, row.mesh ? domEl("span", { class: "muted", text: " · " + row.mesh }) : null);
  const open = againOpenNow(row)
    ? domEl("button", { class: "btn btn-sm", type: "button", id: `${id}-open`, disabled: againBusy, "aria-label": `Open ${row.name} now`, text: "Open now" }) : null;
  if (open) open.onclick = () => runAgain("OpenAgainNow", row.cell);
  const other = againOther(row);
  const copy = other ? domEl("button", { class: "btn btn-xs", type: "button", id: `${id}-copy`, "aria-label": `Copy the command for ${row.name}`, text: "Copy" }) : null;
  if (copy) copy.onclick = () => copyText(other.line, "command");
  return domEl("div", { class: "again-row" + (row.state === "cant" ? " dim" : "") }, box,
    domEl("div", { class: "again-text" }, label, domEl("div", { id: `${id}-how`, class: "muted again-how" },
      ...againLines(row).map((text) => domEl("div", { text })),
      ...(box.checked ? againUnasked(row) : []).map((text) => domEl("div", { class: "again-warn", text }))),
      other ? domEl("div", { class: "muted again-how" }, other.text + " ", domEl("code", { text: other.line }), " ", copy) : null), open);
}

// "Select all" leaves out what works without asking: that tick is one for itself.
function againEasy(rows) { return rows.filter((r) => !againLocked(r) && !r.unasked); }

function renderAgain() {
  const line = $("#setup-again-row");
  if (!line) return;
  const v = againView;
  line.hidden = !(v && v.available);
  if (line.hidden) return;
  const saved = v.rows.filter((r) => r.ticked).length;
  $("#setup-again-status").textContent = againErrorText({ error: ["unreadable", "newer"].includes(v.error) ? v.error : "" })
    || (saved ? `Chats that open again after a restart: ${saved}` : "Chats that open again after a restart: none");
  const opened = againOpened(v.rows);
  $("#setup-again-opened").textContent = opened;
  $("#setup-again-opened").hidden = !opened;
  if ($("#modal-again").hidden) return;

  const focus = document.activeElement && document.activeElement.id;
  const can = v.rows.filter((r) => !againLocked(r)), easy = againEasy(v.rows);
  const ticks = can.filter((r) => againTicks.has(r.cell)).length;
  $("#again-list").replaceChildren(...(v.rows.length ? v.rows.map(renderAgainRow)
    : [domEl("div", { class: "muted", text: "There are no chats on this computer yet." })]));
  $("#again-count").textContent = `${ticks} chosen`;
  const all = $("#again-all");
  all.hidden = easy.length < 2;
  all.textContent = easy.every((r) => againTicks.has(r.cell)) ? "Clear all" : "Select all";
  all.disabled = againBusy;
  $("#again-notes").replaceChildren(...againNotes(v, ticks).map((text) => domEl("div", { text })));
  const againErrEl = $("#again-err");
  if (!againError) {
    clearModalError(againErrEl);
  } else {
    const actions = [];
    if (againErrorCode === "sign_in") {
      actions.push(makeActionBtn(v.needs_move ? "Open Settings" : "Turn on start at sign-in", () => {
        closeAgainModal();
        openSettings("host");
      }, { primary: true }));
    } else if (againErrorCode === "sign_in_other") {
      actions.push(makeActionBtn("Open Settings", () => {
        closeAgainModal();
        openSettings("host");
      }, { primary: true }));
    } else if (againErrorCode === "sign_in_old" || againErrorCode === "newer") {
      actions.push(makeActionBtn("Check for updates", () => {
        closeAgainModal();
        openSettings("host");
        if (typeof runUpdateCheck === "function") runUpdateCheck();
      }, { primary: true }));
    } else if (againRetryCall && ["busy", "not_saved", "not_opened", "unreadable"].includes(againErrorCode)) {
      const retryReq = againRetryCall;
      actions.push(makeActionBtn("Try again", () => runAgain(retryReq.method, retryReq.arg)));
    } else if (againRetryCall) {
      const retryReq = againRetryCall;
      actions.push(makeActionBtn("Try again", () => runAgain(retryReq.method, retryReq.arg)));
    }
    renderInlineErrorBox(againErrEl, againError, { detail: againErrorDetail, actions });
  }
  $("#again-save").disabled = againBusy || v.error === "newer";
  const back = focus && document.getElementById(focus);
  if (back && back !== document.activeElement) back.focus(); // the rows are new
}

async function loadAgain() {
  if (againBusy) return;
  try {
    const v = await call("OpenAgain");
    if (againBusy) return; // the answer to a click is newer
    againView = v;
    renderAgain();
    renderHostSetup();
    if (selectedItem && (selectedItem.kind === "cell" || selectedItem.kind === "peer")) renderInspector();
  } catch (_) {}
}

// runAgain asks the app for a change and shows its answer. True: it went well.
async function runAgain(method, arg) {
  if (againBusy) return false;
  againBusy = true;
  againError = "";
  againErrorDetail = "";
  againErrorCode = "";
  againRetryCall = { method, arg };
  renderAgain();
  try {
    againView = await call(method, arg);
    againErrorCode = (againView && againView.error) || "";
    if (method === "OpenAgainNow" && againErrorCode === "not_opened" && againView && againView.detail === "mac_reduced_isolation_required") {
      const row = Array.isArray(againView.rows) ? againView.rows.find((r) => r.cell === arg) : null;
      const back = cellsBack.get(arg) || null;
      const meshID = (againView && againView.mac_consent_mesh_id) || (back && back.mesh_id) || "";
      const cellName = (againView && againView.mac_consent_cell_name) || (row && row.name) || (back && back.name) || "";
      if (meshID && cellName) {
        againError = "";
        againErrorDetail = "";
        againErrorCode = "";
        confirmMacReducedIsolation(meshID, cellName, () => runAgain("OpenAgainNow", arg));
        return false;
      }
    }
    const mappedAgainErr = againErrorText(againView);
    const backendDetailMsg = (againView && safeErrorText(againView.detail_message)) || "";
    againError = (againErrorCode === "not_opened" && backendDetailMsg) ? backendDetailMsg : mappedAgainErr;
    againErrorDetail = (againView && safeErrorText(againView.error_detail || againView.detail_message || againView.detail)) || "";
    if (againErrorDetail === againError || (againErrorCode === "not_opened" && againErrorDetail === safeErrorText(againView && againView.detail))) {
      againErrorDetail = "";
    }
  } catch (err) {
    const info = formatModalErrorPayload(err, "Could not update your reopen settings right now.");
    againError = info.message;
    againErrorDetail = info.detail;
    againErrorCode = "";
  } finally {
    againBusy = false;
    renderAgain();
  }
  return !againError;
}

async function openAgainModal() {
  await loadAgain();
  if (!againView || !againView.available) return;
  rememberModalTrigger();
  againTicks = new Set(againView.rows.filter((r) => r.ticked).map((r) => r.cell));
  againFresh = new Map();
  againErrorCode = (againView && againView.error) || "";
  const openDetailMsg = (againView && safeErrorText(againView.detail_message)) || "";
  againError = (againErrorCode === "not_opened" && openDetailMsg) ? openDetailMsg : againErrorText(againView);
  againErrorDetail = (againView && safeErrorText(againView.error_detail || againView.detail_message)) || "";
  againRetryCall = null;
  $("#modal-again").hidden = false;
  renderAgain();
  ($("#again-list input:not(:disabled)") || $("#again-cancel")).focus();
  clearInterval(againTimer);
  againTimer = setInterval(loadAgain, 5000);
}
function closeAgainModal() {
  if (againBusy) return;
  clearInterval(againTimer);
  $("#modal-again").hidden = true;
  restoreModalFocus();
}
async function saveAgain() {
  const can = againView.rows.filter((r) => r.state !== "cant" && againTicks.has(r.cell));
  // a tick on a chat that can't be opened just now stays as it was saved
  const kept = againView.rows.filter((r) => r.state === "cant" && r.ticked);
  if (!(await runAgain("SaveOpenAgain", [...can, ...kept].map((r) => ({ cell: r.cell, start: againFresh.has(r.cell) ? againFresh.get(r.cell) : null }))))) return;
  closeAgainModal();
  loadAutostart();
  showToast({ ok: true, status: "ok", summary: can.length ? "Saved. It counts from your next sign-in on." : "Saved. a4sx opens nothing after a restart." }, false);
}
if ($("#modal-again")) {
  $("#setup-again-choose").onclick = openAgainModal;
  $("#again-close").onclick = $("#again-cancel").onclick = closeAgainModal;
  $("#modal-again").onclick = (e) => { if (e.target === $("#modal-again")) closeAgainModal(); };
  $("#again-save").onclick = saveAgain;
  $("#again-all").onclick = () => {
    const easy = againEasy(againView.rows), on = !easy.every((r) => againTicks.has(r.cell));
    for (const r of on ? easy : againView.rows) againTick(r, on);
    renderAgain();
  };
}

if ($("#setup-watchdog-toggle")) $("#setup-watchdog-toggle").onclick = toggleWatchdog;
if ($("#setup-autostart-toggle")) $("#setup-autostart-toggle").onclick = toggleLoginAutostartCLI;
if ($("#setup-harnesses-refresh")) $("#setup-harnesses-refresh").onclick = () => loadHostSetup(true);

function renderHostFacts(data) {
  const el = $("#host-status-facts");
  if (!data || typeof data !== "object") { el.replaceChildren(); return; }
  const chips = [], seen = new Set();
  const addChip = (lbl, val) => {
    if (val === undefined || val === null || val === "" || seen.has(lbl)) return;
    seen.add(lbl);
    chips.push(domEl("span", { class: "fact" }, domEl("span", { text: `${lbl}:` }), String(val)));
  };

  // Real `a4sx host-status --json` schema: {orchestrator_running, journal, snapshot: {running, draining, targets: [...]}}
  if (typeof data.orchestrator_running === "boolean") {
    addChip("orchestrator", data.orchestrator_running ? "running" : "stopped");
  }
  if (data.snapshot && typeof data.snapshot === "object") {
    const sn = data.snapshot;
    if (typeof sn.running === "boolean") addChip("supervisor", sn.running ? "running" : "stopped");
    if (sn.draining === true) addChip("draining", "yes");
    if (Array.isArray(sn.targets)) {
      const total = sn.targets.length;
      const healthy = sn.targets.filter((t) => t && (t.local_healthy === true || t.state === "healthy")).length;
      const stopped = sn.targets.filter((t) => t && t.state === "stopped_by_user").length;
      addChip("cells", total);
      if (total > 0) addChip("healthy", `${healthy}/${total}`);
      if (stopped > 0) addChip("stopped by user", stopped);
    }
  }
  if (data.journal && typeof data.journal === "object") {
    const j = data.journal;
    if (j.state) addChip("journal", j.state);
    if (j.target_version) addChip("target", "v" + String(j.target_version).replace(/^v/, ""));
    if (typeof j.attempts === "number" && j.attempts > 0) {
      addChip("attempts", j.max_attempts ? `${j.attempts}/${j.max_attempts}` : j.attempts);
    }
  }

  // Legacy flat keys fallback
  const keys = [
    ["state", "state"], ["status", "status"], ["orchestrator_state", "orchestrator"],
    ["version", "version"], ["cli_version", "cli"], ["platform", "platform"],
    ["pid", "pid"], ["uptime", "uptime"], ["running_cells", "running cells"], ["managed_cells", "managed cells"],
  ];
  for (const [k, lbl] of keys) {
    if (data[k] === undefined || data[k] === null || data[k] === "" || seen.has(lbl)) continue;
    const val = Array.isArray(data[k]) ? String(data[k].length) : typeof data[k] === "object" ? null : String(data[k]);
    if (val === null) continue;
    addChip(lbl, val);
  }
  if (Array.isArray(data.cells) && !seen.has("running cells") && !seen.has("cells")) {
    addChip("cells", data.cells.length);
  }
  el.replaceChildren(...chips);
}

function showHostLog(text) {
  const wrap = $("#host-log-wrap");
  const logEl = $("#host-update-log");
  if (!text) {
    logEl.textContent = "";
    wrap.hidden = true;
    return;
  }
  logEl.textContent = text;
  wrap.hidden = false;
}

async function loadHostStatus() {
  if (hostStatusBusy) return;
  hostStatusBusy = true;
  hostStatusLoaded = true;
  const btn = $("#host-status-refresh");
  btn.disabled = true;
  $("#host-status-pill").textContent = "Checking…";
  $("#host-status-pill").className = "pill pill-dim";
  $("#host-status-summary").textContent = "";
  let res;
  try { res = await call("HostStatus"); }
  catch (err) { res = { ok: false, action: "host-status", status: "error", summary: "Couldn't read the status of this computer. Try again.", error: String((err && err.message) || err) }; }
  finally { hostStatusBusy = false; btn.disabled = false; }
  const [pillText, pillCls] = statusPillMeta(res);
  $("#host-status-pill").textContent = res.ok ? "Ready" : pillText;
  $("#host-status-pill").className = "pill " + pillCls;
  $("#host-status-summary").textContent = res.summary || "";
  renderHostFacts(res.data);
  if (!res.ok && !res.unavailable && res.status !== "not_set_up" && (res.output || res.error)) showHostLog(res.output || res.error);
}

function safeSessionExchangeURL(raw) {
  const s = typeof raw === "string" ? raw.trim() : "";
  if (!s || /[\x00-\x1f\x7f]/.test(s)) return "";
  try {
    const u = new URL(s);
    const host = (u.hostname || "").toLowerCase();
    if (u.protocol === "https:" && !u.username && !u.password && !u.port &&
        /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*session-exchange\.com$/.test(host)) {
      return u.toString();
    }
  } catch (_) {}
  return "";
}

function updateDownloadPageURL() {
  const raw = updateState && typeof updateState.download_url === "string" ? updateState.download_url.trim() : "";
  return safeSessionExchangeURL(raw) || "https://session-exchange.com";
}

function activeCLIInfo() {
  const snapCLI = snap && snap.cli ? snap.cli : null;
  const source = (updateState && updateState.cli_origin) || (info && info.cli_origin) || (snapCLI && snapCLI.source) || "";
  const path = (updateState && updateState.cli_path) || (info && info.cli_path) || (snapCLI && snapCLI.path) || "";
  const warning = (updateState && updateState.cli_sibling_warning) || (info && info.cli_sibling_warning) || (snapCLI && snapCLI.warning) || "";
  const warningURL = (updateState && updateState.cli_sibling_warning_url) || (info && info.cli_sibling_warning_url) || (snapCLI && snapCLI.warning_url) || "";
  const note = (updateState && updateState.cli_sibling_note) || (info && info.cli_sibling_note) || (snapCLI && snapCLI.note) || "";
  return { source, path, warning, warningURL, note };
}

function renderRunningVersions() {
  const cliMeta = activeCLIInfo();
  const el = $("#host-running-versions");
  if (el) {
    const appVer = (updateState && updateState.app_version) || (info && info.app_version) || "dev";
    const cliVer = (updateState && (updateState.cli_version || updateState.current_version)) || "unknown";
    const srcPart = cliMeta.source ? ` (${cliMeta.source})` : "";
    el.textContent = `Running: app ${appVer} · CLI ${cliVer}${srcPart}`;
    if (info || updateState) $("#app-version").textContent = $("#app-version").title = `a4sx Mesh ${appVer}`;
    syncLayout4VersionAbout();
  }
  const pathEl = $("#host-cli-path");
  if (pathEl) {
    if (cliMeta.path) {
      pathEl.hidden = false;
      pathEl.textContent = `CLI path: ${cliMeta.path}`;
    } else {
      pathEl.hidden = true;
      pathEl.textContent = "";
    }
  }
  const noteEl = $("#host-cli-note");
  if (noteEl) {
    if (cliMeta.note && !cliMeta.warning) {
      noteEl.hidden = false;
      noteEl.textContent = cliMeta.note;
    } else {
      noteEl.hidden = true;
      noteEl.textContent = "";
    }
  }
  const warnTargets = [
    [$("#host-cli-warning"), $("#host-cli-warning-text"), $("#host-cli-warning-link")],
    [$("#main-cli-warning"), $("#main-cli-warning-text"), $("#main-cli-warning-link")],
  ];
  const safeWarnURL = cliMeta.warning ? safeSessionExchangeURL(cliMeta.warningURL) : "";
  for (const [warnBox, warnText, warnLink] of warnTargets) {
    if (!warnBox || !warnText) continue;
    if (cliMeta.warning) {
      warnBox.hidden = false;
      warnText.textContent = cliMeta.warning;
      if (warnLink) {
        warnLink.hidden = !safeWarnURL;
        warnLink.dataset.url = safeWarnURL;
      }
    } else {
      warnBox.hidden = true;
      warnText.textContent = "";
      if (warnLink) {
        warnLink.hidden = true;
        warnLink.dataset.url = "";
      }
    }
  }
  const tb = $("#tb-test-build");
  if (tb) {
    tb.hidden = !((info && info.test_build) || (updateState && updateState.test_build));
  }
}

let dismissedUpdateVersion = "";
let lastUpdateFailure = null; // { summary, error, failedCheck, manifestChanged, restartFailed } | null
let lastUpdateProgress = null; // { active, phase, label, bytes, total } | null
let updateProgressTimer = null;

function formatUpdateProgressText(p) {
  if (!p || !p.active) return "";
  const label = p.label || "Updating…";
  if (p.phase === "downloading" && typeof p.bytes === "number" && p.bytes > 0) {
    const mb = (p.bytes / (1024 * 1024)).toFixed(1);
    if (typeof p.total === "number" && p.total > 0) {
      const totalMb = (p.total / (1024 * 1024)).toFixed(1);
      return `${label} ${mb} / ${totalMb} MB`;
    }
    return `${label} ${mb} MB`;
  }
  return label;
}

function stopUpdateProgressPoll() {
  if (updateProgressTimer !== null) {
    clearInterval(updateProgressTimer);
    updateProgressTimer = null;
  }
  lastUpdateProgress = null;
}

function startUpdateProgressPoll() {
  stopUpdateProgressPoll();
  const tick = async () => {
    if (!updateBusy) { stopUpdateProgressPoll(); return; }
    try {
      const p = await call("UpdateProgress");
      if (p && p.active && updateBusy) {
        lastUpdateProgress = p;
        renderUpdateBanner();
      }
    } catch (_) {}
  };
  tick();
  updateProgressTimer = setInterval(tick, 350);
}

function renderUpdateBanner() {
  renderRunningVersions();
  const btn = $("#header-update");
  const uBtn = $("#update-restart");
  const dlBtn = $("#open-download-page");
  const pill = $("#update-status-pill");
  const summary = $("#update-status-summary");
  const whatsNewEl = $("#update-whats-new");
  const hBanner = $("#home-update-banner");
  const hTitle = $("#home-update-title");
  const hNotes = $("#home-update-notes");
  const hKeep = $("#home-update-keep");
  const hBtn = $("#home-update-btn");
  const avail = !!(updateState && updateState.available);
  const selfUpdateSupported = !!(updateState && updateState.self_update_supported);
  const selfUpdateReason = updateState && typeof updateState.self_update_reason === "string" ? updateState.self_update_reason.trim() : "";
  const checkErr = updateState && typeof updateState.error === "string" ? updateState.error.trim() : "";
  const latestVer = updateState && updateState.latest_version ? String(updateState.latest_version).replace(/^v/, "") : "";
  const latestTag = latestVer ? `v${latestVer}` : "";
  const whatsNew = updateState && typeof updateState.whats_new === "string" ? updateState.whats_new.trim() : "";
  const progressText = updateBusy ? formatUpdateProgressText(lastUpdateProgress) : "";

  if (whatsNewEl) {
    whatsNewEl.textContent = whatsNew;
    whatsNewEl.hidden = !(avail && whatsNew);
  }

  if (hBanner && hTitle && hNotes && hKeep && hBtn) {
    if (lastUpdateFailure) {
      const failInfo = formatModalErrorPayload(lastUpdateFailure, "Could not update a4sx Mesh right now.");
      hBanner.hidden = false;
      hBanner.className = "attention-banner update-banner is-error";
      hBanner.setAttribute("role", "alert");
      hTitle.textContent = lastUpdateFailure.summary || failInfo.message;
      const failSub = (lastUpdateFailure.error && isPlainErrorSentence(lastUpdateFailure.error))
        ? safeErrorText(lastUpdateFailure.error)
        : (failInfo.message !== (lastUpdateFailure.summary || "") ? failInfo.message : "");
      hNotes.textContent = failSub;
      hNotes.hidden = !failSub;
      hKeep.hidden = true;
      hBtn.hidden = false;
      hBtn.disabled = updateBusy || restartBusy;
      if (lastUpdateFailure.restartFailed) {
        hBtn.textContent = "Restart app";
      } else if (lastUpdateFailure.failedCheck || lastUpdateFailure.manifestChanged) {
        hBtn.textContent = "Check again";
      } else if (selfUpdateSupported && avail) {
        hBtn.textContent = "Try again";
      } else {
        hBtn.textContent = "Open download page";
      }
    } else if (avail && latestVer !== dismissedUpdateVersion) {
      hBanner.hidden = false;
      hBanner.className = "attention-banner update-banner";
      hBanner.setAttribute("role", "status");
      hTitle.textContent = updateBusy
        ? (latestTag ? `Updating to ${latestTag}…` : "Updating…")
        : (latestTag ? `Update available: ${latestTag}` : "Update available");
      const bannerNotes = updateBusy ? (progressText || "Updating…") : whatsNew;
      hNotes.textContent = bannerNotes;
      hNotes.hidden = !bannerNotes;
      hKeep.hidden = false;
      hBtn.hidden = false;
      hBtn.disabled = updateBusy || restartBusy;
      hBtn.textContent = updateBusy
        ? "Updating…"
        : (selfUpdateSupported
          ? (latestTag ? `Update to ${latestTag} and restart` : "Update and restart")
          : "Open download page");
    } else {
      hBanner.hidden = true;
    }
  }

  btn.hidden = !avail && !updateBusy;
  if (avail && selfUpdateSupported) {
    btn.title = latestTag ? `Update to ${latestTag} and restart` : "Update and restart";
    btn.textContent = updateBusy ? "Updating…" : (latestTag ? `Update · ${latestTag}` : "Update");
    $("#popover-update-hint").textContent = latestTag || "Available";
  } else if (avail && !selfUpdateSupported) {
    btn.title = "Open download page";
    btn.textContent = latestTag ? `Update · ${latestTag}` : "Update";
    $("#popover-update-hint").textContent = latestTag || "Available";
  } else {
    if (updateBusy) btn.textContent = "Updating…";
    $("#popover-update-hint").textContent = "";
  }
  btn.disabled = updateBusy || restartBusy;

  if (updateBusy && progressText) {
    if (pill) {
      pill.hidden = false;
      pill.textContent = "Updating…";
      pill.className = "pill pill-dim";
    }
    if (summary) {
      summary.textContent = progressText;
    }
    if (uBtn) {
      uBtn.hidden = !avail || !selfUpdateSupported;
      uBtn.disabled = true;
      uBtn.textContent = "Updating…";
    }
    if (dlBtn) {
      dlBtn.hidden = true;
    }
    return;
  }

  if (avail && !selfUpdateSupported) {
    if (pill) {
      pill.hidden = false;
      pill.textContent = "Update available";
      pill.className = "pill pill-accent";
    }
    if (summary) {
      const reasonPart = selfUpdateReason ? ` ${selfUpdateReason}` : "";
      summary.textContent = latestVer
        ? `Update available: ${latestVer}.${reasonPart} Download it from the a4sx download page.`
        : `Update available.${reasonPart} Download it from the a4sx download page.`;
    }
    if (dlBtn) {
      dlBtn.hidden = false;
      dlBtn.textContent = "Open download page";
    }
    if (uBtn) {
      uBtn.hidden = true;
    }
  } else if (avail && selfUpdateSupported) {
    if (pill) {
      pill.hidden = false;
      pill.textContent = "Update available";
      pill.className = "pill pill-accent";
    }
    if (summary) {
      summary.textContent = latestVer ? `Update available: ${latestVer}` : "Update available";
    }
    if (dlBtn) {
      dlBtn.hidden = true;
    }
    if (uBtn) {
      uBtn.hidden = false;
      uBtn.classList.add("btn-primary");
      uBtn.textContent = updateBusy
        ? "Updating…"
        : (latestTag ? `Update to ${latestTag} and restart` : "Update and restart");
    }
  } else if (checkErr) {
    if (pill && !updateBusy) {
      pill.hidden = false;
      pill.textContent = "Check failed";
      pill.className = "pill pill-bad";
    }
    if (summary && !updateBusy) {
      summary.textContent = checkErr;
    }
    if (dlBtn) {
      dlBtn.hidden = !!updateState.failed_check; // never a download by hand after a failed check
      dlBtn.textContent = "Open download page";
    }
    if (uBtn) {
      uBtn.hidden = true;
    }
  } else {
    const hasChecked = !!(updateState && (updateState.checked_at || updateState.last_checked || updateState.last_check || updateState.checked));
    if (pill && !updateBusy) {
      pill.hidden = false;
      if (hasChecked) {
        pill.textContent = "Up to date";
        pill.className = "pill pill-ok";
      } else {
        pill.textContent = "Not checked yet";
        pill.className = "pill pill-dim";
      }
    }
    if (summary && !updateBusy) {
      summary.textContent = hasChecked ? "Up to date" : "Not checked yet";
    }
    if (dlBtn) {
      dlBtn.hidden = true;
    }
    if (uBtn) {
      uBtn.hidden = true;
    }
  }
}

async function loadUpdateStatus() {
  try { updateState = await call("UpdateStatus"); renderUpdateBanner(); } catch (_) {}
}

function applyExperimentalUpdatesRowVisibility() {
  const row = $("#setting-experimental-updates-row");
  if (row) row.hidden = !expUpdatesRowVisible;
}

async function loadExperimentalUpdates() {
  const el = $("#setting-experimental-updates");
  if (!el) return;
  let on = false;
  try {
    on = Boolean(await call("ExperimentalUpdates"));
    el.checked = on;
  } catch (_) {
    el.checked = false;
  }
  if (on) {
    expUpdatesRowVisible = true;
    applyExperimentalUpdatesRowVisibility();
    return;
  }
  try {
    expUpdatesRowVisible = Boolean(await call("ExperimentalUpdatesVisible"));
  } catch (_) {
    expUpdatesRowVisible = false;
  }
  applyExperimentalUpdatesRowVisibility();
}

const oldLayoutSwitch = $("#setting-old-layout");
if (oldLayoutSwitch) {
  oldLayoutSwitch.onchange = async (e) => {
    const want = Boolean(e.target.checked);
    let res;
    try { res = await call("SetOldLayout", want); }
    catch (err) { res = { old_layout: !want, error: "Couldn't save this setting.", error_detail: String((err && err.message) || err) }; }
    oldLayoutSwitch.checked = Boolean(res && res.old_layout);
    if (info) info.old_layout = oldLayoutSwitch.checked;
    if (res && res.error) showToast({ ok: false, status: "error", summary: res.error, error: res.error_detail || "" }, false);
    else showToast({ ok: true, status: "ok", summary: want ? "The old view comes with the next start of the app." : "The new view comes with the next start of the app." }, false);
  };
}

const expUpdatesSwitch = $("#setting-experimental-updates");
if (expUpdatesSwitch) {
  expUpdatesSwitch.onchange = async (e) => {
    const want = Boolean(e.target.checked);
    try {
      const res = await call("SetExperimentalUpdates", want);
      if (res && res.error) {
        expUpdatesSwitch.checked = Boolean(res.experimental_updates);
        if (res.experimental_updates) expUpdatesRowVisible = true;
        applyExperimentalUpdatesRowVisibility();
        showToast({ ok: false, status: "error", summary: res.error, error: res.error_detail || "" }, false);
        return;
      }
      expUpdatesSwitch.checked = Boolean(res && res.experimental_updates);
      if (expUpdatesSwitch.checked) {
        expUpdatesRowVisible = true;
        applyExperimentalUpdatesRowVisibility();
      }
      loadUpdateStatus();
    } catch (err) {
      expUpdatesSwitch.checked = !want;
      showToast({ ok: false, status: "error", summary: "Couldn't save experimental updates setting.", error: String((err && err.message) || err) }, false);
    }
  };
}

function presentUpdateResult(res) {
  if (!res) return;
  const pill = $("#update-status-pill");
  const dlBtn = $("#open-download-page");
  const [pillText, pillCls] = statusPillMeta(res);
  pill.hidden = false;
  pill.textContent = res.status === "ok" ? "Updated" : pillText;
  pill.className = "pill " + pillCls;
  $("#update-status-summary").textContent = res.summary || "";
  if (dlBtn && res.data && res.data.failed_check) {
    dlBtn.hidden = true; // never a download by hand after a failed check
  } else if (dlBtn && !res.ok && res.status !== "up_to_date" && res.status !== "pending") {
    dlBtn.hidden = false;
    dlBtn.textContent = "Open download page";
  }
  const logLines = [];
  if (res.summary) logLines.push(res.summary);
  if (res.error && res.error !== res.summary && !(res.output || "").includes(res.error)) logLines.push("Error: " + res.error);
  if (res.output) { if (logLines.length) logLines.push(""); logLines.push(res.output); }
  showHostLog(logLines.join("\n"));
  showToast(res, false);
}

function refreshAfterManifestChanged(res) {
  if (!res || !res.data || !res.data.manifest_changed) return;
  call("CheckForUpdates").then((st) => {
    if (st) {
      updateState = st;
      lastUpdateFailure = null;
      renderUpdateBanner();
      $("#update-status-summary").textContent = res.summary || "";
    }
  }).catch(() => {});
}

async function checkPendingNotice() {
  try {
    const n = await call("PopNotice");
    if (n && n.summary) {
      presentUpdateResult(n);
      refreshAfterManifestChanged(n);
    }
  } catch (_) {}
}

async function checkPendingNav() {
  try {
    const nav = await call("PopPendingNav");
    if (nav && nav.kind) openAttentionNav(nav);
  } catch (_) {}
}

async function runUpdateCheck() {
  if (updateBusy || restartBusy) return;
  updateBusy = true;
  lastUpdateFailure = null;
  const btn = $("#check-update");
  btn.disabled = true; btn.textContent = "Checking…";
  $("#update-restart").disabled = true;
  const pill = $("#update-status-pill");
  pill.hidden = false; pill.textContent = "Checking…"; pill.className = "pill pill-dim";
  $("#update-status-summary").textContent = "";
  try {
    updateState = await call("CheckForUpdates");
  } catch (err) {
    showToast({ ok: false, status: "error", summary: "Update check failed", error: String((err && err.message) || err) }, false);
  } finally {
    updateBusy = false;
    btn.disabled = false; btn.textContent = "Check for updates";
    $("#update-restart").disabled = false;
    renderUpdateBanner();
  }
}

async function runUpdateAndRestart() {
  if (updateBusy || restartBusy) return;
  if (!updateState || !updateState.available || !updateState.self_update_supported) {
    openHttpsURL(updateDownloadPageURL());
    return;
  }
  updateBusy = true;
  lastUpdateFailure = null;
  const uBtn = $("#update-restart");
  uBtn.disabled = true; uBtn.textContent = "Updating…";
  $("#check-update").disabled = true;
  $("#restart-app").disabled = true;
  startUpdateProgressPoll();
  renderUpdateBanner();
  let res;
  try { res = await call("UpdateAndRestart"); }
  catch (err) { res = { ok: false, action: "update", status: "error", summary: "Update failed", error: String((err && err.message) || err) }; }
  finally {
    stopUpdateProgressPoll();
    updateBusy = false;
    uBtn.disabled = false;
    $("#check-update").disabled = false;
    $("#restart-app").disabled = false;
    if (res && !res.ok && res.status !== "up_to_date" && res.status !== "pending") {
      lastUpdateFailure = {
        summary: res.summary || "Update failed — your current version is still running",
        error: res.error || "",
        failedCheck: !!(res.data && res.data.failed_check),
        manifestChanged: !!(res.data && res.data.manifest_changed),
        restartFailed: !!(res.data && res.data.restart_failed),
      };
    }
    renderUpdateBanner();
  }
  presentUpdateResult(res);
  if (res.status === "up_to_date") {
    loadUpdateStatus();
  } else {
    refreshAfterManifestChanged(res);
  }
}

async function runRestartApp() {
  if (restartBusy || updateBusy) return;
  restartBusy = true;
  const btn = $("#restart-app");
  btn.disabled = true; btn.textContent = "Restarting…";
  renderUpdateBanner();
  let res;
  try { res = await call("RestartApp"); }
  catch (err) { res = { ok: false, action: "restart", status: "error", summary: "Couldn't restart a4sx Mesh", error: String((err && err.message) || err) }; }
  finally { restartBusy = false; btn.disabled = false; btn.textContent = "Restart app"; renderUpdateBanner(); }
  showToast(res, false);
}

$("#host-status-refresh").onclick = loadHostStatus;
$("#check-update").onclick = runUpdateCheck;
$("#open-download-page").onclick = () => openHttpsURL(updateDownloadPageURL());
for (const cliWarnLinkBtn of [$("#host-cli-warning-link"), $("#main-cli-warning-link")]) {
  if (cliWarnLinkBtn) {
    cliWarnLinkBtn.onclick = () => {
      const u = safeSessionExchangeURL(cliWarnLinkBtn.dataset.url || "");
      if (u) openHttpsURL(u);
    };
  }
}
$("#update-restart").onclick = runUpdateAndRestart;
$("#header-update").onclick = () => {
  if (updateState && updateState.available && updateState.self_update_supported) {
    runUpdateAndRestart();
  } else {
    openHttpsURL(updateDownloadPageURL());
  }
};
const homeUpdateBtn = $("#home-update-btn");
if (homeUpdateBtn) {
  homeUpdateBtn.onclick = () => {
    if (lastUpdateFailure && lastUpdateFailure.restartFailed) {
      runRestartApp();
    } else if (lastUpdateFailure && (lastUpdateFailure.failedCheck || lastUpdateFailure.manifestChanged)) {
      runUpdateCheck();
    } else if (updateState && updateState.available && updateState.self_update_supported) {
      runUpdateAndRestart();
    } else {
      openHttpsURL(updateDownloadPageURL());
    }
  };
}
const homeUpdateDismiss = $("#home-update-dismiss");
if (homeUpdateDismiss) {
  homeUpdateDismiss.onclick = () => {
    if (lastUpdateFailure) {
      lastUpdateFailure = null;
    } else {
      dismissedUpdateVersion = updateState && updateState.latest_version ? String(updateState.latest_version).replace(/^v/, "") : "";
    }
    renderUpdateBanner();
  };
}
$("#restart-app").onclick = runRestartApp;
$("#host-log-clear").onclick = () => showHostLog("");
window.addEventListener("focus", checkPendingNotice);
window.addEventListener("focus", checkPendingNav);

// ---- Accounts & Usage view
const PROVIDER_META = {
  "antigravity": ["A", "#3b82f6", "Antigravity"],
  "claude-code": ["C", "#d97757", "Claude Code"],
  "cursor": ["Cu", "#8b5cf6", "Cursor"],
  "a4sx-router": ["R", "#0284c7", "a4sx Router"],
};

function accountLimitsEl(limits) {
  if (!limits || !limits.length) return null;
  return domEl("div", { class: "acct-limits" }, ...limits.map((w) => {
    const pct = Math.round(Number(w.remaining_pct) || 0);
    const rs = resetIn(w.resets_at);
    return domEl("div", { class: "limit-item" },
      ringSVG(pct, 28),
      domEl("div", { class: "limit-text" },
        domEl("span", { class: "limit-head", text: `${w.label} · ${pct}% left` }),
        rs ? domEl("span", { class: "limit-sub", text: rs }) : null
      )
    );
  }));
}

function renderAccounts() {
  const list = $("#accounts-list");
  const meta = $("#accounts-meta");
  const banner = $("#accounts-router-banner");

  // Relay / router quota bar banner when signed in & usage available
  const usage = (w1cUsageOverride && typeof w1cUsageOverride === "object") ? w1cUsageOverride : ((snap && snap.usage) || {});
  const bt = usage.bytes_today;
  const lk = usage.links;
  const rt = usage.router;
  if (snap && isSignedIn(snap.me) && (bt || lk || rt)) {
    const hasLimit = bt && bt.limit > 0;
    const usedPct = hasLimit ? Math.min(100, Math.round((bt.used / bt.limit) * 100)) : 0;
    const plan = (usage.mesh_plan || {}).plan_name || usage.plan || "a4sx";
    const summaryParts = [];
    if (bt && typeof bt.used === "number") {
      summaryParts.push(hasLimit ? `${bytes(bt.used)} used of ${bytes(bt.limit)} today (${100 - usedPct}% left)` : `${bytes(bt.used)} relay today`);
    }
    const mp = usage.mesh_plan || {};
    if (mp.cells && mp.cells_outside && typeof mp.cells.used === "number" && typeof mp.cells_outside.used === "number") {
      const fmtC = (c) => (typeof c.max === "number" ? `${c.used} of ${c.max}` : `${c.used} (no limit)`);
      summaryParts.push(`in your meshes: ${fmtC(mp.cells)}; elsewhere: ${fmtC(mp.cells_outside)}`);
    }
    if (lk && typeof lk.open === "number") {
      summaryParts.push(lk.limit > 0 ? `${lk.open} / ${lk.limit} links` : plural(lk.open, "open link"));
    }
    if (rt && typeof rt.requests_today === "number") {
      summaryParts.push(plural(rt.requests_today, "request") + " today");
    }
    if (rt && typeof rt.tokens_today === "number") {
      summaryParts.push(`${rt.tokens_today} tokens today`);
    }
    banner.hidden = false;
    banner.replaceChildren(
      domEl("div", { class: "panel-row" },
        domEl("div", { class: "panel-row-info" },
          domEl("div", { class: "panel-row-title" },
            domEl("span", { text: "a4sx Usage Summary" }),
            domEl("span", { class: "pill pill-accent", text: plan })
          ),
          domEl("div", { class: "muted panel-row-sub", text: summaryParts.join(" · ") || "Connected to a4sx router" })
        ),
        hasLimit ? domEl("span", { class: "muted hint-text", text: `${usedPct}% used` }) : null
      ),
      hasLimit ? domEl("div", { class: "quota-bar-track" },
        domEl("div", { class: "quota-bar-fill", style: { width: `${usedPct}%`, background: usedPct > 90 ? C.bad : (usedPct > 70 ? C.warnSolid : C.accent) } })
      ) : null
    );
  } else {
    banner.hidden = true;
  }

  if (!accountsSnap) {
    list.replaceChildren(domEl("div", { class: "empty-card", text: "Checking usage…" }));
    meta.textContent = "Refreshes every 5 min";
    renderAccountPill();
    return;
  }
  const mins = Math.max(1, Math.round((accountsSnap.cache_ttl_seconds || 300) / 60));
  const upd = accountsSnap.updated_at ? ` · updated ${new Date(accountsSnap.updated_at * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}` : "";
  meta.textContent = `Refreshes every ${mins} min${upd}`;
  const items = accountsSnap.accounts || [];
  if (!items.length) {
    list.replaceChildren(domEl("div", { class: "empty-state", text: "No local subscription or router accounts detected." }));
    renderAccountPill();
    return;
  }
  list.replaceChildren(...items.map((a) => {
    const [letter, col, title] = PROVIDER_META[a.provider] || ["?", "#52525b", a.provider || "Account"];
    const modeLabel = a.billing_mode === "router" ? "Router" : "Subscription";
    const modeCls = a.billing_mode === "router" ? "pill-accent" : "pill-dim";
    const cells = (a.cells && a.cells.length) ? `Cells: ${a.cells.join(", ")}` : "No local cells";
    const hasLimits = Array.isArray(a.limits) && a.limits.length > 0;
    const sumLow = String(a.usage_summary || "").toLowerCase();
    const isUnavailable = sumLow.includes("not shown by") || sumLow.includes("not exposed locally");
    let routerBar = null;
    if (a.billing_mode === "router" && typeof a.used_pct === "number") {
      const pct = Math.max(0, Math.min(100, Math.round(a.used_pct)));
      routerBar = domEl("div", { class: "quota-bar-track" }, domEl("div", { class: "quota-bar-fill", style: { width: `${pct}%` } }));
    }
    return domEl("div", { class: "acct-card" },
      domEl("div", { class: "acct-top" },
        domEl("div", { class: "acct-provider" }, domEl("span", { class: "badge", style: { background: col }, text: letter }), title),
        domEl("div", { class: "acct-pills" },
          domEl("span", { class: "pill " + modeCls, text: modeLabel }),
          a.source ? domEl("span", { class: "pill pill-dim", text: a.source }) : null,
          a.plan ? domEl("span", { class: "pill pill-ok", text: a.plan }) : null
        )
      ),
      domEl("div", { class: "acct-name", text: a.account || "" }),
      domEl("div", { class: "acct-cells", text: cells }),
      hasLimits ? accountLimitsEl(a.limits) : domEl("div", { class: "acct-usage" + (isUnavailable ? " dim" : ""), text: a.usage_summary || "" }),
      routerBar
    );
  }));
  renderAccountPill();
  renderLayout4AccountInline();
}

async function loadAccounts(force) {
  if (accountsBusy && !force) return;
  accountsBusy = true;
  const btn = $("#accounts-refresh");
  if (force) { btn.disabled = true; btn.textContent = "Refreshing…"; }
  try {
    accountsSnap = await call(force ? "RefreshAccounts" : "Accounts");
    if (force && snap && isSignedIn(snap.me)) {
      try {
        const uRes = await call("GetMeshUsage");
        if (uRes && uRes.ok && uRes.data) w1cUsageOverride = uRes.data;
      } catch (_) {}
    }
    renderAccounts();
    if (snap) render();
  } catch (_) {}
  finally {
    accountsBusy = false;
    btn.disabled = false;
    btn.textContent = "Refresh";
  }
}

$("#accounts-refresh").onclick = () => loadAccounts(true);

// ---- bootstrap
applyPaneLayout();
updateNavButtons();
loadWindowChrome();
call("Info").then((r) => { info = r; if (oldLayoutSwitch) oldLayoutSwitch.checked = Boolean(r && r.old_layout); applyLayout4Mode(); applyLayout4DeepLinkFromSearch(); updateDataInfo(); renderRunningVersions(); render(); }).catch(() => {});
pollLoginStatus(false);
loadAutostart();
loadAgain();
loadCellKeyPageStatus();
loadHostSetup(false);
loadAccounts(false);
loadUpdateStatus();
const isPageHidden = () => typeof document !== "undefined" && Boolean(document.hidden);
setInterval(() => { if (!isPageHidden()) loadAccounts(false); }, 60000);
setInterval(() => { if (!isPageHidden()) loadUpdateStatus(); }, 5 * 60 * 1000);
loadSnap();
setInterval(() => { if (!isPageHidden()) pollSnap(); }, 2000);
loadLive();
setInterval(() => {
  if (isPageHidden()) return;
  const intervalMs = currentView === "traffic" ? 1000 : 3000;
  if (Date.now() - lastLivePollMs >= intervalMs) loadLive();
}, 1000);
if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
  document.addEventListener("visibilitychange", () => {
    traffic.syncAnim();
    if (!document.hidden) {
      loadSnap();
      loadLive();
    }
  });
}

// ---- + Add a chat: begin
let addChatAdded = new Set();
let addChatBusy = false;
let addChatApproveState = null;
let addChatApproveSeq = 0;
let addChatFocusSessionID = "";

function addChatMeshes() {
  const list = (snap && snap.meshes && Array.isArray(snap.meshes.meshes)) ? snap.meshes.meshes : [];
  return list.filter((m) => m && m.mesh_id);
}

function addChatFillMeshes(preferMeshID, preferMeshName) {
  const sel = $("#addchat-mesh-select");
  const wrap = $("#addchat-mesh-wrap");
  if (!sel) return "";
  const list = addChatMeshes().slice();
  if (preferMeshID && !list.some((m) => m.mesh_id === preferMeshID)) {
    list.unshift({ mesh_id: preferMeshID, name: preferMeshName || preferMeshID });
  }
  sel.replaceChildren(...list.map((m) => {
    return domEl("option", { value: m.mesh_id, text: formatMeshOptionLabel(m, list) });
  }));
  if (list.length === 0) {
    if (wrap) wrap.hidden = true;
    return "";
  }
  // Only ask which mesh when the user actually has more than one mesh to choose from.
  if (wrap) wrap.hidden = list.length <= 1;
  const target = preferMeshID && list.some((m) => m.mesh_id === preferMeshID) ? preferMeshID : list[0].mesh_id;
  sel.value = target;
  return target;
}

function addChatBadgeColor(badge) {
  switch (badge) {
    case "CC": return "#e08a5b";
    case "AG": return "#8fb4ff";
    case "CX": return "#74c7b8";
    case "OC": return "#b6a2f2";
    case "GK": return "#f0c36d";
    case "CR": return "#7fd1ae";
    case "CG": return "#74c7b8";
    default: return "#9aa4b2";
  }
}

function addChatReasonText(c) {
  const prog = (c && c.program) || "This program";
  switch (c && c.reason_code) {
    case "cli_too_old": {
      const minVer = (c && c.min_cli_version) || "";
      const article = /^[aeiou]/i.test(prog) ? "an" : "a";
      if (minVer) {
        return `Update the a4sx CLI to ${minVer} or newer to add ${article} ${prog} chat.`;
      }
      return `Update the a4sx CLI to add ${article} ${prog} chat.`;
    }
    case "agy_id_not_ready": return "Antigravity chat ID is not ready yet.";
    case "missing_pid": return "Claude Code isn't ready yet. Wait a moment, then press Refresh.";
    case "unsupported_program":
    default:
      return `${prog} can't be added with one click yet.`;
  }
}

function addChatNoteText(c) {
  const prog = (c && c.program) || "This program";
  switch (c && c.note_code) {
    case "plugin_not_installed":
      return "Set up Claude Code once so this chat can receive messages, then reopen the chat.";
    case "needs_restart":
      return "Reopen this chat once after adding so it can receive messages; your conversation stays.";
    case "agy_inbox_mode":
      return "Antigravity receives mesh messages when it checks its inbox or through the a4sx plugin.";
    case "pull_inbox_mode":
      if (String(prog).toLowerCase() === "cursor") {
        const cn = cursorAppOnlyNotice("cursor", prog);
        if (cn) return cn;
      }
      if (c && c.harness === "chatgpt-codex") {
        return "This chat gets its own cell. New messages wait here until you ask it to read them.";
      }
      const base = `All ${prog} chats on this computer share this cell.`;
      if (c && c.wake_mode === "auto") return base;
      return `${base} New messages wait until you ask ${prog} to read them.`;
    default:
      return "";
  }
}

function addChatNoteEl(c) {
  const noteText = addChatNoteText(c);
  return noteText ? domEl("div", { class: "muted addchat-item-note", text: noteText }) : null;
}

function setAddChatPluginInstallNote(el) {
  if (!el) return;
  el.textContent = "Set up Claude Code once, then reopen this chat so it can receive messages.";
}

function addChatPeerSuggestion(meshID, addedName) {
  const mp = (snap && snap.mesh_peers && meshID) ? snap.mesh_peers[meshID] : null;
  const peers = Array.isArray(mp) ? mp : ((mp && Array.isArray(mp.peers)) ? mp.peers : []);
  const other = peers.find((p) => p && p.name && p.name !== addedName);
  if (other) return `Try it: ask "${other.name}" what it's working on.`;
  return "Add a second chat to try sending messages between them.";
}

function stopAddChatApprovalPoll() {
  addChatApproveSeq++;
  if (addChatApproveState) {
    if (addChatApproveState.pollTimer) {
      clearInterval(addChatApproveState.pollTimer);
    }
    if (addChatApproveState.btn && !addChatAdded.has(addChatApproveState.key)) {
      addChatApproveState.btn.disabled = false;
      addChatApproveState.btn.textContent = "Add";
      if (addChatApproveState.nameInput) addChatApproveState.nameInput.disabled = false;
    }
    addChatApproveState = null;
  }
  const approveWrap = $("#addchat-approve-wrap");
  const approveCode = $("#addchat-approve-code");
  const approveHint = $("#addchat-approve-hint");
  if (approveWrap) approveWrap.hidden = true;
  if (approveCode) approveCode.textContent = "";
  if (approveHint) approveHint.textContent = "";
}

function addChatDoneMessage(addedName, chat, res) {
  const noteCode = (res && res.note_code) || (chat && chat.note_code) || "";
  if (noteCode === "pull_inbox_mode") {
    if (chat && chat.harness === "chatgpt-codex") {
      return `“${addedName}” is in your mesh. This chat gets its own cell.`;
    }
    const prog = (res && res.program) || (chat && chat.program) || "This program";
    return `“${addedName}” is in your mesh. All ${prog} chats on this computer share this cell.`;
  }
  return `“${addedName}” is in your mesh. A chat in a mesh is called a cell.`;
}

function finishAddChatAdded(key, btn, nameInput, meshID, addedName, chat, res, wakeChoice) {
  addChatAdded.add(key);
  if (btn) {
    btn.textContent = "Added";
    btn.classList.remove("btn-primary");
    btn.classList.add("addchat-added");
    btn.disabled = true;
  }
  if (nameInput) nameInput.disabled = true;
  if (CELL_WAKING_UI_ENABLED && wakeChoice && wakeChoice.consented === true) {
    call("SetCellAutoWake", addedName, meshID, "on").then((wres) => {
      if (wres && !wres.ok) showToast(wres, !!(wres.output || wres.error));
    }).catch((err) => {
      showToast({ ok: false, action: "cell-wake", status: "error", summary: "Couldn't turn on waking", error: String((err && err.message) || err) }, true);
    });
  }
  const approveWrap = $("#addchat-approve-wrap");
  if (approveWrap) approveWrap.hidden = true;
  const doneEl = $("#addchat-done");
  const doneMsg = $("#addchat-done-msg");
  const doneTry = $("#addchat-done-try");
  if (doneMsg) {
    doneMsg.textContent = addChatDoneMessage(addedName, chat, res);
  }
  if (doneTry) {
    const noteCode = (res && res.note_code) || (chat && chat.note_code) || "";
    if (noteCode === "plugin_not_installed") {
      setAddChatPluginInstallNote(doneTry);
    } else if (noteCode === "needs_restart") {
      doneTry.textContent = "Reopen this chat once so it can receive messages; your conversation stays.";
    } else if (noteCode === "pull_inbox_mode" && res && res.mcp_config_installed === false) {
      const prog = (chat && chat.harness === "chatgpt-codex")
        ? "ChatGPT"
        : ((res && res.program) || (chat && chat.program) || "this program");
      doneTry.textContent = `Set up ${prog} in ${layout4Enabled() ? "More" : "Settings"} › Programs, then open a new chat.`;
    } else {
      doneTry.textContent = addChatPeerSuggestion(meshID, addedName);
    }
    doneTry.hidden = false;
  }
  if (doneEl) doneEl.hidden = false;
  loadSnap();
}

function addChatWaitingHint() {
  const acct = typeof signedInAppAccount === "function" ? signedInAppAccount() : "";
  if (acct) {
    return `Waiting for approval in your browser… Make sure your browser is signed in as ${acct}. Close this window to stop waiting.`;
  }
  return "Waiting for approval in your browser… Make sure your browser is signed in with the same a4sx account as this app. Close this window to stop waiting.";
}

function addChatNormName(name) {
  return String(name || "").trim().toLowerCase();
}

function addChatSessionMatches(r, sessionID, pid) {
  if (!r) return false;
  if (sessionID && String(r.session_id || "") === sessionID) return true;
  if (pid > 0 && Number(r.pid) === pid) return true;
  return false;
}

function detectAddChatApprovalDone(s, pending) {
  if (!s || !pending) return null;
  const meshID = String(pending.meshId || pending.meshID || "").trim();
  const chosenName = String(pending.cellName || "").trim();
  const chosenNorm = addChatNormName(chosenName);
  const sessionID = String(pending.sessionId || pending.sessionID || "").trim();
  const pid = Number(pending.pid) || 0;
  const cells = typeof cellsOf === "function"
    ? cellsOf(s)
    : ((s.cells && Array.isArray(s.cells.cells)) ? s.cells.cells : (Array.isArray(s.local_cells) ? s.local_cells : []));

  // (a) A bound session or local cell in snap matches pending.sessionId (or pending.pid).
  if (sessionID || pid > 0) {
    const sessions = Array.isArray(s.sessions) ? s.sessions : [];
    const bound = sessions.find((r) => addChatSessionMatches(r, sessionID, pid) && r.cell);
    if (bound) {
      return { done: true, cell: String(bound.cell || chosenName || "") };
    }
    const boundCell = cells.find((c) => {
      if (!c) return false;
      if (meshID && c.mesh_id && c.mesh_id !== meshID) return false;
      return addChatSessionMatches(c, sessionID, pid) || addChatSessionMatches(c.local, sessionID, pid);
    });
    if (boundCell) {
      return { done: true, cell: String(boundCell.name || chosenName || "") };
    }
  }

  // (b) A NEW cell in pending.meshId matches the exact chosen pending.cellName (case-insensitive).
  if (chosenNorm) {
    const hit = cells.find((c) => c && addChatNormName(c.name) === chosenNorm && (!meshID || !c.mesh_id || c.mesh_id === meshID));
    const hitMeshID = meshID || String((hit && hit.mesh_id) || "").trim();
    const inBaseline = (nameNorm) => {
      if (hitMeshID && pending.baselineMeshCells instanceof Set) {
        return pending.baselineMeshCells.has(`${hitMeshID}:${nameNorm}`);
      }
      const base = pending.baselineCells;
      if (!base) return false;
      if (base instanceof Set) {
        if (base.has(nameNorm)) return true;
        for (const item of base) {
          if (addChatNormName(item) === nameNorm) return true;
        }
        return false;
      }
      if (Array.isArray(base)) {
        return base.some((item) => addChatNormName(item) === nameNorm);
      }
      return false;
    };
    if (hit && !inBaseline(chosenNorm)) {
      return { done: true, cell: String(hit.name || chosenName) };
    }
  }

  // Closed chat while waiting: no longer in open_chats / unattached_sessions / live unattached sessions.
  if (sessionID || pid > 0) {
    if (Array.isArray(s.open_chats)) {
      const stillOpen = s.open_chats.some((r) => addChatSessionMatches(r, sessionID, pid));
      if (!stillOpen) return { closed: true };
    } else if (Array.isArray(s.unattached_sessions)) {
      const stillUnattached = s.unattached_sessions.some((r) => addChatSessionMatches(r, sessionID, pid));
      if (!stillUnattached) return { closed: true };
    } else if (pending.wasUnattached && Array.isArray(s.sessions)) {
      const stillUnattached = s.sessions.some((r) => r && r.live !== false && !r.cell && addChatSessionMatches(r, sessionID, pid));
      if (!stillUnattached) return { closed: true };
    }
  }

  return null;
}

async function pollAddChatApproval(seq) {
  const st = addChatApproveState;
  if (!st || st.seq !== seq || st.polling) return;
  const errEl = $("#addchat-err");
  const hintEl = $("#addchat-approve-hint");
  if (Date.now() > st.expiresAtMs) {
    stopAddChatApprovalPoll();
    if (errEl) {
      showModalError(errEl, { status: "timeout" }, {
        fallback: "Browser confirmation timed out.",
        onClose: closeAddChatModal,
        extraActions: [makeActionBtn("Try again", () => loadAddChatList())],
      });
    }
    if (hintEl) hintEl.textContent = "The approval request expired before the chat was added.";
    return;
  }
  st.polling = true;
  try {
    call("Refresh").catch(() => {});
    const s = await call("Snapshot");
    if (!addChatApproveState || addChatApproveState.seq !== seq) return;
    if (s) {
      if (!snap || s.at !== snap.at) {
        snap = s;
        render();
        loadAccounts(false);
      }
      if (hintEl) {
        hintEl.textContent = addChatWaitingHint();
      }
      const verdict = detectAddChatApprovalDone(s, st);
      if (verdict && verdict.done) {
        const addedName = verdict.cell || st.cellName || st.fallbackName || "This chat";
        const { key, btn, nameInput, meshID, chat, res, wakeChoice } = st;
        addChatAdded.add(key);
        stopAddChatApprovalPoll();
        finishAddChatAdded(key, btn, nameInput, meshID, addedName, chat, res, wakeChoice);
        setTimeout(() => { loadSnap(); }, 600);
      } else if (verdict && verdict.closed) {
        stopAddChatApprovalPoll();
        if (errEl) {
          renderInlineErrorBox(errEl, "This chat was closed. Nothing was added.", {
            actions: [makeActionBtn("Refresh", () => loadAddChatList())],
          });
        }
      }
    }
  } catch (_) {
  } finally {
    if (addChatApproveState && addChatApproveState.seq === seq) {
      addChatApproveState.polling = false;
    }
  }
}

function startAddChatApprovalPoll(res, opts = {}) {
  stopAddChatApprovalPoll();
  const errEl = $("#addchat-err");
  const doneEl = $("#addchat-done");
  const approveWrap = $("#addchat-approve-wrap");
  const approveCode = $("#addchat-approve-code");
  const approveHint = $("#addchat-approve-hint");
  const approveOpen = $("#addchat-approve-open");
  const verifyURL = String((res && res.verify_url) || "").trim();
  const userCode = String((res && res.user_code) || "").trim();
  const urlValid = typeof isTrustedApproveURL === "function"
    ? isTrustedApproveURL(verifyURL)
    : /^https:\/\//.test(verifyURL);
  if (!urlValid || !/^[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(userCode)) {
    if (opts.btn) {
      opts.btn.disabled = false;
      opts.btn.textContent = "Add";
    }
    if (opts.nameInput) opts.nameInput.disabled = false;
    if (errEl) {
      const rawDetail = `verify_url=${verifyURL || "(missing)"}, user_code=${userCode || "(missing)"}`;
      renderInlineErrorBox(
        errEl,
        "Could not start browser approval because a4sx returned invalid details, so nothing was attached.",
        { detail: rawDetail }
      );
    }
    return false;
  }

  const seq = ++addChatApproveSeq;
  const chat = opts.chat || {};
  const meshID = String(opts.meshID || (res && res.mesh_id) || "").trim();
  const cellName = String(opts.cellName || (res && res.cell_name) || "").trim();
  const sessionID = String(chat.session_id || "").trim();
  const pid = Number(chat.pid) || 0;
  const baselineSnap = snap;
  const baselineCells = new Set(
    (typeof cellsOf === "function" ? cellsOf(baselineSnap) : []).map((c) => addChatNormName(c && c.name)).filter(Boolean)
  );
  const baselineRunning = new Set(
    (typeof cellsOf === "function" ? cellsOf(baselineSnap) : [])
      .map((c) => c && c.name)
      .filter((name) => name && typeof snapshotCellIsRunning === "function" && snapshotCellIsRunning(baselineSnap, name))
  );
  const wasUnattached = !!(
    baselineSnap &&
    Array.isArray(baselineSnap.sessions) &&
    (sessionID || pid > 0) &&
    baselineSnap.sessions.some((r) => r && r.live && !r.cell && typeof sessionMatchesTarget === "function" && sessionMatchesTarget(r, sessionID, pid))
  );
  const expiresInSec = Number(res && res.expires_in);
  const expiresAtMs = (Number.isFinite(expiresInSec) && expiresInSec > 0)
    ? Date.now() + expiresInSec * 1000
    : Date.now() + 10 * 60 * 1000;

  addChatApproveState = {
    seq,
    verificationURL: verifyURL,
    userCode,
    meshID,
    meshId: meshID,
    cellName,
    fallbackName: opts.fallbackName || chat.title || "This chat",
    sessionID,
    sessionId: sessionID,
    pid,
    key: opts.key,
    btn: opts.btn,
    nameInput: opts.nameInput,
    chat,
    res,
    wakeChoice: opts.wakeChoice || null,
    existingCell: false,
    hasBaseline: !!baselineSnap,
    baselineCells,
    baselineRunning,
    wasUnattached,
    expiresAtMs,
    polling: false,
    pollTimer: null,
  };

  if (doneEl) doneEl.hidden = true;
  if (approveCode) approveCode.textContent = userCode;
  if (approveHint) {
    approveHint.textContent = addChatWaitingHint();
  }
  if (approveWrap) approveWrap.hidden = false;

  if (res && res.browser_open_error) {
    if (errEl) {
      renderInlineErrorBox(errEl, "Couldn't open your browser automatically — click Open approval page to continue.", {
        actions: [makeActionBtn("Open approval page", () => {
          if (addChatApproveState && addChatApproveState.verificationURL) openHttpsURL(addChatApproveState.verificationURL);
        }, { primary: true })],
      });
    }
  } else if (errEl) {
    clearModalError(errEl);
  }

  if (approveOpen && typeof approveOpen.focus === "function") approveOpen.focus();

  addChatApproveState.pollTimer = setInterval(() => {
    pollAddChatApproval(seq);
  }, 2000);
  return true;
}

function renderAddChatList(view) {
  const headingEl = $("#addchat-open-heading");
  const listEl = $("#addchat-list");
  const emptyEl = $("#addchat-empty");
  const emptyStepsEl = $("#addchat-empty-steps");
  if (!listEl) return;

  if (headingEl) headingEl.textContent = "a4sx found these open chats";

  const chats = (view && Array.isArray(view.chats)) ? view.chats : [];
  addChatWakeWidgets = new Map();
  listEl.replaceChildren();
  if (chats.length === 0) {
    if (emptyEl) {
      const progs = detectedChatPrograms();
      emptyEl.textContent = progs.length
        ? `No open chats found right now. Open a chat in ${formatNameList(progs, "or")}, then press Refresh.`
        : "No open chats found right now. Open a chat in a supported program, then press Refresh.";
      emptyEl.hidden = false;
    }
    if (emptyStepsEl) renderEmptyChatSteps(emptyStepsEl, null);
    return;
  }
  if (emptyEl) emptyEl.hidden = true;
  if (emptyStepsEl) {
    emptyStepsEl.replaceChildren();
    emptyStepsEl.hidden = true;
  }

  let focusedRow = null;
  let focusedBtn = null;
  const groups = groupByProgram(chats, (c) => programGroupForOpenChat(c));
  for (const g of groups) {
    const headingId = `addchat-group-${g.id}`;
    const groupEl = domEl("div", { class: "addchat-group", role: "group", "aria-labelledby": headingId, dataset: { group: g.id } },
      domEl("h4", { class: "addchat-group-title", id: headingId, text: g.label })
    );
    const itemsEl = domEl("div", { class: "addchat-group-items" });

    for (const c of g.items) {
      const key = `${c.harness || ""}:${c.session_id || ""}:${c.pid || 0}`;
      const alreadyAdded = addChatAdded.has(key);
      const isWaiting = !!(addChatApproveState && addChatApproveState.key === key && !alreadyAdded);
      const subParts = [c.program || "Chat"];
      if (c.folder_base) subParts.push(c.folder_base);
      else if (c.folder) subParts.push(c.folder);

      let actionEl;
      let actionBtn = null;
      let nameInput = null;
      let wakeWidget = null;
      if (c.can_attach && c.note_code === "plugin_not_installed") {
        const setupBtn = domEl("button", {
          type: "button",
          class: "btn btn-sm btn-primary",
          text: "Set up",
        });
        setupBtn.onclick = () => handleSetupOpenChatProgram(c, setupBtn);
        actionBtn = setupBtn;
        actionEl = domEl("div", { class: "addchat-action" }, setupBtn);
      } else if (c.can_attach) {
        nameInput = domEl("input", {
          type: "text",
          class: "addchat-name-input",
          value: (isWaiting && addChatApproveState.cellName) ? addChatApproveState.cellName : (c.suggested_name || ""),
          placeholder: "name",
          maxlength: "48",
          disabled: alreadyAdded || isWaiting,
          "aria-label": `Name for ${c.title || c.program || "chat"}`,
        });
        const btn = domEl("button", {
          type: "button",
          class: "btn btn-sm " + (alreadyAdded ? "addchat-added" : "btn-primary"),
          text: alreadyAdded ? "Added" : (isWaiting ? "Waiting…" : "Add"),
          disabled: alreadyAdded || isWaiting,
        });
        if (isWaiting) {
          addChatApproveState.btn = btn;
          addChatApproveState.nameInput = nameInput;
        }
        const wakeSpec = wakeAskProgramSpec(c.harness);
        if (CELL_WAKING_UI_ENABLED && wakeSpec && wakeSpec.active && !alreadyAdded) {
          const safeId = `addchat-wake-${key.replace(/[^a-zA-Z0-9_-]/g, "_")}`;
          wakeWidget = createWakeAskComponent(wakeSpec.key, {
            idPrefix: safeId,
            programLabel: wakeSpec.label,
            compact: true,
          });
          addChatWakeWidgets.set(key, wakeWidget);
        }
        btn.onclick = () => handleAddOpenChat(c, key, btn, nameInput);
        actionBtn = btn;
        actionEl = domEl("div", { class: "addchat-action" }, nameInput, btn);
      } else {
        actionEl = domEl("div", { class: "addchat-unsupported muted", text: addChatReasonText(c) });
      }

      const isTarget = !!(addChatFocusSessionID && c.session_id && String(c.session_id) === addChatFocusSessionID);
      const row = domEl("div", { class: "addchat-item" + (c.can_attach ? "" : " is-unsupported") + (isTarget ? " is-target" : "") },
        domEl("div", { class: "addchat-row-top" },
          domEl("span", { class: "addchat-badge", style: { background: addChatBadgeColor(c.badge) }, text: c.badge || "AI" }),
          domEl("div", { class: "addchat-meta" },
            domEl("div", { class: "addchat-item-title", text: c.title || c.program || "Open chat" }),
            domEl("div", { class: "muted addchat-item-sub", text: subParts.join(" · ") })
          ),
          actionEl
        ),
        addChatNoteEl(c),
        wakeWidget ? wakeWidget.el : null
      );
      if (isTarget) {
        focusedRow = row;
        focusedBtn = actionBtn;
      }
      itemsEl.appendChild(row);
    }

    groupEl.appendChild(itemsEl);
    listEl.appendChild(groupEl);
  }
  if (focusedRow) {
    addChatFocusSessionID = "";
    if (typeof focusedRow.scrollIntoView === "function") focusedRow.scrollIntoView({ block: "nearest" });
    if (focusedBtn && !focusedBtn.disabled && typeof focusedBtn.focus === "function") focusedBtn.focus();
  }
}

async function loadAddChatList() {
  const errEl = $("#addchat-err");
  const btn = $("#addchat-refresh");
  if (errEl) clearModalError(errEl);
  if (btn) btn.disabled = true;
  try {
    const view = await call("OpenChats");
    renderAddChatList(view);
  } catch (err) {
    if (errEl) {
      showModalError(errEl, err, {
        fallback: "Could not check open chats on this computer.",
        onRetry: () => loadAddChatList(),
        onClose: closeAddChatModal,
      });
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function handleSetupOpenChatProgram(chat, btn) {
  if (addChatBusy) return;
  const errEl = $("#addchat-err");
  const doneEl = $("#addchat-done");
  const doneMsg = $("#addchat-done-msg");
  const doneTry = $("#addchat-done-try");
  if (errEl) clearModalError(errEl);
  const harness = (chat && chat.harness) || "claude-code";
  const program = PLUGIN_PROGRAMS[harness] || (chat && chat.program) || harness;
  const canMutate = !!(info && info.plugin_mutators_enabled === true);
  if (!canMutate) {
    if (errEl) {
      renderInlineErrorBox(errEl, `One-time ${program} setup isn't turned on in this build yet. Once it's set up, reopen this chat so it can receive messages.`);
    }
    return;
  }
  const copy = pluginConfirmCopy("install", harness);
  openConfirmModal({
    title: copy.title,
    body: copy.body,
    confirmLabel: copy.confirmLabel,
    onConfirm: async () => {
      addChatBusy = true;
      btn.disabled = true;
      btn.textContent = "Setting up…";
      try {
        const res = await call("InstallPlugin", harness);
        if (res && res.ok) {
          if (doneMsg) doneMsg.textContent = `${program} is set up. Reopen this chat once so it can receive messages.`;
          if (doneTry) { doneTry.textContent = ""; doneTry.hidden = true; }
          if (doneEl) doneEl.hidden = false;
          await loadAddChatList();
        } else {
          btn.disabled = false;
          btn.textContent = "Set up";
          if (errEl) {
            showModalError(errEl, res, {
              fallback: `Could not set up ${program} right now.`,
              onRetry: () => handleSetupOpenChatProgram(chat, btn),
              onClose: closeAddChatModal,
            });
          }
        }
      } catch (err) {
        btn.disabled = false;
        btn.textContent = "Set up";
        if (errEl) {
          showModalError(errEl, err, {
            fallback: `Could not set up ${program} right now.`,
            onRetry: () => handleSetupOpenChatProgram(chat, btn),
            onClose: closeAddChatModal,
          });
        }
      } finally {
        addChatBusy = false;
      }
    },
  });
}

async function handleAddOpenChat(chat, key, btn, nameInput) {
  if (addChatBusy) return;
  const errEl = $("#addchat-err");
  const doneEl = $("#addchat-done");
  const doneMsg = $("#addchat-done-msg");
  const doneTry = $("#addchat-done-try");
  if (errEl) clearModalError(errEl);

  const sel = $("#addchat-mesh-select");
  const meshID = sel ? sel.value.trim() : "";
  if (!meshID) {
    if (errEl) {
      const signedIn = isSignedIn(snap && snap.me);
      if (!signedIn) {
        renderInlineErrorBox(errEl, "Sign in to a4sx before adding a chat.", {
          actions: [makeActionBtn("Sign in to a4sx", () => { closeAddChatModal(); beginLogin(); }, { primary: true })],
        });
      } else {
        renderInlineErrorBox(errEl, "Select or create a mesh before adding a chat.", {
          actions: [makeActionBtn("Create a mesh", () => { closeAddChatModal(); openCreateMeshModal(); }, { primary: true })],
        });
      }
    }
    return;
  }

  const chosenName = (nameInput ? nameInput.value : (chat.suggested_name || "")).trim();
  if (chosenName && typeof isNewCellName === "function" && !isNewCellName(chosenName)) {
    if (errEl) renderInlineErrorBox(errEl, NEW_CELL_NAME_RULE);
    if (nameInput && typeof nameInput.focus === "function") nameInput.focus();
    return;
  }
  if (chosenName && typeof wizardCellNameTaken === "function" && wizardCellNameTaken(meshID, chosenName, snap)) {
    if (errEl) {
      renderInlineErrorBox(errEl, "You already have a cell with this name. Choose another name.");
    }
    return;
  }
  const wakeWidget = CELL_WAKING_UI_ENABLED ? (addChatWakeWidgets.get(key) || null) : null;
  const wakeChoice = (CELL_WAKING_UI_ENABLED && wakeWidget) ? wakeWidget.getState() : null;
  if (CELL_WAKING_UI_ENABLED && wakeChoice && wakeChoice.enabled === true && wakeChoice.consented !== true) {
    if (errEl) {
      renderInlineErrorBox(errEl, "Tick both consent boxes under automatic waking, or untick automatic waking to add this chat.");
    }
    return;
  }
  addChatBusy = true;
  btn.disabled = true;
  btn.textContent = "Adding…";
  if (nameInput) nameInput.disabled = true;

  try {
    const res = await call("AddOpenChat", String(chat.pid || ""), chat.session_id || "", chat.harness || "", meshID, chosenName);
    if (res && (res.status === "approve_in_browser" || res.pending_approval)) {
      btn.textContent = "Waiting…";
      btn.disabled = true;
      const code = String(res.user_code || "").trim();
      const approveWrap = $("#addchat-approve-wrap");
      if (approveWrap && typeof startAddChatApprovalPoll === "function") {
        startAddChatApprovalPoll(res, {
          chat,
          key,
          btn,
          nameInput,
          meshID,
          cellName: res.cell_name || chosenName || "",
          fallbackName: chat.title || "This chat",
          wakeChoice,
        });
      } else {
        if (doneMsg) {
          doneMsg.textContent = code
            ? `Approve in your browser with code ${code} to finish adding.`
            : "Approve in your browser to finish adding.";
        }
        if (doneTry) {
          doneTry.textContent = "";
          doneTry.hidden = true;
        }
        if (doneEl) doneEl.hidden = false;
      }
    } else if (res && res.ok && res.added !== false) {
      const addedName = res.cell_name || chosenName || chat.title || "This chat";
      if (typeof finishAddChatAdded === "function") {
        finishAddChatAdded(key, btn, nameInput, meshID, addedName, chat, res, wakeChoice);
      } else {
        addChatAdded.add(key);
        btn.textContent = "Added";
        btn.classList.remove("btn-primary");
        btn.classList.add("addchat-added");
        btn.disabled = true;
        if (doneMsg) {
          doneMsg.textContent = addChatDoneMessage(addedName, chat, res);
        }
        if (doneTry) {
          const noteCode = res.note_code || (chat && chat.note_code) || "";
          if (noteCode === "plugin_not_installed") {
            setAddChatPluginInstallNote(doneTry);
          } else if (noteCode === "needs_restart") {
            doneTry.textContent = "Reopen this chat once so it can receive messages; your conversation stays.";
          } else {
            doneTry.textContent = addChatPeerSuggestion(meshID, addedName);
          }
          doneTry.hidden = false;
        }
        if (doneEl) doneEl.hidden = false;
        loadSnap();
      }
    } else {
      btn.disabled = false;
      btn.textContent = "Add";
      if (nameInput) nameInput.disabled = false;
      const msg = (res && res.reason_code === "cli_too_old")
        ? addChatReasonText({
            program: res.program || (chat && chat.program),
            reason_code: res.reason_code,
            min_cli_version: res.min_cli_version,
          })
        : (res && res.unsupported)
          ? addChatReasonText(chat)
          : ((res && (res.summary || res.error)) || "Couldn't add this chat.");
      if (errEl) {
        const extraActions = [];
        if (res && res.reason_code === "cli_too_old") {
          extraActions.push(makeActionBtn("Check for updates", () => {
            closeAddChatModal();
            openSettings("host");
            if (typeof runUpdateCheck === "function") runUpdateCheck();
          }));
        }
        if (res && (res.reason_code === "cli_too_old" || res.unsupported)) {
          renderInlineErrorBox(errEl, msg, { actions: extraActions });
        } else {
          showModalError(errEl, res, {
            fallback: "Could not add this chat.",
            onRetry: () => handleAddOpenChat(chat, key, btn, nameInput),
            onClose: closeAddChatModal,
            extraActions,
          });
        }
      }
      if (mayHaveChanged(res)) loadSnap();
    }
  } catch (err) {
    btn.disabled = false;
    btn.textContent = "Add";
    if (nameInput) nameInput.disabled = false;
    if (errEl) {
      showModalError(errEl, err, {
        fallback: "Could not add this chat.",
        onRetry: () => handleAddOpenChat(chat, key, btn, nameInput),
        onClose: closeAddChatModal,
      });
    }
  } finally {
    addChatBusy = false;
  }
}

function addCellWizardEnabled() {
  return !!(info && info.add_cell_wizard_enabled === true);
}

function normalizeWizardMeshName(raw) {
  const trimmed = String(raw || "").trim();
  const normalized = trimmed.toLowerCase();
  return { input: trimmed, normalized, changed: normalized !== trimmed };
}

function wizardCellNamesInMesh(meshID, s = snap) {
  const mid = String(meshID || "").trim();
  if (!mid || typeof allMeshCells !== "function") return [];
  const seen = new Set();
  for (const c of allMeshCells(mid, s)) {
    const n = String((c && c.name) || "").trim().toLowerCase();
    if (n) seen.add(n);
  }
  return Array.from(seen);
}

function wizardCellNameTaken(meshID, name, s = snap) {
  const target = String(name || "").trim().toLowerCase();
  if (!target || !meshID) return false;
  return wizardCellNamesInMesh(meshID, s).includes(target);
}

function wizardSuggestFreeCellName(meshID, baseName, s = snap) {
  const base = String(baseName || "").trim().toLowerCase();
  if (!base) return "";
  const taken = new Set(wizardCellNamesInMesh(meshID, s));
  if (!taken.has(base)) return base;
  for (let i = 2; ; i++) {
    const cand = `${base}-${i}`;
    if (!taken.has(cand)) return cand;
  }
}

// OpenCode, Codex, and Grok Build are hidden for 1.0.7 companion compatibility.
const WIZARD_PROGRAMS = [
  { id: "claude-code", name: "Claude Code", badge: "CC", icon: "claude-color.svg", tileKey: "claude", supportsNewChat: false, modeHint: "Attach an open chat" },
  { id: "antigravity", name: "Antigravity", badge: "AG", icon: "antigravity-color.svg", tileKey: "antigravity", supportsNewChat: false, modeHint: "Attach a running window" },
  { id: "cursor", name: "Cursor", badge: "CU", icon: "cursor.svg", tileKey: "cursor", supportsNewChat: false, pullOnly: true, modeHint: "Pull-only (reads when asked)" },
];

function wizardCompactApproveURL(raw) {
  const s = String(raw || "").trim();
  if (!s) return "/meshes/claim";
  try {
    const u = new URL(s);
    const path = u.pathname || "/meshes/claim";
    return u.host + path;
  } catch (_) {
    const cut = s.search(/[?#]/);
    return cut >= 0 ? s.slice(0, cut) : s;
  }
}

function wizardApproveURLWithCode(raw, code) {
  const s = String(raw || "").trim();
  const c = String(code || "").trim();
  if (!s || !c) return s;
  try {
    const u = new URL(s);
    if (!u.searchParams.get("user_code")) {
      u.searchParams.set("user_code", c);
    }
    return u.toString();
  } catch (_) {
    return s;
  }
}

// Same online check as the left Chats tree green dot (sidebar.js chatStatusKind).
function isWizardCellOnlineByLeftTree(cellName, meshID) {
  if (!cellName || typeof window === "undefined" || typeof window.A4SXLocalCellStatus !== "function") {
    return false;
  }
  const st = window.A4SXLocalCellStatus({ cellName, meshID: meshID || "" });
  return Boolean(st && st.found === true && st.running === true);
}

let wizardPollTimer = null;
let wizardMsgPollTimer = null;
let wizardOpenPollTimer = null;

function stopAddCellWizardTimers() {
  if (wizardPollTimer) { clearInterval(wizardPollTimer); wizardPollTimer = null; }
  if (wizardMsgPollTimer) { clearInterval(wizardMsgPollTimer); wizardMsgPollTimer = null; }
  if (wizardOpenPollTimer) { clearInterval(wizardOpenPollTimer); wizardOpenPollTimer = null; }
}

function wizardHarnessMatches(chatHarness, progID) {
  const h = String(chatHarness || "").toLowerCase();
  const p = String(progID || "").toLowerCase();
  if (!h || !p) return false;
  if (h === p) return true;
  if (p === "claude-code" && (h === "claude" || h === "claude-vscode")) return true;
  if (p === "antigravity" && h === "agy") return true;
  if (p === "codex" && (h === "codex" || h === "chatgpt-codex")) return true;
  return false;
}

function wizardFormatClock(ts) {
  const d = ts ? new Date(ts) : new Date();
  if (Number.isNaN(d.getTime())) return "";
  return d.toTimeString().slice(0, 8);
}

function isWizardApproveURLAllowed(raw) {
  const s = String(raw || "").trim();
  if (!s) return false;
  if (typeof isTrustedApproveURL === "function" && isTrustedApproveURL(s)) return true;
  try {
    const u = new URL(s);
    const isLoopback = u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]";
    return (u.protocol === "http:" || u.protocol === "https:") && isLoopback && u.pathname === "/meshes/claim";
  } catch (_) {
    return false;
  }
}

function closeAddCellWizardModal() {
  stopAddCellWizardTimers();
  const existing = document.getElementById("modal-add-cell-wizard");
  if (existing) existing.remove();
  restoreModalFocus();
}

function openAddCellWizard(preferMeshID, preferMeshName, preferSessionID, preferProgramID, preferChat) {
  rememberModalTrigger();
  stopAddChatApprovalPoll();
  stopAddCellWizardTimers();
  const oldModal = $("#modal-add-chat");
  if (oldModal) oldModal.hidden = true;
  const existing = document.getElementById("modal-add-cell-wizard");
  if (existing) existing.remove();

  const meshes = typeof meshesOf === "function" ? meshesOf(snap) : [];
  let openChatsList = [];
  let openChatsLoaded = false;
  let openChatsError = "";

  const prefSessionID = String((preferChat && preferChat.session_id) || preferSessionID || "").trim();
  const hasPreferredChat = Boolean(preferChat || prefSessionID);
  let autoAdvanceToStep2 = hasPreferredChat;
  let openingYourChat = false;
  let openingYourChatErr = "";
  let openPollDeadline = 0;

  const resolveWizardProgramID = (raw) => {
    const needle = String(raw || "").trim();
    if (!needle) return "";
    const lower = needle.toLowerCase();
    const hit = WIZARD_PROGRAMS.find((p) =>
      p.id === needle ||
      p.id === lower ||
      wizardHarnessMatches(needle, p.id) ||
      String(p.name || "").toLowerCase() === lower
    );
    return hit ? hit.id : "";
  };

  const prefProgRaw = preferProgramID || (preferChat && (preferChat.harness || preferChat.program)) || "";
  const resolvedPrefProgID = resolveWizardProgramID(prefProgRaw);
  let selectedProgID = resolvedPrefProgID || WIZARD_PROGRAMS[0].id;
  let selectedChatMode = "open"; // "open" | "new"
  let selectedChat = null;

  let selectedMeshID = preferMeshID || (meshes.length === 1 ? (meshes[0].mesh_id || meshes[0].id || "") : "");
  let selectedMeshName = preferMeshName || (meshes.length === 1 ? (meshes[0].name || meshes[0].mesh_id || "") : "");
  let createNewMesh = meshes.length === 0;
  let newMeshDraft = createNewMesh ? (preferMeshName || "") : "";
  let cellNameDraft = "";
  let cellNameDraftFor = ""; // the chat that name is for

  let pendingReqID = "";
  let pendingMeshID = "";
  let pendingVerifyURL = "";
  let pendingStop = null; // the open request that Cancel and Back can still stop
  let pendingUserCode = "";
  let pendingCellName = "";
  let connectedCellName = "";
  let connectedMeshID = "";
  let connectedMeshName = "";

  const overlay = domEl("div", { id: "modal-add-cell-wizard", class: "modal-backdrop", role: "dialog", "aria-label": "Add a cell" });
  const card = domEl("div", { class: "wizard-modal" });
  const headEl = domEl("div", { class: "wizard-head" });
  const titleRow = domEl("div", { class: "wizard-title-row" });
  const titleEl = domEl("h3", { text: "Add a cell" });
  const stepTagEl = domEl("span", { class: "wizard-step-tag", text: "Step 1 of 4" });
  const stepsBarEl = domEl("div", { class: "wizard-steps" });
  titleRow.appendChild(titleEl);
  titleRow.appendChild(stepTagEl);
  headEl.appendChild(titleRow);
  headEl.appendChild(stepsBarEl);
  const bodyEl = domEl("div", { class: "wizard-body" });
  const footEl = domEl("div", { class: "wizard-foot" });
  const footLeft = domEl("div", { class: "wizard-foot-left" });
  const footRight = domEl("div", { class: "wizard-foot-right" });
  footEl.appendChild(footLeft);
  footEl.appendChild(footRight);
  card.appendChild(headEl);
  card.appendChild(bodyEl);
  card.appendChild(footEl);
  overlay.appendChild(card);
  document.body.appendChild(overlay);

  const currentProgram = () => WIZARD_PROGRAMS.find((p) => p.id === selectedProgID) || WIZARD_PROGRAMS[0];

  // Every step the window shows gets a number: an answer that comes for an earlier one, or after Cancel, changes nothing.
  let shown = 0;
  const stillShown = (n) => n === shown && overlay.isConnected;
  const renderStepHeader = (stepIndex) => {
    shown++;
    stepTagEl.textContent = `Step ${stepIndex} of 4`;
    const labels = ["Program & chat", "Mesh", "Approve", "Connected"];
    stepsBarEl.replaceChildren(...labels.map((lbl, idx) => {
      const n = idx + 1;
      const cls = "wizard-step" + (n === stepIndex ? " active" : (n < stepIndex ? " done" : ""));
      return domEl("div", { class: cls },
        domEl("span", { class: "wizard-step-num", text: n < stepIndex ? "✓" : String(n) }),
        domEl("span", { text: lbl })
      );
    }));
  };

  const withdrawPending = () => {
    stopAddCellWizardTimers();
    if (pendingStop) {
      const p = pendingStop;
      pendingStop = null;
      stopAddChatRequest(p.harness, p.sessionID, p.verifyURL);
    }
    if (pendingReqID && pendingMeshID) {
      const mID = pendingMeshID;
      const rID = pendingReqID;
      pendingReqID = "";
      pendingMeshID = "";
      call("WithdrawMeshRequest", mID, rID).catch(() => {});
    }
  };

  // Match preferred chat STRICTLY by exact session_id (and harness when known) — NEVER by title.
  const wizardMatchPreferredChat = (list) => {
    if (!prefSessionID || !Array.isArray(list)) return null;
    return list.find((c) => {
      if (!c) return false;
      if (String(c.session_id || "").trim() !== prefSessionID) return false;
      if (resolvedPrefProgID && c.harness && !wizardHarnessMatches(c.harness, resolvedPrefProgID)) return false;
      return true;
    }) || null;
  };

  const prepareCellNameForChat = (targetChat) => {
    const chatKey = [selectedProgID, (targetChat && targetChat.session_id) || "", (targetChat && targetChat.pid) || ""].join("|");
    if (chatKey !== cellNameDraftFor) cellNameDraft = "";
    cellNameDraftFor = chatKey;
    if (!cellNameDraft) {
      const prog = currentProgram();
      const baseCell = String((targetChat && targetChat.suggested_name) || `${prog.id}-cell`).trim().toLowerCase();
      cellNameDraft = (!createNewMesh && selectedMeshID)
        ? wizardSuggestFreeCellName(selectedMeshID, baseCell, snap)
        : baseCell;
    }
  };

  const pickDefaultChatForProgram = () => {
    if (hasPreferredChat) {
      const pref = wizardMatchPreferredChat(openChatsList);
      if (pref && pref.can_attach) {
        selectedChat = pref;
        selectedChatMode = "open";
        const mp = WIZARD_PROGRAMS.find((p) => wizardHarnessMatches(pref.harness, p.id));
        if (mp) selectedProgID = mp.id;
      } else {
        // Never preselect another chat when a specific chat was requested.
        selectedChat = null;
        selectedChatMode = "open";
      }
      return;
    }
    const matches = openChatsList.filter((c) => c && c.can_attach && wizardHarnessMatches(c.harness, selectedProgID));
    if (matches.length > 0) {
      selectedChat = matches[0];
      selectedChatMode = "open";
    } else {
      selectedChat = null;
      selectedChatMode = currentProgram().supportsNewChat ? "new" : "open";
    }
  };

  const loadOpenChats = async (keepSelection) => {
    try {
      const view = await call("OpenChats");
      openChatsList = (view && Array.isArray(view.chats)) ? view.chats : [];
      openChatsError = "";
    } catch (_) {
      openChatsList = [];
      openChatsError = "Could not check open chats on this computer.";
    } finally {
      openChatsLoaded = true;
      if (!keepSelection) pickDefaultChatForProgram();
    }
  };

  const tryAutoAdvanceToStep2 = () => {
    if (!hasPreferredChat || !autoAdvanceToStep2) return false;
    const matchedOpen = wizardMatchPreferredChat(openChatsList);
    if (!matchedOpen || !matchedOpen.can_attach) return false;
    autoAdvanceToStep2 = false;
    openingYourChat = false;
    openingYourChatErr = "";
    stopAddCellWizardTimers();
    const mp = WIZARD_PROGRAMS.find((p) => wizardHarnessMatches(matchedOpen.harness, p.id));
    if (mp) selectedProgID = mp.id;
    selectedChat = matchedOpen;
    selectedChatMode = "open";
    prepareCellNameForChat(matchedOpen);
    renderStep2(matchedOpen);
    return true;
  };

  const renderStep1 = (preserveOpenPoll) => {
    if (!preserveOpenPoll) {
      stopAddCellWizardTimers();
      if (openingYourChat) {
        openingYourChat = false;
      }
    }
    renderStepHeader(1);
    bodyEl.replaceChildren();
    footLeft.replaceChildren();
    footRight.replaceChildren();

    const prog = currentProgram();
    const errEl = domEl("div", { class: "modal-err", hidden: true });
    const matchingChats = openChatsList.filter((c) => c && c.can_attach && wizardHarnessMatches(c.harness, selectedProgID));
    const matchedPref = hasPreferredChat ? wizardMatchPreferredChat(openChatsList) : null;
    const onPreferredProgram = !resolvedPrefProgID || selectedProgID === resolvedPrefProgID;
    const showYourChatCard = hasPreferredChat && onPreferredProgram && !(matchedPref && matchedPref.can_attach);

    bodyEl.appendChild(domEl("p", { class: "wizard-lead", text: "Choose the program and chat you want to connect as a cell." }));
    bodyEl.appendChild(domEl("div", { class: "wizard-section-label", text: "Program" }));

    const progGrid = domEl("div", { class: "wizard-prog-grid" });
    for (const p of WIZARD_PROGRAMS) {
      const iconEl = p.icon
        ? domEl("span", { class: `cs-prog-tile badge-icon is-${p.tileKey || p.id} wizard-prog-icon`, title: p.name, "aria-label": p.name },
            domEl("img", { class: "cs-prog-tile-img", src: "/icons/" + p.icon, alt: p.name })
          )
        : domEl("div", { class: "wizard-prog-badge", text: p.badge });
      const cardBtn = domEl("button", {
        type: "button",
        class: "wizard-prog-card" + (p.id === selectedProgID ? " selected" : ""),
        dataset: { program: p.id },
      },
        iconEl,
        domEl("div", { class: "wizard-prog-name", text: p.name }),
        p.modeHint ? domEl("div", { class: "wizard-prog-sub", text: p.modeHint }) : null
      );
      cardBtn.onclick = () => {
        selectedProgID = p.id;
        selectedChat = null;
        autoAdvanceToStep2 = false;
        if (hasPreferredChat && (!resolvedPrefProgID || p.id === resolvedPrefProgID)) {
          const pref = wizardMatchPreferredChat(openChatsList);
          if (pref && pref.can_attach) {
            selectedChat = pref;
            selectedChatMode = "open";
          } else {
            selectedChat = null;
            selectedChatMode = "open";
          }
        } else {
          const m = openChatsList.filter((c) => c && c.can_attach && wizardHarnessMatches(c.harness, selectedProgID));
          if (m.length > 0) {
            selectedChat = m[0];
            selectedChatMode = "open";
          } else {
            selectedChatMode = p.supportsNewChat ? "new" : "open";
          }
        }
        renderStep1();
      };
      progGrid.appendChild(cardBtn);
    }
    bodyEl.appendChild(progGrid);

    const refreshBtn = domEl("button", { type: "button", class: "btn btn-xs", id: "wizard-refresh-chats", text: "Refresh" });
    refreshBtn.onclick = async () => {
      refreshBtn.disabled = true;
      await loadOpenChats(false);
      if (autoAdvanceToStep2 && tryAutoAdvanceToStep2()) return;
      renderStep1(openingYourChat);
    };
    bodyEl.appendChild(domEl("div", { class: "wizard-section-row" },
      domEl("div", { class: "wizard-section-label", text: "Chat" }),
      refreshBtn
    ));

    const chatListEl = domEl("div", { class: "wizard-list", id: "wizard-chat-list" });
    if (showYourChatCard) {
      const prefTitle = String((preferChat && preferChat.title) || (matchedPref && matchedPref.title) || "Selected chat");
      const prefProgName = (WIZARD_PROGRAMS.find((p) => p.id === (resolvedPrefProgID || selectedProgID)) || prog).name;
      const prefFolder = String((preferChat && preferChat.folder) || (matchedPref && matchedPref.cwd) || "").trim();
      const metaParts = [prefProgName];
      if (prefFolder) metaParts.push(prefFolder);

      const yourChatActions = [];
      let statusPill = null;
      let statusNote = "";

      if (matchedPref && matchedPref.can_attach === false) {
        statusPill = domEl("span", { class: "wizard-pill off", text: "Can't connect" });
        statusNote = String(matchedPref.reason || matchedPref.status_note || "This chat can't be connected right now.");
      } else if (!openChatsLoaded) {
        // Not known yet: no "Open" button, it would open a running chat a second time.
        statusPill = domEl("span", { class: "wizard-pill off", text: "Checking…" });
      } else if (openChatsError && !openingYourChat) {
        statusPill = domEl("span", { class: "wizard-pill off", text: "Couldn't check" });
        statusNote = `${openChatsError} Press Refresh.`;
      } else if (preferChat) {
        statusPill = domEl("span", { class: "wizard-pill off", text: "Not open right now" });
        if (openingYourChat) {
          statusNote = "Opening… waiting for it to appear";
        } else if (openingYourChatErr) {
          statusNote = openingYourChatErr;
        }
        if (preferChat.id && !openingYourChat) {
          const openBtn = domEl("button", {
            type: "button",
            class: "btn btn-xs btn-primary",
            id: "wizard-open-your-chat",
            text: `Open in ${prefProgName}`,
          });
          openBtn.onclick = async () => {
            openBtn.disabled = true;
            openingYourChatErr = "";
            openingYourChat = true;
            autoAdvanceToStep2 = true;
            renderStep1(true);
            try {
              const res = await call("SidebarResumeChatInPlace", preferChat.id);
              if (!res || res.ok === false) {
                openingYourChat = false;
                openingYourChatErr = String((res && (res.detail || res.summary || res.error)) || `Could not open in ${prefProgName}.`).trim();
                renderStep1(false);
                return;
              }
            } catch (err) {
              openingYourChat = false;
              openingYourChatErr = String((err && err.message) || err || `Could not open in ${prefProgName}.`).trim();
              renderStep1(false);
              return;
            }
            if (wizardOpenPollTimer) { clearInterval(wizardOpenPollTimer); wizardOpenPollTimer = null; }
            openPollDeadline = Date.now() + 30000;
            wizardOpenPollTimer = setInterval(async () => {
              if (!document.getElementById("modal-add-cell-wizard")) {
                stopAddCellWizardTimers();
                return;
              }
              await loadOpenChats(false);
              if (tryAutoAdvanceToStep2()) return;
              if (Date.now() >= openPollDeadline) {
                stopAddCellWizardTimers();
                openingYourChat = false;
                openingYourChatErr = `Still waiting for this chat to appear in ${prefProgName}. Once it's open, press Refresh.`;
                renderStep1(false);
              }
            }, 1500);
          };
          yourChatActions.push(openBtn);
        }
      } else {
        statusPill = domEl("span", { class: "wizard-pill off", text: "Not found" });
        statusNote = "This chat wasn't found among open chats.";
      }

      const yourChatCard = domEl("div", { class: "wizard-your-chat", id: "wizard-your-chat" },
        domEl("div", { class: "wizard-your-chat-head" },
          domEl("span", { class: "wizard-your-chat-label", text: "Your chat" }),
          statusPill
        ),
        domEl("div", { class: "wizard-row-title", text: prefTitle }),
        domEl("div", { class: "wizard-row-meta", text: metaParts.join(" · ") }),
        statusNote ? domEl("div", { class: "wizard-your-chat-note", text: statusNote }) : null,
        yourChatActions.length ? domEl("div", { class: "wizard-your-chat-actions" }, ...yourChatActions) : null
      );
      chatListEl.appendChild(yourChatCard);

      if (matchingChats.length > 0) {
        chatListEl.appendChild(domEl("div", { class: "wizard-other-chats-label", text: "Other open chats" }));
      }
    }

    for (const c of matchingChats) {
      const isSel = selectedChatMode === "open" && selectedChat && String(selectedChat.session_id || "") === String(c.session_id || "") && String(selectedChat.pid || "") === String(c.pid || "");
      const row = domEl("div", {
        class: "wizard-row" + (isSel ? " selected" : ""),
        role: "radio",
        "aria-checked": isSel ? "true" : "false",
        tabindex: "0",
      },
        domEl("span", { class: "wizard-radio" }),
        domEl("div", { class: "wizard-row-body" },
          domEl("div", { class: "wizard-row-title", text: c.title || c.suggested_name || prog.name }),
          domEl("div", { class: "wizard-row-meta", text: `${c.program || prog.name} · Open chat on this computer` })
        ),
        domEl("span", { class: "wizard-pill", text: "Ready" })
      );
      row.onclick = () => { selectedChat = c; selectedChatMode = "open"; renderStep1(openingYourChat); };
      row.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); row.onclick(); } };
      chatListEl.appendChild(row);
    }

    if (prog.supportsNewChat) {
      const isNewSel = selectedChatMode === "new";
      const newRow = domEl("div", {
        class: "wizard-row" + (isNewSel ? " selected" : ""),
        id: "wizard-start-new-chat",
        role: "radio",
        "aria-checked": isNewSel ? "true" : "false",
        tabindex: "0",
      },
        domEl("span", { class: "wizard-radio" }),
        domEl("div", { class: "wizard-row-body" },
          domEl("div", { class: "wizard-row-title", text: "Start a new chat" }),
          domEl("div", { class: "wizard-row-meta", text: `Opens a fresh conversation in ${prog.name}` })
        )
      );
      newRow.onclick = () => { selectedChatMode = "new"; selectedChat = null; renderStep1(); };
      newRow.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); newRow.onclick(); } };
      chatListEl.appendChild(newRow);
      if (prog.pullOnly) {
        chatListEl.appendChild(domEl("div", { class: "wizard-perm-note", id: "wizard-program-pull-note", text: `Pull-only: new messages wait until you ask ${prog.name} to read them.` }));
      }
    } else if (!matchingChats.length && !showYourChatCard) {
      const msg = openChatsLoaded
        ? (prog.pullOnly
          ? `${prog.name} is pull-only — it reads mesh messages when you ask. Open ${prog.name} and start a chat, then press Refresh.`
          : `No open ${prog.name} window found right now. Open ${prog.name} and start a chat, then press Refresh.`)
        : `Checking open ${prog.name} windows…`;
      chatListEl.appendChild(domEl("div", { class: "wizard-perm-note", id: "wizard-program-mode-note", text: msg }));
    } else if (prog.pullOnly) {
      chatListEl.appendChild(domEl("div", { class: "wizard-perm-note", id: "wizard-program-pull-note", text: `${prog.name} is pull-only — it reads mesh messages when you ask. Starting a new chat from the wizard isn't available yet.` }));
    }

    if (!openChatsLoaded) {
      bodyEl.appendChild(domEl("div", { class: "muted", text: "Checking open chats on this computer…" }));
    } else if (openChatsError) {
      bodyEl.appendChild(domEl("div", { class: "muted", text: openChatsError }));
    }
    bodyEl.appendChild(chatListEl);
    bodyEl.appendChild(errEl);

    const cancelBtn = domEl("button", { type: "button", class: "btn btn-sm btn-ghost", id: "wizard-cancel", text: "Cancel" });
    cancelBtn.onclick = () => { withdrawPending(); closeAddCellWizardModal(); };
    const nextBtn = domEl("button", { type: "button", class: "btn btn-sm btn-primary", id: "wizard-next", text: "Next" });
    nextBtn.disabled = !(selectedChatMode === "new" && prog.supportsNewChat) && !selectedChat;
    nextBtn.onclick = () => {
      const targetChat = selectedChatMode === "new"
        ? { harness: prog.id, program: prog.name, title: `New ${prog.name} chat`, suggested_name: `${prog.id}-cell`, pid: "", session_id: "" }
        : selectedChat;
      if (!targetChat) {
        renderInlineErrorBox(errEl, `Choose an open ${prog.name} chat or start a new one.`);
        return;
      }
      prepareCellNameForChat(targetChat);
      renderStep2(targetChat);
    };
    footLeft.appendChild(cancelBtn);
    footRight.appendChild(nextBtn);
  };

  const renderStep2 = (chat) => {
    stopAddCellWizardTimers();
    renderStepHeader(2);
    bodyEl.replaceChildren();
    footLeft.replaceChildren();
    footRight.replaceChildren();

    const prog = currentProgram();
    const errEl = domEl("div", { class: "modal-err", hidden: true });
    const displayCell = cellNameDraft || chat.suggested_name || `${prog.id}-cell`;
    const step2ChatTitle = String((chat && chat.title) || (preferChat && preferChat.title) || displayCell);
    const step2ChatFolder = String((chat && (chat.cwd || chat.folder)) || (preferChat && preferChat.folder) || "").trim();
    const step2ChatMeta = [String((chat && chat.program) || prog.name), step2ChatFolder].filter(Boolean).join(" · ");
    const changeChatBtn = domEl("button", { type: "button", class: "btn btn-xs", id: "wizard-change-chat", text: "Change" });
    changeChatBtn.onclick = () => {
      autoAdvanceToStep2 = false;
      renderStep1();
    };
    bodyEl.appendChild(domEl("div", { class: "wizard-step2-your-chat", id: "wizard-step2-your-chat" },
      domEl("div", { class: "wizard-row-body" },
        domEl("div", { class: "wizard-your-chat-label", text: "Your chat" }),
        domEl("div", { class: "wizard-row-title", text: step2ChatTitle }),
        domEl("div", { class: "wizard-row-meta", text: step2ChatMeta })
      ),
      changeChatBtn
    ));
    const leadEl = domEl("p", { class: "wizard-lead" });
    const updateLead = (nameVal) => {
      leadEl.replaceChildren(
        "Choose which mesh ",
        domEl("strong", { text: nameVal || displayCell }),
        " should join, then review what this allows."
      );
    };
    updateLead(displayCell);
    bodyEl.appendChild(leadEl);

    const meshList = typeof meshesOf === "function" ? meshesOf(snap) : [];
    if (!createNewMesh && !selectedMeshID && meshList.length === 1) {
      selectedMeshID = meshList[0].mesh_id || meshList[0].id || "";
      selectedMeshName = meshList[0].name || selectedMeshID;
    }
    if (selectedMeshID && !selectedMeshName) {
      const chosen = meshList.find((m) => (m.mesh_id || m.id) === selectedMeshID);
      selectedMeshName = String((chosen && chosen.name) || "");
    }

    bodyEl.appendChild(domEl("div", { class: "wizard-section-label", text: "Mesh" }));
    const meshListEl = domEl("div", { class: "wizard-list", id: "wizard-mesh-list" });
    const permListEl = domEl("ul", { class: "wizard-perm-list" });
    const updatePerms = (meshLabel) => {
      const mText = meshLabel || "your mesh";
      permListEl.replaceChildren(
        domEl("li", { class: "wizard-perm-item" }, domEl("span", { class: "wizard-tick", text: "✓" }), domEl("span", { text: `Can send and receive messages with cells in "${mText}".` })),
        domEl("li", { class: "wizard-perm-item" }, domEl("span", { class: "wizard-tick", text: "✓" }), domEl("span", { text: "Can see the names and online status of peers in this mesh." })),
        domEl("li", { class: "wizard-perm-item" }, domEl("span", { class: "wizard-tick", text: "✓" }), domEl("span", { text: "You can remove this cell anytime from the sidebar." }))
      );
    };

    const newMeshInput = domEl("input", {
      type: "text",
      id: "wizard-new-mesh-name",
      class: "wizard-field-input",
      placeholder: "e.g. studio",
      value: newMeshDraft,
      "aria-label": "New mesh name",
    });
    const normHint = domEl("div", { id: "wizard-mesh-normalized", class: "wizard-norm-hint", hidden: true });
    const updateNormHint = () => {
      const res = normalizeWizardMeshName(newMeshInput.value);
      if (res.changed) {
        normHint.textContent = `Mesh name normalized to ${res.normalized}`;
        normHint.hidden = false;
      } else {
        normHint.textContent = "";
        normHint.hidden = true;
      }
      if (createNewMesh && res.normalized) updatePerms(res.normalized);
    };

    const meshRows = [];
    for (const m of meshList) {
      const mID = m.mesh_id || m.id || "";
      const mName = meshDisplayName(m) || mID;
      const isSel = !createNewMesh && selectedMeshID === mID;
      const row = domEl("div", {
        class: "wizard-row" + (isSel ? " selected" : ""),
        role: "radio",
        "aria-checked": isSel ? "true" : "false",
        dataset: { meshId: mID },
      },
        domEl("span", { class: "wizard-radio" }),
        domEl("div", { class: "wizard-row-body" },
          domEl("div", { class: "wizard-row-title", text: mName }),
          domEl("div", { class: "wizard-row-meta", text: meshList.length === 1 ? "Only mesh available — selected automatically" : "Existing mesh" })
        ),
        isSel ? domEl("span", { class: "wizard-pill", text: "Selected" }) : null
      );
      row.onclick = () => {
        const prevBase = String(chat.suggested_name || `${prog.id}-cell`).trim().toLowerCase();
        const prevAuto = (!createNewMesh && selectedMeshID)
          ? wizardSuggestFreeCellName(selectedMeshID, prevBase, snap)
          : prevBase;
        createNewMesh = false;
        selectedMeshID = mID;
        selectedMeshName = mName;
        if (!cellNameDraft || cellNameDraft === prevAuto) {
          cellNameDraft = wizardSuggestFreeCellName(mID, prevBase, snap);
        }
        renderStep2(chat);
      };
      meshRows.push(row);
      meshListEl.appendChild(row);
    }

    const newMeshFieldRow = domEl("div", {
      id: "wizard-new-mesh-name-row",
      class: "wizard-field-row",
      style: { marginTop: "8px" },
      hidden: !createNewMesh,
    },
      domEl("label", { class: "wizard-field-label", for: "wizard-new-mesh-name", text: "New mesh name" }),
      newMeshInput,
      normHint
    );
    const createMeshRow = domEl("div", {
      id: "wizard-create-mesh-option",
      class: "wizard-row" + (createNewMesh ? " selected" : ""),
      role: "radio",
      "aria-checked": createNewMesh ? "true" : "false",
      tabindex: "0",
    },
      domEl("span", { class: "wizard-radio" }),
      domEl("div", { class: "wizard-row-body" },
        domEl("div", { class: "wizard-row-title", text: "Create a mesh" }),
        newMeshFieldRow
      )
    );
    const selectCreateNewMesh = () => {
      if (!createNewMesh) {
        createNewMesh = true;
        createMeshRow.classList.add("selected");
        createMeshRow.setAttribute("aria-checked", "true");
        for (const r of meshRows) {
          r.classList.remove("selected");
          r.setAttribute("aria-checked", "false");
          const pill = r.querySelector(".wizard-pill");
          if (pill) pill.remove();
        }
        newMeshFieldRow.hidden = false;
        const norm = normalizeWizardMeshName(newMeshInput.value);
        updatePerms(norm.normalized || "new mesh");
        if (typeof newMeshInput.focus === "function") newMeshInput.focus();
      }
    };
    createMeshRow.onclick = selectCreateNewMesh;
    createMeshRow.onkeydown = (e) => {
      if (e.target === newMeshInput) return;
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        selectCreateNewMesh();
      }
    };
    newMeshInput.addEventListener("click", (e) => { e.stopPropagation(); });
    newMeshInput.addEventListener("input", () => {
      newMeshDraft = newMeshInput.value;
      selectCreateNewMesh();
      updateNormHint();
    });
    meshListEl.appendChild(createMeshRow);
    bodyEl.appendChild(meshListEl);

    const cellInput = domEl("input", {
      type: "text",
      id: "wizard-cell-name",
      class: "wizard-field-input",
      maxlength: "48",
      value: displayCell,
      "aria-label": "Cell's name",
    });
    cellInput.addEventListener("input", () => {
      cellNameDraft = String(cellInput.value || "").trim().toLowerCase();
      updateLead(cellNameDraft || displayCell);
    });
    bodyEl.appendChild(domEl("div", { id: "wizard-cell-name-row", class: "wizard-field-row" },
      domEl("label", { class: "wizard-field-label", for: "wizard-cell-name", text: "Cell's name" }),
      cellInput
    ));

    updatePerms(createNewMesh ? (normalizeWizardMeshName(newMeshDraft).normalized || "new mesh") : (selectedMeshName || "your mesh"));
    updateNormHint();
    bodyEl.appendChild(domEl("div", { class: "wizard-perm-box" },
      domEl("div", { class: "wizard-section-label", text: "What adding this cell allows" }),
      permListEl,
      domEl("div", { class: "wizard-perm-note", text: `a4sx doesn't change what ${prog.name} may do on this computer. Its own settings decide.` })
    ));
    bodyEl.appendChild(errEl);

    const cancelBtn = domEl("button", { type: "button", class: "btn btn-sm btn-ghost", id: "wizard-cancel", text: "Cancel" });
    const stopAsking = () => { if (nextBtn.disabled) call("CancelPendingAction").catch(() => {}); };
    cancelBtn.onclick = () => { stopAsking(); withdrawPending(); closeAddCellWizardModal(); };
    const backBtn = domEl("button", { type: "button", class: "btn btn-sm", id: "wizard-back", text: "Back" });
    backBtn.onclick = () => { stopAsking(); withdrawPending(); renderStep1(); };
    const nextBtn = domEl("button", { type: "button", class: "btn btn-sm btn-primary", id: "wizard-next", text: "Continue to approval" });
    nextBtn.onclick = async () => {
      const step = shown;
      clearModalError(errEl);
      const cellName = String(cellInput.value || "").trim().toLowerCase();
      if (!cellName) {
        renderInlineErrorBox(errEl, "Give your cell a short name.");
        return;
      }
      if (typeof isNewCellName === "function" && !isNewCellName(cellName)) {
        renderInlineErrorBox(errEl, NEW_CELL_NAME_RULE);
        if (typeof cellInput.focus === "function") cellInput.focus();
        return;
      }
      cellNameDraft = cellName;
      let targetMeshID = selectedMeshID;
      let targetMeshName = selectedMeshName;

      nextBtn.disabled = true;
      try {
        if (createNewMesh) {
          const norm = normalizeWizardMeshName(newMeshInput.value);
          if (!norm.normalized) {
            renderInlineErrorBox(errEl, "Give your new mesh a short name.");
            nextBtn.disabled = false;
            return;
          }
          targetMeshName = norm.normalized;
          newMeshDraft = norm.normalized;
          updateNormHint();
          const cm = await call("CreateMesh", norm.normalized, "", "");
          if (!cm || !cm.ok) {
            showModalError(errEl, cm, { fallback: "Could not create mesh." });
            nextBtn.disabled = false;
            return;
          }
          targetMeshID = (cm.data && (cm.data.mesh_id || cm.data.id)) || norm.normalized;
          if (typeof rememberCreatedMesh === "function") {
            rememberCreatedMesh(targetMeshID, (cm.data && cm.data.name) || targetMeshName, "");
          }
          selectedMeshID = targetMeshID;
          selectedMeshName = targetMeshName;
          createNewMesh = false;
          createMeshRow.classList.toggle("selected", false);
          createMeshRow.setAttribute("aria-checked", "false");
          newMeshFieldRow.hidden = true;
          if (!meshList.some((m) => String((m && (m.id || m.mesh_id)) || "") === String(targetMeshID))) {
            meshList.push({ id: targetMeshID, name: targetMeshName });
          }
          if (!stillShown(step)) { loadSnap(); return; }
        } else if (!targetMeshID) {
          renderInlineErrorBox(errEl, "Choose a mesh or create a new one.");
          nextBtn.disabled = false;
          return;
        } else if (wizardCellNameTaken(targetMeshID, cellName, snap)) {
          renderInlineErrorBox(errEl, "You already have a cell with this name. Choose another name.");
          nextBtn.disabled = false;
          return;
        }

        const res = await call("AddOpenChat", String(chat.pid || ""), chat.session_id || "", chat.harness || prog.id, targetMeshID, cellName);
        if (!stillShown(step)) {
          if (res && res.can_stop) {
            stopAddChatRequest(chat.harness || prog.id, chat.session_id, res.verify_url);
          } else if (res && (res.status === "approve_in_browser" || res.pending_approval)) {
            showToast({ ok: true, status: "ok", summary: "The request was already sent. Until it expires it can still be approved, and this chat is then added to the mesh." }, false);
          } else if (res && res.ok) { showToast(res, false); loadSnap(); } // it was added all the same
          return;
        }
        if (res && (res.status === "approve_in_browser" || res.pending_approval)) {
          pendingMeshID = targetMeshID;
          pendingCellName = String(res.cell_name || cellName);
          pendingUserCode = String(res.user_code || res.confirmation_code || "").trim();
          // The answer has only a sign-in code, and a4sx can't withdraw that: only a join request (jrq_…) can be.
          pendingReqID = /^jrq_/.test(String(res.request_id || "")) ? String(res.request_id) : "";
          pendingVerifyURL = String(res.verify_url || "").trim();
          pendingStop = res.can_stop ? { harness: chat.harness || prog.id, sessionID: chat.session_id, verifyURL: pendingVerifyURL } : null;
          renderStep3(chat, targetMeshID, targetMeshName, pendingCellName, res);
        } else if (res && res.ok) {
          connectedCellName = String(res.cell_name || cellName);
          connectedMeshID = targetMeshID;
          connectedMeshName = targetMeshName;
          startAndVerifyWizardCell(connectedMeshID, connectedMeshName, connectedCellName);
        } else {
          showModalError(errEl, res, { fallback: "Could not add this chat." });
          nextBtn.disabled = false;
        }
      } catch (err) {
        showModalError(errEl, err, { fallback: "Could not add this chat." });
        nextBtn.disabled = false;
      }
    };
    footLeft.appendChild(cancelBtn);
    footRight.appendChild(backBtn);
    footRight.appendChild(nextBtn);
  };

  const renderStep3 = (chat, meshID, meshName, cellName, approveRes) => {
    stopAddCellWizardTimers();
    renderStepHeader(3);
    bodyEl.replaceChildren();
    footLeft.replaceChildren();
    footRight.replaceChildren();

    const userCode = pendingUserCode || String((approveRes && (approveRes.user_code || approveRes.confirmation_code)) || "").trim();
    const verifyURL = pendingVerifyURL || String((approveRes && approveRes.verify_url) || "").trim();
    const bannerEl = domEl("div", { class: "wizard-banner", id: "wizard-approve-banner" },
      domEl("div", { class: "wizard-banner-title", text: "Waiting for you to approve this cell in your browser." }),
      domEl("div", { class: "wizard-banner-detail", text: "Type this code in your browser. This screen updates automatically once you approve." })
    );
    const copyBtn = domEl("button", { type: "button", class: "btn btn-sm", id: "wizard-copy-code", text: "Copy" });
    copyBtn.onclick = () => copyText(userCode, "approval code");
    const codeCard = domEl("div", { class: "wizard-code-card" },
      domEl("div", null,
        domEl("div", { class: "wizard-code-label", text: "Type this code in your browser" }),
        domEl("div", { class: "wizard-code-val", id: "wizard-approval-code", text: userCode || "--------" })
      ),
      copyBtn
    );
    const compactURL = wizardCompactApproveURL(verifyURL);
    const openURL = wizardApproveURLWithCode(verifyURL, userCode);
    const whereBox = domEl("div", { class: "wizard-perm-box" },
      domEl("div", { class: "wizard-section-label", text: "Where to approve" }),
      domEl("div", { class: "wizard-row-meta" },
        "Open ",
        domEl("span", { class: "mono wizard-compact-url", id: "wizard-verify-url", title: verifyURL || "/meshes/claim", text: compactURL }),
        " and type the 8-character code shown above. " + (pendingStop
          ? "Back or Cancel stops the request: this chat isn't added then, even if somebody still approves it."
          : "Back or Cancel doesn't withdraw the request. Until it expires it can still be approved, and this chat is then added to the mesh.")
      )
    );
    const pollStatusEl = domEl("div", { class: "muted", id: "wizard-poll-status", text: "Checking for approval…" });
    bodyEl.appendChild(bannerEl);
    bodyEl.appendChild(codeCard);
    bodyEl.appendChild(whereBox);
    bodyEl.appendChild(pollStatusEl);

    const openBrowserBtn = domEl("button", { type: "button", class: "btn btn-sm", id: "wizard-open-browser", text: "Open browser again" });
    openBrowserBtn.disabled = !isWizardApproveURLAllowed(verifyURL);
    openBrowserBtn.onclick = () => {
      if (isWizardApproveURLAllowed(verifyURL)) {
        call("OpenURL", openURL || verifyURL).catch(() => {});
      }
    };
    const backBtn = domEl("button", { type: "button", class: "btn btn-sm", id: "wizard-back", text: "Back" });
    backBtn.onclick = () => { withdrawPending(); renderStep2(chat); };
    const cancelBtn = domEl("button", { type: "button", class: "btn btn-sm btn-ghost", id: "wizard-cancel", text: "Cancel" });
    cancelBtn.onclick = () => { withdrawPending(); closeAddCellWizardModal(); };
    footLeft.appendChild(cancelBtn);
    footRight.appendChild(backBtn);
    footRight.appendChild(openBrowserBtn);

    const baselineSnap = snap;
    const baselineList = typeof cellsOf === "function" ? cellsOf(baselineSnap) : [];
    const baselineCells = new Set(
      baselineList.map((c) => addChatNormName(c && c.name)).filter(Boolean)
    );
    const baselineMeshCells = new Set(
      baselineList.map((c) => {
        const nm = addChatNormName(c && c.name);
        const mid = String((c && c.mesh_id) || "").trim();
        return nm ? `${mid}:${nm}` : "";
      }).filter(Boolean)
    );
    const pendingCtx = {
      meshId: meshID,
      meshID,
      cellName,
      sessionId: String((chat && chat.session_id) || "").trim(),
      sessionID: String((chat && chat.session_id) || "").trim(),
      pid: Number((chat && chat.pid) || 0),
      baselineCells,
      baselineMeshCells,
      wasUnattached: false,
    };
    const expiresInSec = Number(approveRes && approveRes.expires_in);
    const expiresAtMs = (Number.isFinite(expiresInSec) && expiresInSec > 0)
      ? Date.now() + expiresInSec * 1000
      : Date.now() + 10 * 60 * 1000;
    let polling = false;
    const step = shown;

    const tick = async () => {
      if (polling || !stillShown(step)) return;
      if (Date.now() > expiresAtMs) {
        stopAddCellWizardTimers();
        pendingStop = null;
        bannerEl.className = "wizard-banner warn";
        bannerEl.replaceChildren(
          domEl("div", { class: "wizard-banner-title", text: "Approval request expired." }),
          domEl("div", { class: "wizard-banner-detail", text: "No cell was added. Go back to try again or cancel." })
        );
        pollStatusEl.textContent = "Approval expired.";
        return;
      }
      polling = true;
      try {
        call("Refresh").catch(() => {});
        const s = await call("Snapshot");
        if (!stillShown(step)) return;
        if (s) {
          snap = s;
          const verdict = detectAddChatApprovalDone(s, pendingCtx);
          if (verdict && verdict.done) {
            stopAddCellWizardTimers();
            pendingReqID = "";
            pendingMeshID = "";
            pendingStop = null;
            connectedCellName = verdict.cell || cellName;
            connectedMeshID = meshID;
            connectedMeshName = meshName;
            bannerEl.className = "wizard-banner";
            bannerEl.replaceChildren(
              domEl("div", { class: "wizard-banner-title", text: `Approved! Starting ${connectedCellName}…` }),
              domEl("div", { class: "wizard-banner-detail", text: "Waiting for the cell to report online in the mesh." })
            );
            pollStatusEl.textContent = "Starting cell…";
            startAndVerifyWizardCell(connectedMeshID, connectedMeshName, connectedCellName);
            loadSnap();
          }
        }
      } catch (_) {
      } finally {
        polling = false;
      }
    };
    wizardPollTimer = setInterval(tick, 2000);
  };

  const wizardCellStartFailure = (cellName, meshID, s) => {
    const wantName = addChatNormName(cellName);
    const wantMesh = String(meshID || "").trim();
    if (!wantName || !s) return "";
    const list = typeof cellsOf === "function" ? cellsOf(s) : [];
    const cell = list.find((c) => c && addChatNormName(c.name) === wantName && (!wantMesh || !c.mesh_id || c.mesh_id === wantMesh));
    const rawErr = String(
      (cell && cell.local && (cell.local.start_error || (cell.local.state !== "running" ? cell.local.state_text : ""))) || ""
    ).trim();
    if (!rawErr) return "";
    if (/refusing to start:\s*a live agent named\b/i.test(rawErr)) {
      return `${rawErr}. Another cell named "${cellName}" is already running on this computer. Pick a different name for this cell and try again.`;
    }
    return rawErr;
  };

  const wizardCellReadyForStep4 = (cellName, meshID) => {
    if (isWizardCellOnlineByLeftTree(cellName, meshID)) return true;
    const st = (cellName && typeof window !== "undefined" && typeof window.A4SXLocalCellStatus === "function")
      ? window.A4SXLocalCellStatus({ cellName, meshID: meshID || "" })
      : null;
    const deafSelected = selectedChatMode === "open" && selectedChat
      && ["plugin_not_installed", "needs_restart"].includes(selectedChat.note_code);
    if (st && st.found === true && (st.pluginInactive === true || (deafSelected && st.attached === true))) {
      return true;
    }
    return false;
  };

  const startAndVerifyWizardCell = async (meshID, meshName, cellName) => {
    const step = shown;
    stopAddCellWizardTimers();
    if (wizardCellReadyForStep4(cellName, meshID)) {
      renderStep4(meshID, meshName, cellName, { online: true });
      return;
    }
    // a4sx connects the approved chat by itself, a few seconds after the cell is there. There is nothing to start here:
    // "a4sx cell attach" without a chat always fails from the app, and its error was shown for a cell that came online.
    const deadline = Date.now() + 60000;
    const pollOnline = async () => {
      try {
        call("Refresh").catch(() => {});
        const s = await call("Snapshot");
        if (s) snap = s;
      } catch (_) {}
      if (!stillShown(step)) return true;
      if (wizardCellReadyForStep4(cellName, meshID)) {
        stopAddCellWizardTimers();
        renderStep4(meshID, meshName, cellName, { online: true });
        loadSnap();
        return true;
      }
      const startFail = wizardCellStartFailure(cellName, meshID, snap);
      if (startFail) {
        stopAddCellWizardTimers();
        renderStep4(meshID, meshName, cellName, {
          online: false,
          startFailed: true,
          timedOut: false,
          startError: startFail,
        });
        loadSnap();
        return true;
      }
      if (Date.now() >= deadline) {
        stopAddCellWizardTimers();
        renderStep4(meshID, meshName, cellName, {
          online: false,
          startFailed: true,
          timedOut: true,
          startError: `Still waiting for ${cellName} to come online after 60 s. Make sure the program is running and connected, then try again.`,
        });
        return true;
      }
      return false;
    };
    const done = await pollOnline();
    if (!done) {
      wizardPollTimer = setInterval(() => { pollOnline(); }, 1500);
    }
  };

  const renderStep4 = (meshID, meshName, cellName, opts) => {
    stopAddCellWizardTimers();
    renderStepHeader(4);
    bodyEl.replaceChildren();
    footLeft.replaceChildren();
    footRight.replaceChildren();

    const options = opts || {};
    const isOnline = options.online === true && wizardCellReadyForStep4(cellName, meshID);
    const startFailed = options.startFailed === true || !isOnline;
    if (startFailed) {
      const bannerTitle = options.timedOut
        ? `Still waiting for ${cellName}`
        : `Could not start ${cellName}`;
      bodyEl.appendChild(domEl("div", { class: "wizard-banner bad", id: "wizard-start-failed-banner" },
        domEl("div", { class: "wizard-banner-title", text: bannerTitle }),
        domEl("div", { class: "wizard-banner-detail", text: options.startError || `${cellName} is not online in the mesh yet. Click Try again to retry.` })
      ));
      bodyEl.appendChild(domEl("div", { class: "wizard-perm-box" },
        domEl("div", { class: "wizard-section-label", text: "What happened" }),
        domEl("div", { class: "wizard-row-meta", text: "We only show a cell as connected once it shows online in the mesh (matching the left-tree green dot)." })
      ));
      const cancelBtn = domEl("button", { type: "button", class: "btn btn-sm btn-ghost", id: "wizard-cancel", text: "Cancel" });
      cancelBtn.onclick = () => { closeAddCellWizardModal(); loadSnap(); };
      const startAgainBtn = domEl("button", { type: "button", class: "btn btn-sm", id: "wizard-start-again", text: "Start again" });
      startAgainBtn.onclick = () => {
        stopAddCellWizardTimers();
        renderStep1();
      };
      const tryAgainBtn = domEl("button", { type: "button", class: "btn btn-sm btn-primary", id: "wizard-try-again", text: "Try again" });
      tryAgainBtn.onclick = () => {
        tryAgainBtn.disabled = true;
        tryAgainBtn.textContent = "Checking…";
        startAndVerifyWizardCell(meshID, meshName, cellName);
      };
      footLeft.appendChild(cancelBtn);
      footRight.appendChild(startAgainBtn);
      footRight.appendChild(tryAgainBtn);
      return;
    }

    const prog = currentProgram();
    // Its chat runs without our plugin: nobody can reach it yet.
    const leftSt4 = (cellName && typeof window !== "undefined" && typeof window.A4SXLocalCellStatus === "function")
      ? window.A4SXLocalCellStatus({ cellName, meshID: meshID || "" })
      : null;
    const deaf = selectedChatMode === "open" && selectedChat
      && ["plugin_not_installed", "needs_restart"].includes(selectedChat.note_code)
      ? selectedChat
      : (leftSt4 && leftSt4.pluginInactive === true
        ? { harness: "claude-code", program: "Claude Code", note_code: /set up claude code/i.test(String(leftSt4.trouble || "")) ? "plugin_not_installed" : "needs_restart" }
        : null);
    if (deaf) {
      const detailEl = domEl("div", { class: "wizard-banner-detail", text: addChatNoteText(deaf) });
      const banner = domEl("div", { class: "wizard-banner warn", id: "wizard-cant-receive-banner" },
        domEl("div", { class: "wizard-banner-title", text: `${cellName} is in ${meshName || meshID}, but can't receive messages yet` }),
        detailEl
      );
      if (deaf.note_code === "plugin_not_installed" && info && info.plugin_mutators_enabled === true) {
        const setupBtn = domEl("button", { type: "button", class: "btn btn-sm btn-primary", id: "wizard-set-up", text: "Set up" });
        setupBtn.onclick = () => {
          const copy = pluginConfirmCopy("install", deaf.harness);
          openConfirmModal({
            title: copy.title, body: copy.body, confirmLabel: copy.confirmLabel,
            onConfirm: async () => {
              setupBtn.disabled = true;
              setupBtn.textContent = "Setting up…";
              const res = await call("InstallPlugin", deaf.harness).catch(() => null);
              if (res && res.ok) {
                setupBtn.remove();
                detailEl.textContent = "Claude Code is set up. Reopen this chat once so it can receive messages; your conversation stays.";
              } else {
                setupBtn.disabled = false;
                setupBtn.textContent = "Set up";
                detailEl.textContent = (res && (res.summary || res.error)) || "Could not set up Claude Code right now.";
              }
            },
          });
        };
        banner.appendChild(setupBtn);
      }
      bodyEl.appendChild(banner);
    } else bodyEl.appendChild(domEl("div", { class: "wizard-banner good" },
      domEl("div", { class: "wizard-banner-title", text: `${cellName} is connected to ${meshName || meshID}` }),
      domEl("div", { class: "wizard-banner-detail", text: "Copy a prompt below and ask it in your chat to confirm the connection works." })
    ));

    if (selectedChatMode === "open" && prog && prog.pullOnly === true) {
      bodyEl.appendChild(domEl("div", { class: "wizard-perm-note", id: "wizard-pull-only-note", text: "It reads its messages when you ask." }));
    }
    const cellProxy = (snap && snap.proxies && snap.proxies[cellName]) || null;
    if (cellProxy && cellProxy.auto_send === false) {
      bodyEl.appendChild(domEl("div", { class: "wizard-perm-note", id: "wizard-answers-wait-note", text: "Answers to other cells wait for your OK." }));
    }

    const firstOtherPeerName = (list) => {
      const selfLower = String(cellName || "").toLowerCase();
      if (!Array.isArray(list)) return "";
      for (const p of list) {
        if (!p || !p.name || p.online === false || p.self === true) continue;
        if (selfLower && String(p.name).toLowerCase() === selfLower) continue;
        return String(p.name);
      }
      return "";
    };

    const makeCopyPromptRow = (idPrefix, labelText, promptText) => {
      const copyBtn = domEl("button", { type: "button", class: "btn btn-sm", id: `${idPrefix}-copy`, text: "Copy" });
      let resetTimer = null;
      copyBtn.onclick = () => {
        copyText(promptText, "prompt");
        copyBtn.textContent = "Copied";
        if (resetTimer) clearTimeout(resetTimer);
        resetTimer = setTimeout(() => { copyBtn.textContent = "Copy"; }, 1800);
      };
      return domEl("div", { class: "wizard-copy-prompt", id: idPrefix },
        domEl("div", { class: "wizard-route-line", text: labelText }),
        domEl("div", { class: "wizard-code-card" },
          domEl("div", { class: "wizard-row-title", text: promptText }),
          copyBtn
        )
      );
    };

    const meshLabel = meshName || meshID || "this mesh";
    const defaultQuestion = `Which cells do you see in ${meshLabel}?`;

    bodyEl.appendChild(domEl("div", { class: "wizard-section-label", text: "Connected peers" }));
    const peerListEl = domEl("div", { class: "wizard-peer-list", id: "wizard-peer-list" });
    const msgCard = domEl("div", { class: "wizard-msg-card" });
    const helloSlot = domEl("div", { id: "wizard-hello-prompt-slot" });
    let lastPeersList = [];
    const renderActionButtons = () => {
      const otherPeer = firstOtherPeerName(lastPeersList);
      const isAlone = !otherPeer;
      if (otherPeer) {
        const helloPrompt = `Send a short hello to ${otherPeer} in ${meshLabel}.`;
        helloSlot.replaceChildren(
          makeCopyPromptRow("wizard-hello-prompt", `Say hello to ${otherPeer}`, helloPrompt)
        );
      } else {
        helloSlot.replaceChildren();
      }
      const btns = [];
      if (isAlone) {
        const addAnotherBtn = domEl("button", { type: "button", class: "btn btn-sm", id: "wizard-add-another-cell", text: "Add another cell" });
        addAnotherBtn.onclick = () => {
          cellNameDraft = "";
          selectedChat = null;
          renderStep1();
        };
        btns.push(addAnotherBtn);
      }
      const doneBtn = domEl("button", { type: "button", class: "btn btn-sm btn-primary", id: "wizard-done", text: "Done" });
      doneBtn.onclick = () => { closeAddCellWizardModal(); loadSnap(); };
      btns.push(doneBtn);
      footRight.replaceChildren(...btns);
    };

    const renderPeerChips = (list) => {
      lastPeersList = Array.isArray(list) ? list : [];
      const seen = new Set();
      const chips = [];
      const addChip = (name, online, isSelf) => {
        const key = String(name || "").toLowerCase();
        if (!key || seen.has(key)) return;
        seen.add(key);
        chips.push(domEl("span", { class: "wizard-peer-chip" },
          domEl("span", { class: "wizard-peer-dot" + (online ? "" : " off") }),
          domEl("strong", { text: name }),
          isSelf ? (online ? " · this chat (this computer)" : " · this chat (needs setup)") : (online ? " · online" : " · offline")
        ));
      };
      addChip(cellName, !deaf, true);
      for (const p of lastPeersList) {
        if (!p || !p.name) continue;
        addChip(p.name, p.online !== false, p.name === cellName);
      }
      peerListEl.replaceChildren(...chips);
      renderActionButtons();
    };
    const initialPeers = (snap && snap.mesh_peers && meshID && snap.mesh_peers[meshID] && Array.isArray(snap.mesh_peers[meshID].peers))
      ? snap.mesh_peers[meshID].peers
      : [];
    renderPeerChips(initialPeers);
    if (meshID) {
      call("ListMeshPeers", meshID, "").then((res) => {
        if (res && res.ok && res.data && Array.isArray(res.data.peers)) {
          renderPeerChips(res.data.peers);
        }
      }).catch(() => {});
    }
    bodyEl.appendChild(peerListEl);

    if (!deaf) { // without our plugin the chat has no tools to answer these
      msgCard.appendChild(makeCopyPromptRow("wizard-ask-prompt", "Ask this in your chat:", defaultQuestion));
      msgCard.appendChild(helloSlot);
      bodyEl.appendChild(msgCard);
    }

    renderActionButtons();
  };

  // Always start on Step 1, then auto-advance to Step 2 if the requested chat is open & attachable.
  renderStep1();
  loadOpenChats(false).then(() => {
    if (!document.getElementById("modal-add-cell-wizard")) return;
    if (autoAdvanceToStep2 && tryAutoAdvanceToStep2()) return;
    if (stepTagEl.textContent === "Step 1 of 4") {
      renderStep1(openingYourChat);
    }
  });
}

function openAddChatModal(preferMeshID, preferMeshName, preferSessionID, preferProgramID, preferChat) {
  if (addCellWizardEnabled()) {
    openAddCellWizard(preferMeshID, preferMeshName, preferSessionID, preferProgramID, preferChat);
    return;
  }
  rememberModalTrigger();
  stopAddChatApprovalPoll();
  addChatAdded = new Set();
  addChatFocusSessionID = preferSessionID ? String(preferSessionID) : "";
  const modal = $("#modal-add-chat");
  const doneEl = $("#addchat-done");
  const errEl = $("#addchat-err");
  if (doneEl) doneEl.hidden = true;
  if (errEl) clearModalError(errEl);
  addChatFillMeshes(preferMeshID || meshSel || "", preferMeshName || "");
  if (modal) {
    modal.hidden = false;
    const first = $("#addchat-mesh-select") && !$("#addchat-mesh-select").disabled && !$("#addchat-mesh-wrap").hidden
      ? $("#addchat-mesh-select")
      : ($("#addchat-refresh") || $("#addchat-close-foot") || $("#addchat-close"));
    if (first && typeof first.focus === "function") first.focus();
  }
  loadAddChatList();
}

function closeAddChatModal() {
  const waiting = addChatApproveState;
  if (waiting && waiting.chat && waiting.res) {
    stopAddChatRequest(waiting.chat.harness, waiting.chat.session_id, waiting.res.verify_url);
  }
  stopAddChatApprovalPoll();
  addChatWakeWidgets.clear();
  addChatFocusSessionID = "";
  const modal = $("#modal-add-chat");
  if (modal) modal.hidden = true;
  restoreModalFocus();
}

window.addEventListener("a4sx-add-chat", (e) => openAddChatModal(
  meshSel || "",
  "",
  (e.detail && e.detail.session_id) || "",
  (e.detail && e.detail.program) || "",
  (e.detail && e.detail.chat) || null
));
if ($("#home-add-chat")) $("#home-add-chat").onclick = () => openAddChatModal(meshSel || "");
if ($("#home-first-add-chat")) $("#home-first-add-chat").onclick = () => openAddChatModal(meshSel || "");
if ($("#home-first-refresh")) {
  $("#home-first-refresh").onclick = () => {
    refreshNow();
    if (typeof loadHostSetup === "function") loadHostSetup(true);
  };
}
if ($("#home-second-add-chat")) {
  $("#home-second-add-chat").onclick = () => {
    const firstList = cellsOf(snap);
    const firstMesh = (firstList[0] && firstList[0].mesh_id) || meshSel || "";
    openAddChatModal(firstMesh);
  };
}
if ($("#home-second-invite")) {
  $("#home-second-invite").onclick = () => {
    const firstList = cellsOf(snap);
    const targetMesh = (firstList[0] && firstList[0].mesh_id) || meshSel || (meshesOf(snap)[0] && meshesOf(snap)[0].mesh_id) || "";
    if (targetMesh) meshSel = targetMesh;
    switchView("mesh");
    switchMeshSubTab("invites");
    renderMesh();
    if ($("#invite-email") && typeof $("#invite-email").focus === "function") $("#invite-email").focus();
  };
}
if ($("#home-first-chats-list")) {
  $("#home-first-chats-list").onclick = (e) => {
    const saveBtn = e.target.closest('button[data-act="save-chat"]');
    if (saveBtn) {
      e.stopPropagation();
      openSaveSessionModal("chat", (saveBtn.dataset && saveBtn.dataset.sid) || "");
      return;
    }
    const btn = e.target.closest('button[data-act="add-first-chat"]');
    if (!btn) return;
    e.stopPropagation();
    const sid = (btn.dataset && btn.dataset.sid) || "";
    const harness = (btn.dataset && btn.dataset.harness) || "";
    const program = (btn.dataset && btn.dataset.program) || "";
    const preferChat = sid ? {
      id: "",
      session_id: sid,
      title: (btn.dataset && btn.dataset.title) || "",
      program: program || harness,
      harness: harness || program,
      folder: (btn.dataset && btn.dataset.folder) || "",
      live: (btn.dataset && btn.dataset.live) === "1",
      pid: (btn.dataset && btn.dataset.pid) || "",
    } : null;
    openAddChatModal(meshSel || "", "", sid, harness || program, preferChat);
  };
}
if ($("#addchat-close")) $("#addchat-close").onclick = closeAddChatModal;
if ($("#addchat-close-foot")) $("#addchat-close-foot").onclick = closeAddChatModal;
if ($("#addchat-refresh")) $("#addchat-refresh").onclick = () => loadAddChatList();
if ($("#addchat-approve-copy")) {
  $("#addchat-approve-copy").onclick = () => {
    if (!addChatApproveState || !addChatApproveState.userCode) return;
    copyText(addChatApproveState.userCode, "approval code");
  };
}
if ($("#addchat-approve-open")) {
  $("#addchat-approve-open").onclick = () => {
    if (!addChatApproveState || !addChatApproveState.verificationURL) return;
    openHttpsURL(addChatApproveState.verificationURL);
  };
}
if ($("#modal-add-chat")) {
  $("#modal-add-chat").onclick = (e) => { if (e.target === $("#modal-add-chat")) closeAddChatModal(); };
}
if ($("#addchat-other-computer")) {
  $("#addchat-other-computer").onclick = () => {
    const sel = $("#addchat-mesh-select");
    const mid = sel ? sel.value : (meshSel || "");
    closeAddChatModal();
    openCreateCellModal(mid);
  };
}
// ---- + Add a chat: end

// ---- W1c: Policy history, advanced mesh settings, diagnostics, plugins & uninstall
let w1cUsageOverride = null;
let diagBusy = false;
let phistBusy = false;

function openDiagnoseModal(defaultCell = "") {
  const modal = $("#modal-diagnose");
  if (!modal) return;
  rememberModalTrigger();
  const sel = $("#diag-cell-select");
  const inp = $("#diag-cell-input");
  const names = cellsOf(snap).map((c) => c.name).filter(Boolean);
  if (names.length) {
    sel.hidden = false;
    inp.hidden = true;
    sel.replaceChildren(...names.map((n) => domEl("option", { value: n, text: n })));
    if (defaultCell && names.includes(defaultCell)) sel.value = defaultCell;
  } else {
    sel.hidden = true;
    inp.hidden = false;
    inp.value = defaultCell || "";
  }
  $("#diag-peer-input").value = "";
  $("#diag-summary-bar").hidden = true;
  $("#diag-output").hidden = true;
  $("#diag-copy-btn").hidden = true;
  modal.hidden = false;
  const target = sel.hidden ? inp : sel;
  if (target && typeof target.focus === "function") target.focus();
}

function closeDiagnoseModal() {
  const modal = $("#modal-diagnose");
  if (modal) modal.hidden = true;
  restoreModalFocus();
}

async function runDiagnoseReport() {
  if (diagBusy) return;
  const sel = $("#diag-cell-select");
  const cell = (sel && !sel.hidden ? sel.value : $("#diag-cell-input").value).trim();
  const peer = ($("#diag-peer-input").value || "").trim();
  if (!cell) {
    showToast({ ok: false, status: "error", summary: "Select or enter a cell name" }, false);
    return;
  }
  diagBusy = true;
  const btn = $("#diag-run-btn");
  btn.disabled = true;
  btn.textContent = "Running…";
  let res;
  try {
    res = await call("DiagnoseCellJSON", cell, peer);
  } catch (err) {
    res = { ok: false, status: "error", summary: "Diagnostics failed", error: String((err && err.message) || err) };
  } finally {
    diagBusy = false;
    btn.disabled = false;
    btn.textContent = "Run diagnostics";
  }
  const bar = $("#diag-summary-bar");
  const chips = [
    domEl("span", { class: "pill " + (res.ok ? "pill-ok" : "pill-bad"), text: res.ok ? "OK" : "Error" }),
    domEl("span", { class: "fact", text: res.summary || "" }),
  ];
  if (typeof res.took_ms === "number") chips.push(domEl("span", { class: "fact", text: `${res.took_ms} ms` }));
  if (res.data && typeof res.data === "object") {
    if (res.data.state) chips.push(domEl("span", { class: "fact", text: `State: ${res.data.state}` }));
    if (res.data.mesh_id) chips.push(domEl("span", { class: "fact", text: `Mesh: ${res.data.mesh_id}` }));
  }
  if (live && (typeof live.signals_hour === "number" || typeof live.signals_min === "number")) {
    chips.push(domEl("span", { class: "fact", text: `Signals: ${live.signals_hour || 0} (1h) · ${live.signals_min || 0}/m` }));
  }
  bar.replaceChildren(...chips);
  bar.hidden = false;

  const outEl = $("#diag-output");
  const text = res.output || res.error || res.summary || "No output returned.";
  outEl.textContent = text;
  outEl.hidden = false;
  $("#diag-copy-btn").hidden = !text;
}

if ($("#settings-open-diagnose")) $("#settings-open-diagnose").onclick = () => openDiagnoseModal();
if ($("#diag-close")) $("#diag-close").onclick = closeDiagnoseModal;
if ($("#diag-done-btn")) $("#diag-done-btn").onclick = closeDiagnoseModal;
if ($("#diag-run-btn")) $("#diag-run-btn").onclick = runDiagnoseReport;
if ($("#diag-copy-btn")) $("#diag-copy-btn").onclick = () => copyText($("#diag-output").textContent || "", "diagnostics report");
if ($("#modal-diagnose")) $("#modal-diagnose").onclick = (e) => { if (e.target === $("#modal-diagnose")) closeDiagnoseModal(); };

function openPolicyHistoryModal() {
  if (!meshSel) {
    showToast({ ok: false, status: "error", summary: "Select a mesh first" }, false);
    return;
  }
  const modal = $("#modal-policy-history");
  if (!modal) return;
  rememberModalTrigger();
  modal.hidden = false;
  const focusEl = $("#phist-close") || modal.querySelector("button:not([disabled])");
  if (focusEl) focusEl.focus();
  loadPolicyHistory(meshSel);
}

function closePolicyHistoryModal() {
  const modal = $("#modal-policy-history");
  if (modal) modal.hidden = true;
  restoreModalFocus();
}

let phistSeq = 0;
let phistCurrentLoosenBy = "";
let msetQueueBusy = false;
let msetCellBusy = false;

function renderPolicyLoosenSeg(val) {
  const norm = val === "owner" || val === "admins" ? val : "";
  phistCurrentLoosenBy = norm;
  for (const b of $$("#phist-loosen-seg .seg-btn")) {
    const on = norm !== "" && b.dataset.loosen === norm;
    b.classList.toggle("on", on);
    b.setAttribute("aria-pressed", on ? "true" : "false");
  }
}

async function loadPolicyHistory(meshID) {
  if (!meshID) return;
  const seq = ++phistSeq;
  phistBusy = true;
  $("#phist-status").textContent = "Loading traffic rules history…";
  $("#phist-list").replaceChildren();
  const cachedPol = meshPolicyCache.get(meshID);
  renderPolicyLoosenSeg((cachedPol && cachedPol.data && cachedPol.data.loosen_by) || "");
  let res;
  try {
    res = await call("GetMeshPolicyVersions", meshID);
  } catch (err) {
    res = { ok: false, status: "error", summary: "Couldn't load traffic rules history", error: String((err && err.message) || err) };
  } finally {
    if (seq === phistSeq) phistBusy = false;
  }
  if (seq !== phistSeq || meshSel !== meshID) return;
  if (!res.ok) {
    const info = formatModalErrorPayload(res, "Could not load traffic rules history.");
    renderInlineErrorBox($("#phist-status"), info.message, {
      detail: info.detail,
      actions: [makeActionBtn("Try again", () => loadPolicyHistory(meshID))],
    });
    return;
  }
  const data = res.data || {};
  if (data.loosen_by) renderPolicyLoosenSeg(data.loosen_by);
  const versions = Array.isArray(data.versions) ? data.versions : [];
  if (!versions.length) {
    $("#phist-status").textContent = "No saved traffic rules versions yet.";
    return;
  }
  $("#phist-status").textContent = plural(versions.length, "version");
  $("#phist-list").replaceChildren(...versions.map((v) => {
    const ver = Number(v.version || v.id || 0);
    const label = v.preset ? `Version ${ver} · ${v.preset}` : `Version ${ver}`;
    const sub = [v.created_at || v.at || "", v.by || v.author || ""].filter(Boolean).join(" · ");
    return domEl("div", { class: "approval-row" },
      domEl("div", { class: "approval-info" },
        domEl("div", { class: "approval-title", text: label }),
        sub ? domEl("div", { class: "muted panel-row-sub", text: sub }) : null
      ),
      ver > 0 ? domEl("button", {
        class: "btn btn-xs",
        type: "button",
        text: "Roll back",
        dataset: { phistRollback: String(ver) },
      }) : null
    );
  }));
}

if ($("#rules-history-btn")) $("#rules-history-btn").onclick = openPolicyHistoryModal;
if ($("#phist-close")) $("#phist-close").onclick = closePolicyHistoryModal;
if ($("#phist-done-btn")) $("#phist-done-btn").onclick = closePolicyHistoryModal;
if ($("#phist-reload-btn")) $("#phist-reload-btn").onclick = () => { if (meshSel) loadPolicyHistory(meshSel); };
if ($("#modal-policy-history")) $("#modal-policy-history").onclick = (e) => { if (e.target === $("#modal-policy-history")) closePolicyHistoryModal(); };

if ($("#phist-list")) {
  $("#phist-list").onclick = (e) => {
    const b = e.target.closest("button[data-phist-rollback]");
    if (!b || !meshSel) return;
    const ver = Number(b.dataset.phistRollback || 0);
    const targetMesh = meshSel;
    openConfirmModal({
      title: `Roll back traffic rules to version ${ver}?`,
      body: `This restores mesh ${targetMesh} traffic rules to version ${ver}.`,
      confirmLabel: "Roll back",
      onConfirm: async () => {
        const res = await call("RollbackMeshPolicy", targetMesh, ver);
        showToast(res, false);
        if (mayHaveChanged(res)) {
          peerLiveCache.delete(targetMesh);
          await loadMeshPolicy(targetMesh);
          loadPolicyHistory(targetMesh);
          loadSnap();
        }
      },
    });
  };
}

if ($("#phist-loosen-seg")) {
  $("#phist-loosen-seg").onclick = async (e) => {
    const b = e.target.closest("button[data-loosen]");
    if (!b || !meshSel) return;
    const who = b.dataset.loosen;
    const targetMesh = meshSel;
    if (who === phistCurrentLoosenBy) return;
    const applyLoosen = async () => {
      const res = await call("SetMeshPolicyLoosenBy", targetMesh, who);
      showToast(res, false);
      if (mayHaveChanged(res)) {
        peerLiveCache.delete(targetMesh);
        await loadMeshPolicy(targetMesh);
        const refreshed = meshPolicyCache.get(targetMesh);
        if (meshSel === targetMesh) {
          renderPolicyLoosenSeg((refreshed && refreshed.data && refreshed.data.loosen_by) || "");
        }
        loadSnap();
      }
    };
    if (who === "admins") {
      openConfirmModal({
        title: "Let admins open up access?",
        body: `Admins can then confirm changes that let more cells write to each other in ${meshNameById(targetMesh) || targetMesh}. You confirm this in your browser.`,
        confirmLabel: "Continue",
        onConfirm: applyLoosen,
      });
      return;
    }
    await applyLoosen();
  };
}

if ($("#mset-queue-save")) {
  $("#mset-queue-save").onclick = async () => {
    if (!meshSel || msetQueueBusy) return;
    const targetMesh = meshSel;
    const cached = meshSettingsCache.get(targetMesh);
    const deliv = (cached && cached.data && cached.data.delivery) || null;
    const curOffline = deliv ? String(deliv.offline === undefined || deliv.offline === null ? "drop" : deliv.offline).toLowerCase() : "";
    const statusEl = $("#mset-adv-status");
    if (curOffline !== "queue") {
      statusEl.textContent = "Switch offline mode to Queue first before saving queue settings.";
      return;
    }
    const qMaxRaw = ($("#mset-queue-max").value || "").trim();
    const qMaxVal = qMaxRaw ? Number(qMaxRaw) : 0;
    const overflowVal = ($("#mset-overflow").value || "").trim();
    const curQMax = deliv && Number.isInteger(Number(deliv.queue_max)) ? Number(deliv.queue_max) : 0;
    const curOverflow = deliv && typeof deliv.overflow === "string" ? deliv.overflow.trim() : "";
    const sendQMax = qMaxRaw !== "" && qMaxVal !== curQMax ? qMaxVal : 0;
    const sendOverflow = overflowVal !== "" && overflowVal !== curOverflow ? overflowVal : "";
    if (sendQMax === 0 && !sendOverflow) {
      statusEl.textContent = "No queue changes to save.";
      return;
    }
    const btn = $("#mset-queue-save");
    msetQueueBusy = true;
    btn.disabled = true;
    statusEl.textContent = "Saving queue settings…";
    let res;
    try {
      res = await call("SetMeshSettingsAdvanced", targetMesh, "", "queue", sendQMax, sendOverflow, "");
    } catch (err) {
      res = { ok: false, status: "error", summary: "Couldn't save queue settings", error: String((err && err.message) || err) };
    } finally {
      msetQueueBusy = false;
      btn.disabled = false;
    }
    showToast(res, false);
    if (meshSel === targetMesh) {
      if (res.ok) {
        statusEl.textContent = "Saved queue settings";
      } else {
        const info = formatModalErrorPayload(res, "Could not save queue settings.");
        renderInlineErrorBox(statusEl, info.message, { detail: info.detail });
      }
    }
    if (mayHaveChanged(res)) {
      loadMeshSettings(targetMesh);
      loadSnap();
    }
  };
}

if ($("#mset-cell-save")) {
  $("#mset-cell-save").onclick = async () => {
    if (!meshSel || msetCellBusy) return;
    const targetMesh = meshSel;
    const cellName = ($("#mset-cell-name").value || "").trim();
    const cellTTL = ($("#mset-cell-ttl").value || "").trim();
    const statusEl = $("#mset-adv-status");
    if (!cellName) {
      statusEl.textContent = "Enter a cell name.";
      return;
    }
    if (!cellTTL) {
      statusEl.textContent = "Enter a message lifetime (or \"mesh\" to reset).";
      return;
    }
    const btn = $("#mset-cell-save");
    msetCellBusy = true;
    btn.disabled = true;
    statusEl.textContent = "Saving cell lifetime…";
    let res;
    try {
      res = await call("SetMeshSettingsAdvanced", targetMesh, cellTTL, "", 0, "", cellName);
    } catch (err) {
      res = { ok: false, status: "error", summary: "Couldn't save cell lifetime", error: String((err && err.message) || err) };
    } finally {
      msetCellBusy = false;
      btn.disabled = false;
    }
    showToast(res, false);
    if (meshSel === targetMesh) {
      if (res.ok) {
        statusEl.textContent = "Saved cell lifetime";
      } else {
        const info = formatModalErrorPayload(res, "Could not save cell lifetime.");
        renderInlineErrorBox(statusEl, info.message, { detail: info.detail });
      }
    }
    if (mayHaveChanged(res)) {
      loadMeshSettings(targetMesh);
      loadSnap();
    }
  };
}

if ($("#settings-uninstall-btn")) {
  $("#settings-uninstall-btn").onclick = () => {
    openConfirmModal({
      title: "Uninstall a4sx from this computer?",
      body: "This removes a4sx and its plugins from this computer. Your cells' keys and your memberships stay.",
      confirmLabel: "Uninstall a4sx",
      onConfirm: async () => {
        const res = await call("UninstallA4SX", false);
        showToast(res, !!(res.output || res.error));
        if (!res.ok && (res.output || res.error)) showHostLog(res.output || res.error);
      },
    });
  };
}
// ---- W1c: end

// ---- W1e: Advanced policy tools & gated plugin mutators
let ptoolsExportText = "";
let ptoolsExportMesh = "";

function clearPtoolsExport() {
  ptoolsExportText = "";
  ptoolsExportMesh = "";
  if ($("#ptools-export-copy")) $("#ptools-export-copy").hidden = true;
  if ($("#ptools-export-dl")) $("#ptools-export-dl").hidden = true;
  if ($("#ptools-export-out")) { $("#ptools-export-out").textContent = ""; $("#ptools-export-out").hidden = true; }
  if ($("#ptools-export-status")) $("#ptools-export-status").textContent = "";
}

function setPolicyToolsTab(tab) {
  for (const b of $$("#ptools-tabs .seg-btn")) {
    const on = b.dataset.ptab === tab;
    b.classList.toggle("on", on);
    b.setAttribute("aria-selected", on ? "true" : "false");
    b.tabIndex = on ? 0 : -1;
  }
  const panes = {
    test: "#ptools-pane-test",
    effective: "#ptools-pane-effective",
    export: "#ptools-pane-export",
  };
  for (const [k, sel] of Object.entries(panes)) {
    const el = $(sel);
    if (el) el.hidden = k !== tab;
  }
}

function openPolicyToolsModal(defaultTab = "test") {
  if (!meshSel) {
    showToast({ ok: false, status: "error", summary: "Select a mesh first" }, false);
    return;
  }
  const modal = $("#modal-policy-tools");
  if (!modal) return;
  if (ptoolsExportMesh && ptoolsExportMesh !== meshSel) clearPtoolsExport();
  rememberModalTrigger();
  setPolicyToolsTab(defaultTab);
  modal.hidden = false;
  syncPolicyModePresetVisibility();
  const focusEl = $("#ptools-tabs .seg-btn.on") || $("#ptools-close");
  if (focusEl) focusEl.focus();
}

function closePolicyToolsModal() {
  clearPtoolsExport();
  const modal = $("#modal-policy-tools");
  if (modal) modal.hidden = true;
  restoreModalFocus();
}

function syncPolicyModePresetVisibility() {
  const sel = $("#ptools-mode-sel");
  const wrap = $("#ptools-mode-preset-wrap");
  if (sel && wrap) wrap.hidden = sel.value !== "preset";
}

function renderPtoolsOutput(statusSel, outSel, res, fallback) {
  const stEl = $(statusSel);
  const outEl = $(outSel);
  if (stEl) stEl.textContent = res.summary || res.error || fallback || "";
  const txt = res.output || res.error || (res.data ? JSON.stringify(res.data, null, 2) : "");
  if (outEl) {
    outEl.textContent = txt;
    outEl.hidden = !txt;
  }
}

if ($("#rules-tools-btn")) $("#rules-tools-btn").onclick = () => openPolicyToolsModal("test");
if ($("#ptools-close")) $("#ptools-close").onclick = closePolicyToolsModal;
if ($("#ptools-done-btn")) $("#ptools-done-btn").onclick = closePolicyToolsModal;
if ($("#modal-policy-tools")) $("#modal-policy-tools").onclick = (e) => { if (e.target === $("#modal-policy-tools")) closePolicyToolsModal(); };
if ($("#ptools-tabs")) {
  $("#ptools-tabs").onclick = (e) => {
    const b = e.target.closest("button[data-ptab]");
    if (b) setPolicyToolsTab(b.dataset.ptab);
  };
  $("#ptools-tabs").addEventListener("keydown", (e) => {
    const tabs = [...$$("#ptools-tabs .seg-btn")].filter((t) => !t.hidden && !t.disabled);
    if (!tabs.length) return;
    const idx = tabs.indexOf(document.activeElement);
    if (idx < 0) return;
    let next = -1;
    if (e.key === "ArrowRight") next = (idx + 1) % tabs.length;
    else if (e.key === "ArrowLeft") next = (idx - 1 + tabs.length) % tabs.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = tabs.length - 1;
    if (next >= 0) {
      e.preventDefault();
      tabs[next].focus();
      setPolicyToolsTab(tabs[next].dataset.ptab);
    }
  });
}
if ($("#ptools-mode-sel")) $("#ptools-mode-sel").onchange = syncPolicyModePresetVisibility;

if ($("#jmesh-code")) {
  $("#jmesh-code").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.repeat && !e.isComposing && e.keyCode !== 229) {
      e.preventDefault();
      const btn = $("#jmesh-submit");
      if (btn && !btn.disabled && !btn.hidden) btn.click();
    }
  });
}
if ($("#ptools-cell-ref")) {
  $("#ptools-cell-ref").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.repeat && !e.isComposing && e.keyCode !== 229) {
      e.preventDefault();
      const btn = $("#ptools-cell-btn");
      if (btn && !btn.disabled && !btn.hidden) btn.click();
    }
  });
}
if ($("#ptools-exp-btn")) {
  $("#ptools-exp-btn").onclick = async () => {
    if (!meshSel) return;
    const targetMesh = meshSel;
    const from = ($("#ptools-exp-from").value || "").trim();
    const to = ($("#ptools-exp-to").value || "").trim();
    const cap = ($("#ptools-exp-cap").value || "message").trim();
    if (!from || !to) {
      showToast({ ok: false, status: "error", summary: "Enter both From and To cells" }, false);
      return;
    }
    const btn = $("#ptools-exp-btn");
    btn.disabled = true;
    btn.textContent = "Checking…";
    let res;
    try {
      res = await call("ExplainMeshTrafficWithCap", targetMesh, from, to, cap);
    } catch (err) {
      res = { ok: false, status: "error", summary: "Couldn't check permission", error: String((err && err.message) || err) };
    } finally {
      btn.disabled = false;
      btn.textContent = "Check permission";
    }
    if (meshSel !== targetMesh) return;
    renderPtoolsOutput("#ptools-exp-status", "#ptools-exp-out", res, "No result returned.");
  };
}

if ($("#ptools-test-clear")) {
  $("#ptools-test-clear").onclick = () => {
    if ($("#ptools-test-doc")) $("#ptools-test-doc").value = "";
    if ($("#ptools-test-status")) $("#ptools-test-status").textContent = "";
    if ($("#ptools-test-out")) $("#ptools-test-out").hidden = true;
  };
}

if ($("#ptools-test-btn")) {
  $("#ptools-test-btn").onclick = async () => {
    if (!meshSel) return;
    const targetMesh = meshSel;
    const doc = ($("#ptools-test-doc").value || "").trim();
    const btn = $("#ptools-test-btn");
    btn.disabled = true;
    btn.textContent = "Testing…";
    let res;
    try {
      res = await call("TestMeshPolicy", targetMesh, doc);
    } catch (err) {
      res = { ok: false, status: "error", summary: "Couldn't run rule test", error: String((err && err.message) || err) };
    } finally {
      btn.disabled = false;
      btn.textContent = "Run test (no changes saved)";
    }
    if (meshSel !== targetMesh) return;
    renderPtoolsOutput("#ptools-test-status", "#ptools-test-out", res, "No test output returned.");
  };
}

if ($("#ptools-eff-btn")) {
  $("#ptools-eff-btn").onclick = async () => {
    if (!meshSel) return;
    const targetMesh = meshSel;
    const btn = $("#ptools-eff-btn");
    btn.disabled = true;
    btn.textContent = "Loading…";
    let res;
    try {
      res = await call("GetMeshPolicyEffective", targetMesh);
    } catch (err) {
      res = { ok: false, status: "error", summary: "Couldn't load summary", error: String((err && err.message) || err) };
    } finally {
      btn.disabled = false;
      btn.textContent = "Load summary";
    }
    if (meshSel !== targetMesh) return;
    renderPtoolsOutput("#ptools-eff-status", "#ptools-eff-out", res, "No summary returned.");
  };
}

if ($("#ptools-cell-btn")) {
  $("#ptools-cell-btn").onclick = async () => {
    if (!meshSel) return;
    const targetMesh = meshSel;
    const cellRef = ($("#ptools-cell-ref").value || "").trim();
    if (!cellRef) {
      showToast({ ok: false, status: "error", summary: "Enter a cell name or instance ID" }, false);
      return;
    }
    const btn = $("#ptools-cell-btn");
    btn.disabled = true;
    btn.textContent = "Loading…";
    let res;
    try {
      res = await call("GetMeshPolicyMatrixForCell", targetMesh, cellRef);
    } catch (err) {
      res = { ok: false, status: "error", summary: "Couldn't load cell matrix", error: String((err && err.message) || err) };
    } finally {
      btn.disabled = false;
      btn.textContent = "Show cell matrix";
    }
    if (meshSel !== targetMesh) return;
    renderPtoolsOutput("#ptools-cell-status", "#ptools-cell-out", res, "No matrix returned.");
  };
}

if ($("#ptools-export-btn")) {
  $("#ptools-export-btn").onclick = async () => {
    if (!meshSel) return;
    const targetMesh = meshSel;
    const btn = $("#ptools-export-btn");
    btn.disabled = true;
    btn.textContent = "Exporting…";
    let res;
    try {
      res = await call("ExportMeshPolicy", targetMesh);
    } catch (err) {
      res = { ok: false, status: "error", summary: "Couldn't export policy", error: String((err && err.message) || err) };
    } finally {
      btn.disabled = false;
      btn.textContent = "Export";
    }
    if (meshSel !== targetMesh) return;
    ptoolsExportText = res.ok ? (res.output || (res.data ? JSON.stringify(res.data, null, 2) : "")) : "";
    ptoolsExportMesh = ptoolsExportText ? targetMesh : "";
    if ($("#ptools-export-copy")) $("#ptools-export-copy").hidden = !ptoolsExportText;
    if ($("#ptools-export-dl")) $("#ptools-export-dl").hidden = !ptoolsExportText;
    renderPtoolsOutput("#ptools-export-status", "#ptools-export-out", res, "No exported policy returned.");
  };
}

if ($("#ptools-export-copy")) {
  $("#ptools-export-copy").onclick = () => {
    if (!ptoolsExportText || ptoolsExportMesh !== meshSel) {
      clearPtoolsExport();
      return;
    }
    copyText(ptoolsExportText, "policy JSON");
  };
}

if ($("#ptools-export-dl")) {
  $("#ptools-export-dl").onclick = () => {
    if (!ptoolsExportText || !meshSel || ptoolsExportMesh !== meshSel) {
      clearPtoolsExport();
      return;
    }
    const blob = new Blob([ptoolsExportText + "\n"], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `policy-${ptoolsExportMesh.replace(/[^A-Za-z0-9_-]/g, "")}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
}

if ($("#ptools-mode-apply")) {
  $("#ptools-mode-apply").onclick = () => {
    if (!meshSel) return;
    const targetMesh = meshSel;
    const mode = ($("#ptools-mode-sel").value || "preset").trim();
    const preset = mode === "preset" ? ($("#ptools-mode-preset").value || "own").trim() : "";
    const label = mode === "preset" ? `preset mode (${preset})` : "grants mode";
    openConfirmModal({
      title: `Switch policy to ${label}?`,
      body: `This changes how traffic rules are evaluated for mesh ${targetMesh}.`,
      confirmLabel: "Switch mode",
      onConfirm: async () => {
        const res = await call("SetMeshPolicyMode", targetMesh, mode, preset);
        showToast(res, false);
        if (mayHaveChanged(res)) {
          await loadMeshPolicy(targetMesh);
          loadSnap();
        }
      },
    });
  };
}

if ($("#ptools-apply-from-test")) {
  $("#ptools-apply-from-test").onclick = () => {
    const src = $("#ptools-test-doc");
    const dst = $("#ptools-apply-doc");
    if (src && dst) dst.value = src.value;
  };
}

if ($("#ptools-apply-btn")) {
  $("#ptools-apply-btn").onclick = () => {
    if (!meshSel) return;
    const targetMesh = meshSel;
    const doc = ($("#ptools-apply-doc").value || "").trim();
    if (!doc) {
      showToast({ ok: false, status: "error", summary: "Paste a JSON policy document first" }, false);
      return;
    }
    const rawVer = ($("#ptools-apply-ifver").value || "").trim();
    let ifVer = 0;
    if (rawVer !== "") {
      if (!/^\d+$/.test(rawVer)) {
        showToast({ ok: false, status: "error", summary: "If version must be a positive integer" }, false);
        return;
      }
      ifVer = Number(rawVer);
      if (ifVer < 1 || ifVer > 1000000) {
        showToast({ ok: false, status: "error", summary: "If version must be between 1 and 1000000" }, false);
        return;
      }
    }
    const verText = ifVer > 0 ? ` (only if current version is ${ifVer})` : "";
    openConfirmModal({
      title: `Apply policy JSON to ${targetMesh}?`,
      body: `This saves the JSON policy document to mesh ${targetMesh}${verText}. Opening up access may require browser confirmation.`,
      confirmLabel: "Apply policy",
      onConfirm: async () => {
        const res = await call("ApplyMeshPolicyFile", targetMesh, doc, ifVer);
        renderPtoolsOutput("#ptools-apply-status", "#ptools-apply-out", res, "No response returned.");
        showToast(res, !!(res.output || res.error));
        if (mayHaveChanged(res)) {
          await loadMeshPolicy(targetMesh);
          loadSnap();
        }
      },
    });
  };
}

if (IMPORT_FLOWS_UI_ENABLED && $("#ptools-import-flows-btn")) {
  $("#ptools-import-flows-btn").onclick = () => {
    if (!meshSel) return;
    const targetMesh = meshSel;
    openConfirmModal({
      title: `Import observed flows into ${targetMesh}?`,
      body: `This runs mesh policy --import-flows for mesh ${targetMesh}. If your CLI build doesn't support --import-flows yet, no changes will be made.`,
      confirmLabel: "Import flows",
      onConfirm: async () => {
        const res = await call("ImportMeshPolicyFlows", targetMesh);
        renderPtoolsOutput("#ptools-import-flows-status", "#ptools-import-flows-out", res, "No response returned.");
        showToast(res, !!(res.output || res.error));
        if (mayHaveChanged(res)) {
          await loadMeshPolicy(targetMesh);
          loadSnap();
        }
      },
    });
  };
}

if ($("#ptools-reset-btn")) {
  $("#ptools-reset-btn").onclick = () => {
    if (!meshSel) return;
    const targetMesh = meshSel;
    openConfirmModal({
      title: "Reset all custom rules?",
      body: `This removes all custom allow/block rules and groups on mesh ${targetMesh} and restores its default setting. You can undo this later from Traffic rules history.`,
      confirmLabel: "Reset custom rules",
      onConfirm: async () => {
        const res = await call("ResetMeshPolicy", targetMesh);
        showToast(res, false);
        if (mayHaveChanged(res)) {
          await loadMeshPolicy(targetMesh);
          loadSnap();
        }
      },
    });
  };
}

// plugin mutators confirm: begin
const PLUGIN_PROGRAMS = {
  "claude-code": "Claude Code",
  "antigravity": "Antigravity",
  "claude-desktop": "Claude Desktop",
  "cursor": "Cursor",
  "codex": "Codex",
  "opencode": "OpenCode",
  "chatgpt": "ChatGPT",
  "grok": "Grok Build",
};
// Only harnesses that write a .bak copy on install when overwriting an existing file.
const PLUGIN_BACKUP_ON_INSTALL = new Set([
  "claude-desktop",
  "cursor",
  "codex",
  "grok",
  "opencode",
  "chatgpt",
]);
function isSharedChatGPTCodexOnWindows(harness, opts) {
  if (opts && opts.sharedWithCodex) return true;
  const id = String(harness || "").trim().toLowerCase();
  const osKey = String((opts && opts.os) || (info && info.os) || "").toLowerCase().trim();
  return osKey === "windows" && (id === "chatgpt" || id === "codex");
}
function pluginConfirmCopy(action, harness, opts) {
  const id = String(harness || "").trim();
  const program = PLUGIN_PROGRAMS[id] || id;
  const sharedWithCodex = isSharedChatGPTCodexOnWindows(id, opts);
  if (action === "install") {
    const backup = PLUGIN_BACKUP_ON_INSTALL.has(id) ? " A copy of the settings file is kept." : "";
    const shared = sharedWithCodex
      ? " ChatGPT and Codex use the same settings on Windows, so this sets up both."
      : "";
    return {
      title: `Set up ${program}?`,
      body: `a4sx adds its plugin to ${program} on this computer, so your chats can get messages.${backup} You can remove the plugin here at any time.` + shared,
      confirmLabel: "Set up",
    };
  }
  const shared = sharedWithCodex
    ? " ChatGPT and Codex use the same settings on Windows, so this removes the plugin from both."
    : "";
  return {
    title: `Remove the a4sx plugin from ${program}?`,
    body: `Your cells in ${program} no longer get messages until you set it up again.` + shared,
    confirmLabel: "Remove",
  };
}
const PLUGIN_WARN_PATTERNS = [
  "hooks.json",
  "kept user-modified files",
  "Couldn't remove",
  "use the same settings",
];
function pluginOutputWarning(output) {
  const out = String(output || "");
  if (!out || !PLUGIN_WARN_PATTERNS.some((p) => out.includes(p))) return "";
  const lines = out
    .split(/\r?\n/)
    .map((l) => l.replace(/^a4sx:\s*/, "").trim())
    .filter((l) => l && PLUGIN_WARN_PATTERNS.some((p) => l.includes(p)));
  return lines.length ? lines.join(" ") : out.trim();
}
const PLUGIN_POST_INSTALL_HINTS = {
  cursor: "Reload MCP in Cursor or open a new chat to use it.",
  chatgpt: "Open a new chat in ChatGPT to use it.",
  antigravity: "Open a new Antigravity chat to load it.",
};
function pluginPostInstallHint(harness) {
  const id = String(harness || "").trim();
  return PLUGIN_POST_INSTALL_HINTS[id] || "";
}
// plugin mutators confirm: end
// ---- W1e: end

// ---- Questions and Talk links (switched OFF by default behind A4SX_TRY_CELL_CHAT): begin
const KEY_PAGE_TEXTS = {
  title: "Questions from your cells",
  sub: "Answer them in your browser. This opens your key page.",
  noPage: "This server can't show questions from your cells yet.",
  talk: "Talk",
  answer: "Answer",
};
const VALID_MESH_ID_RE = /^msh_[A-Za-z0-9]{1,64}$/;

function cellHasChatToken(personMode) {
  if (typeof personMode !== "string" || !personMode) return false;
  return personMode.split("+").some((tok) => tok === "chat");
}

function cellQuestionLine(cellName, n) {
  if (typeof n !== "number" || !Number.isInteger(n) || n <= 0) return "";
  const name = String(cellName || "").trim() || "this cell";
  return n === 1 ? `1 question from ${name}` : `${n} questions from ${name}`;
}

function snapshotKnowsMeshID(meshID) {
  if (!VALID_MESH_ID_RE.test(String(meshID || ""))) return false;
  if (meshesOf(snap).some((m) => m && m.mesh_id === meshID)) return true;
  if (cellsOf(snap).some((c) => c && c.mesh_id === meshID)) return true;
  const meCells = snap && snap.me && Array.isArray(snap.me.cells) ? snap.me.cells : [];
  return meCells.some((c) => c && c.mesh_id === meshID);
}

function cellKeyPageServerHasPage() {
  const human = snap && snap.me && snap.me.human;
  if (!human || typeof human !== "object" || human.own_page !== true) return false;
  return typeof human.key_origin === "string" && human.key_origin.length > 0 && !!cellKeyPageStatus.has_page;
}

function cellKeyLinksFor(instanceID, meshID, displayName) {
  if (!cellKeyPageStatus.available || !cellKeyPageServerHasPage()) {
    return { canTalk: false, canAnswer: false, questionLine: "", meshID: "" };
  }
  const meCells = snap && snap.me && Array.isArray(snap.me.cells) ? snap.me.cells : [];
  const row = meCells.find((c) => c && c.instance_id === instanceID);
  if (!row) return { canTalk: false, canAnswer: false, questionLine: "", meshID: "" };
  const targetMesh = String(meshID || row.mesh_id || "");
  if (!snapshotKnowsMeshID(targetMesh)) {
    return { canTalk: false, canAnswer: false, questionLine: "", meshID: "" };
  }
  const canTalk = cellHasChatToken(row.person_mode);
  const asksObj = row.asks && typeof row.asks === "object" ? row.asks : null;
  const n = asksObj && typeof asksObj.n === "number" && Number.isInteger(asksObj.n) ? asksObj.n : null;
  const canAnswer = n !== null && n > 0;
  const qLine = canAnswer ? cellQuestionLine(displayName || row.name, n) : "";
  return { canTalk, canAnswer, questionLine: qLine, meshID: targetMesh };
}

function cellKeyPageHostSection() {
  if (!cellKeyPageStatus.available) return null;
  const hasPage = cellKeyPageServerHasPage();
  return domEl("div", { class: "insp-section" },
    domEl("div", { class: "insp-sec-title", text: KEY_PAGE_TEXTS.title }),
    hasPage
      ? domEl("div", { class: "insp-actions" },
          inspActionBtn("insp-btn", { insp: "open-questions-page" }, KEY_PAGE_TEXTS.title, "↗")
        )
      : null,
    domEl("div", {
      class: "muted hint-text",
      text: hasPage ? KEY_PAGE_TEXTS.sub : KEY_PAGE_TEXTS.noPage,
    })
  );
}

function cellKeyLinksSection(instanceID, meshID, displayName) {
  if (!cellKeyPageStatus.available) return null;
  const links = cellKeyLinksFor(instanceID, meshID, displayName);
  if (!links.canTalk && !links.canAnswer) return null;
  return domEl("div", { class: "insp-section" },
    domEl("div", { class: "insp-sec-title", text: KEY_PAGE_TEXTS.title }),
    links.questionLine
      ? domEl("div", { class: "muted hint-text", text: links.questionLine })
      : null,
    domEl("div", { class: "insp-actions" },
      links.canAnswer
        ? inspActionBtn("insp-btn primary", { insp: "open-cell-key-page", mesh: links.meshID }, KEY_PAGE_TEXTS.answer, "↗")
        : null,
      links.canTalk
        ? inspActionBtn("insp-btn", { insp: "open-cell-key-page", mesh: links.meshID }, KEY_PAGE_TEXTS.talk, "↗")
        : null
    )
  );
}

async function loadCellKeyPageStatus() {
  const prev = cellKeyPageStatus;
  let next = { available: false, has_page: false, key_origin: "" };
  try {
    const st = await call("CellKeyPageStatus");
    if (st && st.available) {
      next = {
        available: true,
        has_page: !!st.has_page,
        key_origin: typeof st.key_origin === "string" ? st.key_origin : "",
      };
    }
  } catch (_) {
    // keep default unavailable next
  }
  const changed =
    !!prev.available !== next.available ||
    !!prev.has_page !== next.has_page ||
    String(prev.key_origin || "") !== next.key_origin;
  cellKeyPageStatus = next;
  if (changed) renderInspector();
}

async function openQuestionsKeyPage() {
  if (!cellKeyPageStatus.available) return;
  try {
    const res = await call("OpenQuestionsKeyPage");
    if (res && !res.ok) showToast(res, true);
  } catch (err) {
    showToast({ ok: false, status: "error", summary: KEY_PAGE_TEXTS.noPage, error: String((err && err.message) || err) }, true);
  }
}

async function openCellKeyPage(meshID) {
  if (!cellKeyPageStatus.available || !snapshotKnowsMeshID(meshID)) return;
  try {
    const res = await call("OpenCellKeyPage", meshID);
    if (res && !res.ok) showToast(res, true);
  } catch (err) {
    showToast({ ok: false, status: "error", summary: "Couldn't open link", error: String((err && err.message) || err) }, true);
  }
}
// ---- Questions and Talk links: end

// ---- H7 Help-me modal & self-repair cards (gated by A4SX_HELP_ME_BUNDLE / A4SX_SELF_REPAIR)
let helpMePreviewID = "";
let helpMeSummaryText = "";
let helpMeBusy = false;

function openHelpMeModal() {
  const modal = $("#modal-help-me");
  if (!modal) return;
  rememberModalTrigger();
  helpMePreviewID = "";
  helpMeSummaryText = "";
  if ($("#helpme-status")) $("#helpme-status").textContent = "";
  if ($("#helpme-preview")) { $("#helpme-preview").textContent = ""; $("#helpme-preview").hidden = true; }
  if ($("#helpme-save-btn")) $("#helpme-save-btn").hidden = true;
  if ($("#helpme-copy-btn")) $("#helpme-copy-btn").hidden = true;
  modal.hidden = false;
  if ($("#helpme-build-btn")) $("#helpme-build-btn").focus();
}

function closeHelpMeModal() {
  const modal = $("#modal-help-me");
  if (helpMePreviewID) {
    const id = helpMePreviewID;
    helpMePreviewID = "";
    call("DiscardSupportBundle", id).catch(() => {});
  }
  helpMeSummaryText = "";
  if (modal) modal.hidden = true;
  restoreModalFocus();
}

async function buildHelpMeReport() {
  if (helpMeBusy) return;
  helpMeBusy = true;
  const btn = $("#helpme-build-btn");
  const st = $("#helpme-status");
  if (btn) btn.disabled = true;
  if (st) st.textContent = "Creating privacy-safe report…";
  try {
    const includeProbe = !!($("#helpme-probe-chk") && $("#helpme-probe-chk").checked);
    const res = await call("BuildSupportBundle", includeProbe);
    const modal = $("#modal-help-me");
    if (!modal || modal.hidden) {
      if (res && res.preview_id) {
        call("DiscardSupportBundle", res.preview_id).catch(() => {});
      }
      return;
    }
    if (!res || !res.ok) {
      helpMePreviewID = "";
      helpMeSummaryText = "";
      if ($("#helpme-preview")) $("#helpme-preview").hidden = true;
      if ($("#helpme-save-btn")) $("#helpme-save-btn").hidden = true;
      if ($("#helpme-copy-btn")) $("#helpme-copy-btn").hidden = true;
      if (st) st.textContent = (res && res.message) || "Couldn't create a support report.";
      return;
    }
    helpMePreviewID = res.preview_id || "";
    helpMeSummaryText = (res.files && res.files["summary.txt"]) || "";
    if ($("#helpme-preview")) {
      $("#helpme-preview").textContent = helpMeSummaryText || JSON.stringify(res.summary || {}, null, 2);
      $("#helpme-preview").hidden = false;
    }
    if ($("#helpme-save-btn")) $("#helpme-save-btn").hidden = !helpMePreviewID;
    if ($("#helpme-copy-btn")) $("#helpme-copy-btn").hidden = !helpMeSummaryText;
    if (st) st.textContent = res.message || "Ready to preview.";
  } catch (err) {
    if (st) {
      const info = formatModalErrorPayload(err, "Couldn't create a support report.");
      renderInlineErrorBox(st, info.message, {
        detail: info.detail,
        actions: [makeActionBtn("Try again", () => buildHelpMeReport())],
      });
    }
  } finally {
    helpMeBusy = false;
    if (btn) btn.disabled = false;
  }
}

async function saveHelpMeReport() {
  if (!helpMePreviewID || helpMeBusy) return;
  helpMeBusy = true;
  try {
    const res = await call("SaveSupportBundle", helpMePreviewID);
    showToast(res, false);
    if (res && res.ok) {
      helpMePreviewID = "";
      if ($("#helpme-save-btn")) $("#helpme-save-btn").hidden = true;
      if ($("#helpme-status")) $("#helpme-status").textContent = res.summary || "Support report saved.";
    }
  } catch (err) {
    showToast({ ok: false, status: "error", summary: "Couldn't save the support report.", error: String((err && err.message) || err) }, false);
  } finally {
    helpMeBusy = false;
  }
}

function resolveRepairWakeTarget(act) {
  if (act && act.cell && act.peer) {
    return { cell: String(act.cell), instanceID: String(act.instance_id || ""), peer: String(act.peer) };
  }
  const proxies = (snap && snap.proxies) || {};
  for (const [name, ps] of Object.entries(proxies)) {
    const brake = ps && ps.wake_brake;
    if (!brake || brake.state !== "slowed") continue;
    const sp = Array.isArray(brake.slowed_peers) && brake.slowed_peers.length ? brake.slowed_peers[0] : null;
    const peer = String((sp && sp.peer) || brake.peer || "").trim();
    if (!peer) continue;
    return {
      cell: String(ps.cell || name),
      instanceID: String(ps.instance_id || ""),
      peer,
    };
  }
  return null;
}

function resolveRepairCellTarget(act) {
  const meshForCellName = (name, instID) => {
    const cells = typeof cellsOf === "function" ? cellsOf(snap) : [];
    const localHits = cells.filter((c) => c && c.name === name && c.local !== false && (!instID || c.instance_id === instID));
    if (localHits.length > 1) return "";
    if (localHits.length === 1) {
      if (localHits[0].standalone && !localHits[0].mesh_id) return "standalone";
      return String(localHits[0].mesh_id || "");
    }
    const proxies = (snap && snap.proxies) || {};
    const proxyHits = Object.entries(proxies).filter(([k, ps]) => ((ps && ps.cell) || k) === name && (!instID || (ps && ps.instance_id === instID)));
    if (proxyHits.length > 1) return "";
    if (proxyHits.length === 1 && proxyHits[0][1] && proxyHits[0][1].mesh_id) return String(proxyHits[0][1].mesh_id);
    const info = cellIndex.get(name);
    if (info && info.mesh_id && (!instID || !info.instance_id || info.instance_id === instID)) return String(info.mesh_id);
    return "";
  };
  if (act && act.cell) {
    const name = String(act.cell);
    const instID = String(act.instance_id || "");
    return { cell: name, meshID: String(act.mesh_id || meshForCellName(name, instID) || "") };
  }
  const proxies = (snap && snap.proxies) || {};
  const proxyEntries = Object.entries(proxies);
  if (selectedItem && selectedItem.kind === "cell" && selectedItem.id) {
    const matched = proxyEntries.find(([name, ps]) => (ps && ps.cell ? ps.cell : name) === selectedItem.id && (!selectedItem.meshID || !(ps && ps.mesh_id) || ps.mesh_id === selectedItem.meshID));
    if (matched) {
      const [name, ps] = matched;
      return { cell: String((ps && ps.cell) || name), meshID: String(selectedItem.meshID || (ps && ps.mesh_id) || "") };
    }
    return { cell: String(selectedItem.id), meshID: String(selectedItem.meshID || "") };
  }
  if (proxyEntries.length === 1) {
    const [name, ps] = proxyEntries[0];
    return { cell: String((ps && ps.cell) || name), meshID: String((ps && ps.mesh_id) || "") };
  }
  const cells = typeof cellsOf === "function" ? cellsOf(snap) : [];
  const localCells = cells.filter((c) => c && c.name && c.local !== false);
  if (localCells.length === 1) {
    return { cell: String(localCells[0].name), meshID: String(localCells[0].mesh_id || "") };
  }
  const offline = localCells.find((c) => c.online === false);
  if (offline) {
    return { cell: String(offline.name), meshID: String(offline.mesh_id || "") };
  }
  return null;
}

let lastRepairActionStatus = null;

function canRestartManagedCell(target) {
  const name = target && target.cell ? String(target.cell) : "";
  if (!name) return false;
  const info = cellIndex.get(name) || null;
  if (info && typeof info.canStop === "boolean") return info.canStop;
  const cells = typeof cellsOf === "function" ? cellsOf(snap) : [];
  const c = cells.find((x) => x && String(x.name || "").toLowerCase() === name.toLowerCase());
  if (c && c.local) {
    if (typeof c.local.canStop === "boolean") return c.local.canStop;
    if (typeof c.local.managed === "boolean") return c.local.managed;
  }
  const proxies = (snap && snap.proxies) || {};
  const ps = proxies[name] || Object.values(proxies).find((p) => p && String(p.cell || "").toLowerCase() === name.toLowerCase()) || null;
  if (ps) {
    if (typeof ps.canStop === "boolean") return ps.canStop;
    if (typeof ps.managed === "boolean") return ps.managed;
  }
  return false;
}

function setRepairActionStatus(message, isError = false, action = null) {
  const text = String(message || "").trim();
  lastRepairActionStatus = text ? { text, isError: !!isError, action: action || null } : null;
  if (typeof $ !== "function") return;
  const panel = $("#repair-cards-panel");
  if (!panel) return;
  let el = panel.querySelector("[data-repair-status]");
  if (!lastRepairActionStatus) {
    if (el) el.remove();
    return;
  }
  if (!el) {
    el = domEl("div", {
      class: "panel-card mb-6",
      dataset: { repairStatus: "1" },
      role: "status",
      "aria-live": "polite",
    });
    panel.prepend(el);
  }
  el.textContent = lastRepairActionStatus.text;
  el.className = lastRepairActionStatus.isError ? "panel-card mb-6 pill-bad" : "panel-card mb-6";
  if (lastRepairActionStatus.action && lastRepairActionStatus.action.label && typeof lastRepairActionStatus.action.onClick === "function") {
    const act = lastRepairActionStatus.action;
    const btn = domEl("button", {
      class: "btn btn-sm btn-primary",
      type: "button",
      text: act.label,
      onclick: act.onClick,
    });
    if (typeof el.appendChild === "function") el.appendChild(btn);
  }
  panel.hidden = false;
}

// switch answer: begin
// SetWatchdog and SetLoginAutostart answer with the new state, DismissRollbackNotice with yes or no: as a message.
function switchAnswer(res) {
  if (typeof res === "boolean") return { ok: res, status: res ? "ok" : "error", summary: "" };
  if (typeof res.ok === "boolean" || typeof res.enabled !== "boolean") return res;
  if (res.enabled && !res.error) return { ok: true, status: "ok", summary: "" };
  const why = autostartErrorText(res.error, appPlatform) || safeErrorText(res.error_message);
  return { ok: false, status: "error", summary: why || "Couldn't change the restart setting. Try again.", error: why ? "" : safeErrorText(res.error) };
}
// switch answer: end

async function runRepairAction(act) {
  const noteRepair = (msg, isErr = false, action = null) => {
    if (typeof setRepairActionStatus === "function") setRepairActionStatus(msg, isErr, action);
  };
  if (!act) return;
  if (act.kind === "modal" && act.target === "modal-help-me") {
    openHelpMeModal();
    return;
  }
  if (act.kind === "copy") {
    await copyText(act.target || "", "command");
    return;
  }
  if (act.kind === "url") {
    await openHttpsURL(act.target || "");
    return;
  }
  if (act.kind === "settings") {
    try { showToast(await call("OpenOSSettings", act.target || ""), false); }
    catch (err) { showToast({ ok: false, status: "error", summary: "Couldn't open system settings.", error: String((err && err.message) || err) }, false); }
    return;
  }
  if (act.kind !== "rpc") return;
  try {
    let res;
    switch (act.target) {
      case "ResetCorruptCellsJSON":
        res = await call("ResetCorruptCellsJSON");
        break;
      case "FixFolderPermissions":
        res = await call("FixFolderPermissions");
        break;
      case "StartLogin":
        await beginLogin();
        return;
      case "InstallAndEnableAutostart":
        res = await call("InstallAndEnableAutostart");
        break;
      case "SetLoginAutostart":
        res = await call("SetLoginAutostart", true);
        break;
      case "SetWatchdog":
        res = await call("SetWatchdog", true);
        break;
      case "DismissRollbackNotice": {
        const rn = (snap && snap.rollback_notice) || {};
        res = await call("DismissRollbackNotice", rn.target_version || "", rn.rolled_back_at || "");
        break;
      }
      case "DeliverWakeNow": {
        if (!CELL_WAKING_UI_ENABLED) {
          showToast({ ok: false, status: "unavailable", summary: "not available in this version" }, false);
          return;
        }
        const target = resolveRepairWakeTarget(act);
        if (!target) {
          showToast({ ok: false, status: "unavailable", summary: "No slowed wake peer is active right now." }, false);
          return;
        }
        res = await call("DeliverWakeNow", target.cell, target.instanceID, target.peer);
        break;
      }
      case "RestartCell":
      case "AttachCell": {
        const target = resolveRepairCellTarget(act);
        if (!target) {
          const msg = "Select a cell first, then try again.";
          noteRepair(msg, true);
          showToast({ ok: false, status: "unavailable", summary: msg }, false);
          return;
        }
        if (busyCells.has(target.cell)) {
          const msg = `“${target.cell}” is already busy. Wait a moment, then try again.`;
          noteRepair(msg, true);
          showToast({ ok: false, status: "busy", summary: msg }, false);
          return;
        }
        if (act.target === "RestartCell" || act.id === "restart-cell") {
          if (!canRestartManagedCell(target)) {
            const msg = `Can't restart “${target.cell}” here because this app didn't start it. Close or restart that chat window yourself.`;
            noteRepair(msg, true);
            showToast({ ok: false, status: "unavailable", summary: msg }, false);
            return;
          }
          const meshID = target.meshID || "";
          const instID = String((cellIndex.get(target.cell) || {}).instance_id || act.instance_id || "");
          const startFallback = {
            label: "Start",
            onClick: async () => {
              if (busyCells.has(target.cell)) {
                const busyMsg = `“${target.cell}” is already busy. Wait a moment, then try again.`;
                noteRepair(busyMsg, true);
                showToast({ ok: false, status: "busy", summary: busyMsg }, false);
                return;
              }
              noteRepair(`Starting “${target.cell}”…`, false);
              busyCells.set(target.cell, "Starting…");
              render();
              try {
                const retryRes = await call("ReconnectCell", target.cell, meshID, instID);
                if (retryRes && retryRes.ok) {
                  const okMsg = retryRes.summary || `Started “${target.cell}”.`;
                  noteRepair(okMsg, false);
                  showToast({ ...retryRes, summary: okMsg }, false);
                } else if (retryRes && retryRes.error === "mac_reduced_isolation_required" && typeof confirmMacReducedIsolation === "function") {
                  const consentMesh = (retryRes.data && (retryRes.data.mac_consent_mesh_id || retryRes.data.mesh_id)) || meshID;
                  busyCells.delete(target.cell);
                  render();
                  confirmMacReducedIsolation(consentMesh, target.cell, async () => {
                    await startFallback.onClick();
                  });
                  return;
                } else {
                  const retryReason = (retryRes && (retryRes.summary || retryRes.error)) || "Couldn't start it.";
                  const failMsg = `Couldn't start “${target.cell}”: ${retryReason}`;
                  noteRepair(failMsg, true, startFallback);
                  showToast({ ok: false, status: (retryRes && retryRes.status) || "error", summary: failMsg, error: (retryRes && retryRes.error) || "" }, false);
                }
              } catch (err) {
                const failMsg = `Couldn't start “${target.cell}”: ${String((err && err.message) || err)}`;
                noteRepair(failMsg, true, startFallback);
                showToast({ ok: false, status: "error", summary: failMsg }, false);
              } finally {
                busyCells.delete(target.cell);
                render();
                loadSnap();
                loadRepairCards();
              }
            },
          };
          const executeRestart = async () => {
            if (busyCells.has(target.cell)) {
              const msg = `“${target.cell}” is already busy. Wait a moment, then try again.`;
              noteRepair(msg, true);
              showToast({ ok: false, status: "busy", summary: msg }, false);
              return;
            }
            noteRepair(`Restarting “${target.cell}”…`, false);
            busyCells.set(target.cell, "Restarting…");
            render();
            try {
              const restartRes = await call("RestartCell", target.cell, meshID, instID);
              if (restartRes && restartRes.ok) {
                const msg = restartRes.summary || `Restarted “${target.cell}”.`;
                noteRepair(msg, false);
                showToast({ ...restartRes, summary: msg }, false);
              } else if (restartRes && restartRes.error === "mac_reduced_isolation_required" && !(restartRes.data && restartRes.data.stopped) && typeof confirmMacReducedIsolation === "function") {
                const consentMesh = (restartRes.data && (restartRes.data.mac_consent_mesh_id || restartRes.data.mesh_id)) || meshID;
                busyCells.delete(target.cell);
                render();
                confirmMacReducedIsolation(consentMesh, target.cell, async () => {
                  await executeRestart();
                });
                return;
              } else if (restartRes && restartRes.data && restartRes.data.stopped) {
                const msg = restartRes.summary || `Stopped “${target.cell}”, but couldn't start it again.`;
                noteRepair(msg, true, startFallback);
                showToast({ ok: false, status: (restartRes && restartRes.status) || "error", summary: msg, error: (restartRes && restartRes.error) || "" }, false);
              } else {
                const reason = (restartRes && (restartRes.summary || restartRes.error)) || "Couldn't restart the cell.";
                const msg = reason.includes(target.cell) ? reason : `Couldn't restart “${target.cell}”: ${reason}`;
                noteRepair(msg, true);
                showToast({ ok: false, status: (restartRes && restartRes.status) || "error", summary: msg, error: (restartRes && restartRes.error) || "" }, false);
              }
            } catch (err) {
              const reason = String((err && err.message) || err);
              const msg = `Couldn't restart “${target.cell}”: ${reason}`;
              noteRepair(msg, true);
              showToast({ ok: false, status: "error", summary: msg }, false);
            } finally {
              busyCells.delete(target.cell);
              render();
              loadSnap();
              loadRepairCards();
            }
          };
          openConfirmModal({
            title: `Restart cell "${target.cell}"?`,
            body: "The cell stops for a moment and starts again. The chat stays.",
            confirmLabel: "Restart cell",
            confirmClass: "btn-primary",
            onConfirm: executeRestart,
          });
          return;
        }
        // The cell's own page says what helps, but it's behind this window: say it here too.
        if (await runCellAction("attach", target.cell) === "not_now") {
          const msg = `Nothing was changed. If “${target.cell}” is still connected, stop it first, then connect it again.`;
          noteRepair(msg, false);
          showToast({ ok: true, status: "ok", summary: msg }, false);
        }
        loadRepairCards();
        return;
      }
      case "StopCellInMesh": {
        const target = resolveRepairCellTarget(act);
        if (!target) {
          showToast({ ok: false, status: "unavailable", summary: "Select a cell first, then try again." }, false);
          return;
        }
        const meshID = target.meshID || "standalone";
        const meshLabel = (target.meshID && target.meshID !== "standalone") ? meshNameById(target.meshID) : "";
        const inMesh = meshLabel ? ` in ${meshLabel}` : "";
        openConfirmModal({
          title: `Stop cell "${target.cell}"${inMesh}?`,
          body: `This will stop the background connection for ${target.cell}${inMesh}. To connect it again later, the app shows you how.`,
          confirmLabel: "Stop cell",
          confirmClass: "btn-danger",
          onConfirm: async () => {
            try {
              const stopRes = await call("StopCellInMesh", target.cell, meshID);
              if (stopRes) showToast(stopRes, false);
            } catch (err) {
              showToast({ ok: false, status: "error", summary: "Couldn't stop cell.", error: String((err && err.message) || err) }, false);
            }
            loadSnap();
            loadRepairCards();
          },
        });
        return;
      }
      case "OpenStateFolder":
      case "OpenFolder":
        res = await call("OpenStateFolder");
        break;
      case "BuildSupportBundle":
        await loadSnap();
        await loadRepairCards();
        showToast({ ok: true, status: "ok", summary: "Checked local status again." }, false);
        return;
      default:
        // Open Settings -> Programs for plugin setup.
        if (act.id === "install-opencode-plugin") {
          openSettings("programs");
        }
        return;
    }
    if (res && res.needs_install) { openInstallA4SXModal(); return; }
    if (res) showToast(switchAnswer(res), false);
    loadSnap();
    loadRepairCards();
  } catch (err) {
    showToast({ ok: false, status: "error", summary: "Repair action failed.", error: String((err && err.message) || err) }, false);
  }
}

async function loadRepairCards() {
  const panel = $("#repair-cards-panel");
  if (!panel || !(info && info.self_repair_enabled === true)) return;
  try {
    const cards = await call("RepairCards");
    if (!Array.isArray(cards) || !cards.length) {
      panel.replaceChildren(domEl("div", { class: "muted hint-text", text: "No local issues detected." }));
      panel.hidden = false;
      return;
    }
    // Cards that say the same stay as they are: a button drawn anew under the mouse loses the click.
    const shown = JSON.stringify([cards, cards.map((card) => (card.actions || []).map((act) => !!resolveRepairCellTarget(act)))]);
    if (panel.dataset && panel.dataset.shown === shown && panel.querySelector("[data-fault-id]")) {
      panel.hidden = false;
      return;
    }
    const items = cards.map((card) => {
      const btns = (card.actions || []).map((act) => {
        const isRestartAct = act && (act.target === "RestartCell" || act.id === "restart-cell");
        const noRestartTarget = isRestartAct && !resolveRepairCellTarget(act);
        return domEl("button", {
          class: "btn btn-sm",
          type: "button",
          text: noRestartTarget ? `${act.label} (choose a cell first)` : act.label,
          disabled: noRestartTarget,
          title: noRestartTarget ? "Choose a cell first." : "",
          onclick: () => {
            if (act.needs_confirm) {
              openConfirmModal({
                title: act.confirm_title || act.label,
                body: act.confirm_body || card.message,
                confirmLabel: act.confirm_label || act.label,
                confirmClass: act.confirm_danger ? "btn-danger" : "btn-primary",
                onConfirm: () => runRepairAction(act),
              });
            } else {
              runRepairAction(act);
            }
          },
        });
      });
      return domEl("div", { class: "panel-card mb-6", dataset: { faultId: String(card.fault_id) } },
        domEl("div", { class: "setting-row-title", text: card.title }),
        domEl("div", { class: "muted panel-row-sub", text: card.message }),
        btns.length ? domEl("div", { class: "btn-group mt-6" }, ...btns) : null
      );
    });
    panel.replaceChildren(...items);
    if (panel.dataset) panel.dataset.shown = shown;
    if (lastRepairActionStatus) {
      setRepairActionStatus(lastRepairActionStatus.text, lastRepairActionStatus.isError, lastRepairActionStatus.action);
    }
    panel.hidden = false;
  } catch (_) {
    panel.hidden = true;
  }
}

if ($("#settings-open-help-me")) $("#settings-open-help-me").onclick = openHelpMeModal;
if ($("#helpme-close")) $("#helpme-close").onclick = closeHelpMeModal;
if ($("#helpme-done-btn")) $("#helpme-done-btn").onclick = closeHelpMeModal;
if ($("#modal-help-me")) $("#modal-help-me").onclick = (e) => { if (e.target === $("#modal-help-me")) closeHelpMeModal(); };
if ($("#helpme-build-btn")) $("#helpme-build-btn").onclick = buildHelpMeReport;
if ($("#helpme-save-btn")) $("#helpme-save-btn").onclick = saveHelpMeReport;
if ($("#helpme-copy-btn")) $("#helpme-copy-btn").onclick = () => copyText(helpMeSummaryText, "support summary");
if ($("#settings-refresh-repair")) $("#settings-refresh-repair").onclick = loadRepairCards;

// ---- Read-only cell-to-cell conversation view (L3, own cells only, no new storage)
let convRefreshTimer = null;
let convLoadInFlight = false;
let convLoadSeq = 0;

function convIsOwnCell(name) {
  if (!name || typeof cellsOf !== "function" || typeof snap === "undefined" || !snap) return false;
  const target = String(name).trim();
  if (!target) return false;
  return cellsOf(snap).some((c) => c && c.name === target);
}

function convDirectionLabel(dir) {
  if (dir === "asked") return "Asked";
  if (dir === "replied") return "Replied";
  if (dir === "waiting") return "Waiting";
  return "Event";
}

function convDirectionArrow(entry, cellA) {
  if (!entry) return "•";
  const dir = entry.direction || "event";
  if (dir === "waiting") return "⏳";
  if (dir === "event") return "!";
  if (cellA && entry.to === cellA && entry.from !== cellA) return "←";
  return "→";
}

function convRouteText(entry) {
  if (!entry) return "";
  const from = String(entry.from || "");
  const to = String(entry.to || "");
  const dir = entry.direction || "event";
  if (!to) return from;
  if (dir === "asked") return `${from} asked ${to}`;
  if (dir === "replied") return `${from} replied to ${to}`;
  if (dir === "waiting") {
    return entry.kind === "draft"
      ? `${from} waiting to send to ${to}`
      : `${from} waiting on ${to}`;
  }
  return `${from} → ${to}`;
}

function convStatusChip(entry) {
  const raw = String((entry && entry.status) || "").trim();
  const low = raw.toLowerCase();
  if (!raw) {
    if (entry && entry.kind === "draft") return { text: "waiting for click", cls: "pill-warn" };
    if (entry && entry.kind === "waiting_reply") return { text: "waiting for reply", cls: "pill-warn" };
    return null;
  }
  if (low.includes("fail") || low.includes("drop") || low.includes("err") || low.includes("refus") || low.includes("block")) {
    return { text: raw, cls: "pill-bad" };
  }
  if (low.includes("await") || low.includes("wait") || low.includes("pending")) {
    const label = (low === "awaiting approval" || low === "pending") ? "waiting for click" : raw;
    return { text: label, cls: "pill-warn" };
  }
  if (low === "delivered" || low === "sent") {
    return { text: low, cls: "pill-ok" };
  }
  return { text: raw, cls: "pill-dim" };
}

function convTimeLabel(entry) {
  if (!entry) return "";
  if (entry.timestamp) {
    const d = new Date(entry.timestamp);
    if (!isNaN(d.getTime())) return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }
  if (entry.unix_t > 0) {
    const d = new Date(entry.unix_t * 1000);
    if (!isNaN(d.getTime())) return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }
  return "";
}

function fillConversationSelects(ownCells, cellA, cellB) {
  const selA = $("#conv-cell-a");
  const selB = $("#conv-cell-b");
  if (!selA || !selB) return;
  const cells = Array.isArray(ownCells) ? ownCells : [];
  selA.replaceChildren(
    ...(cells.length
      ? cells.map((name) => domEl("option", { value: name, text: name }))
      : [domEl("option", { value: "", text: "No local cells" })])
  );
  selB.replaceChildren(
    domEl("option", { value: "", text: "Any of my cells" }),
    ...cells.map((name) => domEl("option", { value: name, text: name }))
  );
  if (cellA && cells.includes(cellA)) selA.value = cellA;
  else if (cells.length) selA.value = cells[0];
  selB.value = cellB && cells.includes(cellB) ? cellB : "";
}

function renderConversation(view) {
  const statusEl = $("#conv-status");
  const errEl = $("#conv-err");
  const threadEl = $("#conv-thread");
  if (!threadEl) return;
  if (errEl) {
    const msg = (view && view.error) || "";
    errEl.textContent = msg;
    errEl.hidden = !msg;
  }
  const entries = (view && Array.isArray(view.entries)) ? view.entries : [];
  const activeCellA = (view && view.cell_a) || ($("#conv-cell-a") && $("#conv-cell-a").value) || "";
  if (statusEl) {
    if (view && view.error) statusEl.textContent = "";
    else {
      const countText = !entries.length
        ? "Read-only · 0 exchanges"
        : `Read-only · ${entries.length} exchange${entries.length === 1 ? "" : "s"}`;
      statusEl.textContent = `${countText} · Auto-updates while open`;
    }
  }
  if (!entries.length) {
    const emptyText = (view && view.empty_reason) || "No message exchanges between these cells are available yet. Only messages already in memory from your local cells are shown (read-only, nothing new is stored).";
    threadEl.replaceChildren(domEl("div", { class: "conv-empty", text: emptyText }));
    return;
  }
  const cards = entries.map((e) => {
    const dir = e.direction || "event";
    const tLabel = convTimeLabel(e);
    const chip = convStatusChip(e);
    const dirPillCls = dir === "asked" ? "pill-accent" : (dir === "replied" ? "pill-ok" : (dir === "waiting" ? "pill-warn" : "pill-bad"));
    const metaParts = [];
    if (tLabel) metaParts.push(tLabel);
    if (e.source) metaParts.push(e.source);
    const bodyText = e.summary || (e.status ? `(${e.status})` : "(no text available)");
    return domEl("div", { class: `conv-msg dir-${dir}` },
      domEl("div", { class: "conv-msg-head" },
        domEl("div", { class: "conv-route-wrap" },
          domEl("span", { class: "conv-dir-arrow", "aria-hidden": "true", text: convDirectionArrow(e, activeCellA) }),
          domEl("span", { class: "conv-route", text: convRouteText(e) })
        ),
        domEl("div", { class: "conv-chips" },
          domEl("span", { class: `pill ${dirPillCls}`, text: convDirectionLabel(dir) }),
          chip ? domEl("span", { class: `pill ${chip.cls}`, text: chip.text }) : null,
          metaParts.length ? domEl("span", { class: "conv-meta", text: metaParts.join(" · ") }) : null
        )
      ),
      domEl("div", { class: "conv-body selectable", text: bodyText }),
      e.truncated ? domEl("div", { class: "muted hint-text", text: "Message text was shortened in status output." }) : null,
      e.has_hidden ? domEl("div", { class: "muted hint-text", text: "Contains hidden or control characters shown as [U+XXXX]." }) : null
    );
  });
  threadEl.replaceChildren(...cards);
}

async function loadConversation(silent = false) {
  const modal = $("#modal-conversation");
  if (silent && (!modal || modal.hidden || convLoadInFlight)) return;
  const selA = $("#conv-cell-a");
  const selB = $("#conv-cell-b");
  const a = selA ? selA.value : "";
  const b = selB ? selB.value : "";
  const seq = ++convLoadSeq;
  convLoadInFlight = true;
  try {
    const view = await call("CellConversation", a, b);
    if (seq !== convLoadSeq) return;
    const ownCells = (view && Array.isArray(view.own_cells)) ? view.own_cells : [];
    if (ownCells.length && selA && selA.options.length !== ownCells.length) {
      fillConversationSelects(ownCells, view.cell_a || a, view.cell_b || b);
    }
    renderConversation(view);
  } catch (err) {
    if (seq !== convLoadSeq) return;
    renderConversation({ error: String((err && err.message) || err), entries: [] });
  } finally {
    if (seq === convLoadSeq) convLoadInFlight = false;
  }
}

function startConversationAutoRefresh() {
  stopConversationAutoRefresh();
  convRefreshTimer = setInterval(() => {
    const modal = $("#modal-conversation");
    if (!modal || modal.hidden) {
      stopConversationAutoRefresh();
      return;
    }
    loadConversation(true);
  }, 3000);
}

function stopConversationAutoRefresh() {
  if (convRefreshTimer) {
    clearInterval(convRefreshTimer);
    convRefreshTimer = null;
  }
}

function openConversationModal(defaultCellA = "", defaultCellB = "") {
  const modal = $("#modal-conversation");
  if (!modal) return;
  rememberModalTrigger();
  const localNames = cellsOf(snap).map((c) => c && c.name).filter(Boolean).sort();
  const safeA = localNames.includes(defaultCellA) ? defaultCellA : "";
  const safeB = localNames.includes(defaultCellB) ? defaultCellB : "";
  fillConversationSelects(localNames, safeA, safeB);
  modal.hidden = false;
  loadConversation(false);
  startConversationAutoRefresh();
  const selA = $("#conv-cell-a");
  if (selA) selA.focus();
}

function closeConversationModal() {
  const modal = $("#modal-conversation");
  if (!modal) return;
  stopConversationAutoRefresh();
  convLoadSeq++;
  convLoadInFlight = false;
  modal.hidden = true;
  restoreModalFocus();
}

if ($("#home-open-conversation")) $("#home-open-conversation").onclick = () => openConversationModal();
if ($("#settings-open-conversation")) $("#settings-open-conversation").onclick = () => openConversationModal();
if ($("#conv-close")) $("#conv-close").onclick = closeConversationModal;
if ($("#conv-done-btn")) $("#conv-done-btn").onclick = closeConversationModal;
if ($("#conv-refresh-btn")) $("#conv-refresh-btn").onclick = () => loadConversation(false);
if ($("#conv-cell-a")) $("#conv-cell-a").onchange = () => loadConversation(false);
if ($("#conv-cell-b")) $("#conv-cell-b").onchange = () => loadConversation(false);
if ($("#modal-conversation")) $("#modal-conversation").onclick = (e) => { if (e.target === $("#modal-conversation")) closeConversationModal(); };

// ---- Saved sessions & cells view (T1 + G4 retention & expiry honesty)
let savedState = {
  items: [],
  total: 0,
  local_count: 0,
  library_count: 0,
  query: "",
  search_note: "",
  privacy_note: "",
  retention_line: "",
  retention_how_it_works: "",
  error: "",
};
let savedScope = "local"; // "local" | "all" | "library"
let savedTypeFilter = "all"; // "all" | "chat" | "cell"
let savedOpenSelectedVersionId = "";
let savedBringBackSelectedVersionId = "";
let savedBringBackStopState = { mode: "", liveHost: "", message: "" }; // "" | "confirm" | "unconfirmed"
let savedLoadSeq = 0;
let savedRenameTarget = null;
let savedRenameOnCancel = null;
let savedBringBackTarget = null;
let savedOpenTarget = null;

function savedItemsForScope(items, scope, typeFilter = savedTypeFilter) {
  const list = Array.isArray(items) ? items : [];
  return list.filter((it) => {
    if (scope === "local" && (it.storage_kind || "local") === "library") return false;
    if (scope === "library" && (it.storage_kind || "local") !== "library") return false;
    if (typeFilter === "cell" && it.kind !== "cell") return false;
    if (typeFilter === "chat" && it.kind === "cell") return false;
    return true;
  });
}

function announceSavedStatus(msg) {
  const el = $("#saved-live-status");
  if (!el) return;
  el.textContent = msg || "";
}

function setSavedScope(scope) {
  if (!["all", "local", "library"].includes(scope)) return;
  savedScope = scope;
  for (const key of ["all", "local", "library"]) {
    const btn = $(`#saved-scope-${key}`);
    if (!btn) continue;
    const active = key === savedScope;
    btn.classList.toggle("on", active);
    btn.setAttribute("aria-pressed", active ? "true" : "false");
  }
  renderSavedView();
  const visible = savedItemsForScope(savedState.items, savedScope, savedTypeFilter).length;
  announceSavedStatus(visible ? `${plural(visible, "item", "items")} shown.` : "No matches.");
}

function setSavedTypeFilter(kind) {
  if (!["all", "chat", "cell"].includes(kind)) return;
  savedTypeFilter = kind;
  const sel = $("#saved-type-filter");
  if (sel && sel.value !== kind) sel.value = kind;
  renderSavedView();
  const visible = savedItemsForScope(savedState.items, savedScope, savedTypeFilter).length;
  announceSavedStatus(visible ? `${plural(visible, "item", "items")} shown.` : "No matches.");
}

function toggleSavedRetentionDetails() {
  const btn = $("#saved-retention-toggle");
  const details = $("#saved-retention-details");
  if (!btn || !details) return;
  const open = details.hidden;
  details.hidden = !open;
  btn.setAttribute("aria-expanded", open ? "true" : "false");
}

function formatSavedDeleteFallback(item) {
  const count = (item && item.version_count > 0)
    ? item.version_count
    : (item && Array.isArray(item.versions) && item.versions.length > 0 ? item.versions.length : 1);
  if (item && item.storage_kind === "library") {
    const vText = count > 1 ? `all ${count} versions` : "1 version";
    return `Delete "${item.name}" (${vText})? Removed from this computer now. Your currently running chats are not affected, and this cannot be undone.`;
  }
  const vText = count > 1 ? `${count} versions` : "1 version";
  return `This permanently deletes the saved copy "${item.name}" (${vText}) from this computer. Your currently running chats are not affected, and this cannot be undone.`;
}

function savedItemIconEl(isCell) {
  const svgNS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("class", "saved-v2-icon");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.6");
  svg.setAttribute("stroke-linejoin", "round");
  const path = document.createElementNS(svgNS, "path");
  path.setAttribute(
    "d",
    isCell
      ? "M12 2l9 5v10l-9 5-9-5V7zM3 7l9 5 9-5M12 12v10"
      : "M3 4h18v13H9l-6 4zM7 9h10M7 13h6",
  );
  svg.appendChild(path);
  return svg;
}

function renderSavedHostPills(container, item, liveCell) {
  if (!container) return;
  const pills = [];
  const backupHost = (item && item.computer_name) || "";
  if (backupHost) {
    pills.push(domEl("span", { class: "pill pill-dim", text: (item && item.saved_from_label) || `Saved from: ${backupHost}` }));
  }
  const liveHost = (liveCell && liveCell.checked)
    ? ((liveCell.running && liveCell.live_host) || "")
    : ((liveCell && liveCell.running && liveCell.live_host)
      || (item && item.live_running && item.live_host)
      || "");
  if (liveHost) {
    pills.push(domEl("span", { class: "pill saved-live-pill", text: `Live on: ${liveHost}` }));
  }
  container.hidden = pills.length === 0;
  setChildren(container, ...pills);
}

function buildSavedVersionFieldset(versions, radioName, selectedId, onChange, opts = null) {
  const list = Array.isArray(versions) ? versions : [];
  if (!list.length) return null;
  // Override 2: newest version (index 0) is ALWAYS chosen by default at the start.
  let activeId = selectedId;
  if (!activeId || !list.some((v, idx) => (v.version_id || String(idx)) === activeId)) {
    activeId = list[0].version_id || "0";
  }
  const summary = (opts && opts.versionSummary) ? String(opts.versionSummary) : `${list.length} ${list.length === 1 ? "version" : "versions"}`;
  const legendText = `${summary} · Last saved (local time)`;
  const options = list.map((v, idx) => {
    const vid = v.version_id || String(idx);
    const label = idx === 0 ? "Newest version" : `Version ${list.length - idx}`;
    const subParts = [label];
    if (v.computer_name) subParts.push(`Saved from: ${v.computer_name}`);
    if (v.size_label) subParts.push(v.size_label);
    if (v.deletes_on_label) subParts.push(v.deletes_on_label);
    const radio = domEl("input", {
      type: "radio",
      name: radioName,
      value: vid,
    });
    radio.checked = vid === activeId;
    radio.onchange = () => {
      if (radio.checked && typeof onChange === "function") onChange(vid, v, idx);
    };
    return domEl(
      "label",
      { class: "saved-version-option" },
      domEl(
        "span",
        { class: "saved-version-option-left" },
        radio,
        domEl(
          "span",
          { class: "saved-version-meta" },
          domEl("strong", { text: v.exact_saved_at || v.when_label || v.saved_at || "Unknown date" }),
          domEl("span", { class: "muted", text: subParts.join(" · ") }),
        ),
      ),
      v.replaced_next
        ? domEl("span", { class: "pill pill-warn saved-replaced-next", text: v.replaced_label || "Replaced next" })
        : null,
    );
  });
  return domEl(
    "fieldset",
    { class: "saved-version-fieldset" },
    domEl("legend", { text: legendText }),
    ...options,
  );
}

async function loadSavedItems(queryOverride) {
  if (!SAVED_BACKUP_UI_ENABLED) return;
  const seq = ++savedLoadSeq;
  const searchEl = $("#saved-search");
  const query = typeof queryOverride === "string" ? queryOverride : (searchEl ? searchEl.value.trim() : "");
  try {
    const res = await call("ListSaved", query);
    if (seq !== savedLoadSeq) return;
    const items = (res && Array.isArray(res.items)) ? res.items : [];
    const fallbackLib = items.filter((it) => it.storage_kind === "library").length;
    const fallbackLoc = items.length - fallbackLib;
    savedState = {
      items,
      total: (res && typeof res.total === "number") ? res.total : items.length,
      local_count: (res && typeof res.local_count === "number") ? res.local_count : fallbackLoc,
      library_count: (res && typeof res.library_count === "number") ? res.library_count : fallbackLib,
      query: (res && res.query) || query,
      search_note: (res && res.search_note) || "",
      privacy_note: (res && res.privacy_note) || "",
      retention_line: (res && res.retention_line) || "",
      retention_how_it_works: (res && res.retention_how_it_works) || "",
      error: (res && res.error) || "",
    };
  } catch (err) {
    if (seq !== savedLoadSeq) return;
    savedState = {
      items: [],
      total: 0,
      local_count: 0,
      library_count: 0,
      query,
      search_note: "",
      privacy_note: "",
      retention_line: "",
      retention_how_it_works: "",
      error: safeErrorText(err && err.message ? err.message : err) || "Could not load your saved items.",
    };
  }
  renderSavedView();
}

function renderSavedView() {
  const badge = $("#nav-saved-badge");
  if (badge) {
    badge.textContent = String(savedState.total || 0);
    badge.hidden = !savedState.total;
  }
  const allCountEl = $("#saved-count-all");
  if (allCountEl) allCountEl.textContent = String(savedState.total || 0);
  const localCountEl = $("#saved-count-local");
  if (localCountEl) localCountEl.textContent = String(savedState.local_count || 0);
  const libCountEl = $("#saved-count-library");
  if (libCountEl) libCountEl.textContent = String(savedState.library_count || 0);

  const visibleItems = savedItemsForScope(savedState.items, savedScope, savedTypeFilter);
  const meta = $("#saved-meta");
  const filtered = Boolean(savedState.query || (savedScope !== "all" && savedScope !== "local") || savedTypeFilter !== "all");
  const hideChrome = savedState.total === 0 && !filtered;
  const scopeBarEl = document.querySelector("#view-saved .saved-scope-bar");
  const toolbarEl = document.querySelector("#view-saved .saved-toolbar");
  const listHeadEl = document.querySelector("#view-saved .saved-list-head");
  if (scopeBarEl) scopeBarEl.hidden = hideChrome;
  if (toolbarEl) toolbarEl.hidden = hideChrome;
  if (listHeadEl) listHeadEl.hidden = hideChrome;
  if (meta) {
    if (filtered) {
      meta.textContent = `${plural(visibleItems.length, "match", "matches")} of ${savedState.total}`;
    } else if (savedState.total > 0) {
      meta.textContent = plural(savedState.total, "saved copy", "saved copies");
    } else {
      meta.textContent = "Nothing saved yet";
    }
  }
  const countCap = $("#saved-list-count");
  if (countCap) {
    countCap.textContent = plural(visibleItems.length, "item", "items");
  }
  const noteEl = $("#saved-privacy-note");
  if (noteEl && savedState.privacy_note) {
    noteEl.textContent = savedState.privacy_note;
  }
  const searchNoteEl = $("#saved-search-note");
  if (searchNoteEl && savedState.search_note) {
    searchNoteEl.textContent = savedState.search_note;
  }
  const searchInputEl = $("#saved-search");
  if (searchInputEl && savedState.search_note) {
    searchInputEl.title = savedState.search_note;
  }
  const retLineEl = $("#saved-retention-line");
  if (retLineEl && savedState.retention_line) {
    retLineEl.textContent = savedState.retention_line;
  }
  const retDetailsEl = $("#saved-retention-details");
  if (retDetailsEl && savedState.retention_how_it_works) {
    retDetailsEl.textContent = savedState.retention_how_it_works;
  }
  const offlineBanner = $("#saved-offline-banner");
  const offlineMsgEl = $("#saved-offline-msg");
  const offlineItem = (Array.isArray(savedState.items) ? savedState.items : []).find(
    (it) => it && (it.offline || (it.retention && it.retention.offline)),
  );
  const isOffline = Boolean(
    savedState.offline
    || (typeof navigator !== "undefined" && navigator.onLine === false)
    || offlineItem,
  );
  if (offlineBanner && offlineMsgEl) {
    if (isOffline) {
      const checkedNote = offlineItem && offlineItem.retention && offlineItem.retention.last_checked_label
        ? ` ${offlineItem.retention.last_checked_label}.`
        : "";
      offlineMsgEl.textContent = `Offline. Copies on this computer are still available.${checkedNote}`;
      offlineBanner.hidden = false;
    } else {
      offlineMsgEl.textContent = "";
      offlineBanner.hidden = true;
    }
  }
  const errEl = $("#saved-error");
  if (errEl) {
    if (savedState.error) {
      const retryBtn = domEl("button", { class: "btn btn-sm", type: "button", text: "Try again" });
      retryBtn.onclick = () => {
        announceSavedStatus("Checking saved copies…");
        loadSavedItems();
      };
      setChildren(errEl, domEl("span", { text: savedState.error }), retryBtn);
      errEl.hidden = false;
    } else {
      setChildren(errEl);
      errEl.hidden = true;
    }
  }
  const listEl = $("#saved-list");
  if (!listEl) return;

  if (!visibleItems.length) {
    if (savedState.error) {
      const retryBtn = domEl("button", { class: "btn btn-sm btn-primary", type: "button", text: "Try again" });
      retryBtn.onclick = () => {
        announceSavedStatus("Checking saved copies…");
        loadSavedItems();
      };
      setChildren(
        listEl,
        domEl(
          "div",
          { class: "saved-empty" },
          domEl("h3", { text: "Could not load saved copies" }),
          domEl("p", { class: "muted", text: savedState.error }),
          domEl("div", { class: "saved-empty-actions" }, retryBtn),
        ),
      );
      return;
    }
    if (filtered) {
      let emptyMsg = "Try a different search or filter.";
      if (savedState.query) {
        emptyMsg = `No saved copies match "${savedState.query}".`;
      } else if (savedTypeFilter !== "all") {
        emptyMsg = `No saved ${savedTypeFilter === "cell" ? "cells" : "chats"} in this view.`;
      } else if (savedScope === "library") {
        emptyMsg = "No saved copies on this computer yet.";
      } else if (savedScope === "local") {
        emptyMsg = "No saved copies on this computer yet.";
      }
      const resetBtn = domEl("button", { class: "btn btn-sm", type: "button", text: "Clear filters" });
      resetBtn.onclick = () => {
        if ($("#saved-search")) $("#saved-search").value = "";
        savedScope = "local";
        savedTypeFilter = "all";
        setSavedTypeFilter("all");
        setSavedScope("local");
        loadSavedItems("");
      };
      setChildren(
        listEl,
        domEl(
          "div",
          { class: "saved-empty" },
          domEl("h3", { text: "No matches" }),
          domEl("p", { class: "muted", text: emptyMsg }),
          domEl("div", { class: "saved-empty-actions" }, resetBtn),
        ),
      );
      return;
    }
    const viewChatsBtn = domEl("button", { class: "btn btn-sm btn-primary", type: "button", text: "View chats" });
    viewChatsBtn.onclick = () => switchView(layout4Enabled() ? "chat" : "home");
    const fromFileBtn = domEl("button", { class: "btn btn-sm btn-ghost", type: "button", text: "Bring back from file" });
    fromFileBtn.onclick = () => {
      if ($("#saved-from-file")) $("#saved-from-file").click();
    };
    const emptyIcon = savedItemIconEl(false);
    emptyIcon.setAttribute("class", "saved-empty-icon");
    setChildren(
      listEl,
      domEl(
        "div",
        { class: "saved-empty" },
        emptyIcon,
        domEl("h3", { text: "No saved chats yet" }),
        domEl("p", { class: "muted", text: "No saved copies on this computer yet. Choose Save beside a chat or cell to save one here." }),
        domEl("div", { class: "saved-empty-actions" }, viewChatsBtn, fromFileBtn),
      ),
    );
    return;
  }

  // Detect duplicate titles so we explicitly distinguish them by app, computer, and exact date.
  const nameCounts = {};
  for (const item of visibleItems) {
    const key = String(item.name || "").trim().toLowerCase();
    nameCounts[key] = (nameCounts[key] || 0) + 1;
  }

  const rows = visibleItems.map((item) => {
    const ret = item.retention || {};
    const isCell = item.kind === "cell";
    const nameKey = String(item.name || "").trim().toLowerCase();
    const progComputer = [item.program || "—", item.computer_name || "This computer"].join(" · ");
    const snippetText = String(item.match_snippet || "").trim();
    const deletesPillText = (ret.expiring_soon && ret.deletes_on_label)
      ? ret.deletes_on_label.replace(/\s+unless used$/i, "")
      : "";

    const nameCol = domEl(
      "div",
      { class: "saved-v2-name-col" },
      savedItemIconEl(isCell),
      domEl(
        "div",
        { class: "saved-v2-name-body" },
        domEl(
          "div",
          { class: "saved-name-main" },
          domEl("span", { class: "saved-item-name", text: item.name, title: item.name }),
          item.has_conflict ? domEl("span", { class: "pill saved-conflict-pill", text: "Saved on 2 computers", title: item.conflict_message || "" }) : null,
          deletesPillText ? domEl("span", { class: "pill pill-warn saved-expiry-pill", text: deletesPillText, title: ret.deletes_on_label || deletesPillText }) : null,
        ),
        domEl("div", { class: "saved-v2-meta-sub", text: progComputer, title: progComputer }),
        snippetText ? domEl("div", { class: "saved-match-snippet", text: snippetText, title: snippetText }) : null,
      ),
    );

    const whenCol = domEl(
      "div",
      { class: "saved-v2-meta-col", title: item.exact_saved_at || item.saved_at || "Last saved" },
      domEl("span", { text: item.when_label || item.saved_at || "—" }),
      domEl("span", { class: "saved-v2-size-col", text: item.size_label || "—" }),
    );

    const viewBtn = domEl("button", {
      class: "btn btn-sm",
      type: "button",
      text: "View",
      ariaLabel: `View ${item.name}`,
    });
    viewBtn.onclick = () => openSavedItemModal(item.id);

    return domEl(
      "div",
      {
        class: `saved-v2-item${isCell ? " is-cell" : ""}`,
        role: "listitem",
        dataset: { savedId: item.id, storageKind: item.storage_kind || "local" },
      },
      nameCol,
      whenCol,
      domEl("div", { class: "saved-v2-actions" }, viewBtn),
    );
  });

  setChildren(listEl, domEl("div", { class: "saved-v2-list", role: "list" }, ...rows));
}

function renderSavedOpenRetention(it, preferredVersionId = "") {
  const box = $("#saved-open-retention");
  if (!box) return;
  const ret = (it && it.retention) || {};
  const rawVersions = (it && Array.isArray(it.versions)) ? it.versions : [];
  const verSummary = ret.version_summary || (it && it.version_count > 0 && it.max_versions > 0 ? `${it.version_count} of ${it.max_versions} versions` : "");
  const pills = [];
  if (verSummary) {
    pills.push(domEl("span", { class: "pill pill-dim saved-version-pill", text: verSummary }));
  }
  if (ret.deletes_on_label) {
    pills.push(domEl("span", {
      class: `pill ${ret.expiring_soon ? "pill-warn" : "pill-dim"} saved-expiry-pill`,
      text: ret.deletes_on_label,
    }));
  }
  if (ret.last_copy_label) {
    pills.push(domEl("span", { class: "pill pill-warn saved-last-copy-pill", text: ret.last_copy_label }));
  }

  const children = [];
  if (pills.length) {
    children.push(domEl("div", { class: "saved-retention-pills" }, ...pills));
  }
  if (ret.last_copy_label) {
    children.push(domEl("div", { class: "saved-v2-note is-warn", text: "Last saved copy on this computer." }));
  }
  if (ret.capacity_warning) {
    children.push(domEl("div", { class: "saved-capacity-cue", text: ret.capacity_warning }));
  }
  if (ret.offline && ret.last_checked_label) {
    children.push(domEl("div", { class: "saved-offline-cue", text: ret.last_checked_label }));
  }

  let versions = rawVersions;
  if (!versions.length && !(ret.oldest_version_note && ret.oldest_version_label) && it && (it.exact_saved_at || it.when_label || it.saved_at)) {
    versions = [{
      version_id: it.default_version_id || "0",
      saved_at: it.saved_at || "",
      when_label: it.when_label || "",
      exact_saved_at: it.exact_saved_at || "",
      computer_name: it.computer_name || "",
      size_label: it.size_label || "",
      deletes_on_label: ret.deletes_on_label || "",
      replaced_next: !!ret.evicts_on_next_backup,
      replaced_label: ret.evicts_on_next_backup ? "Replaced next" : "",
    }];
  }

  if (versions.length > 0) {
    // Override 2: newest version (index 0) selected by default unless returning to a chosen version.
    const defaultVid = it.default_version_id || versions[0].version_id || "0";
    savedOpenSelectedVersionId = (preferredVersionId && versions.some((v, idx) => (v.version_id || String(idx)) === preferredVersionId))
      ? preferredVersionId
      : defaultVid;
    const fs = buildSavedVersionFieldset(
      versions,
      "saved-open-ver",
      savedOpenSelectedVersionId,
      (vid) => { savedOpenSelectedVersionId = vid; },
      { versionSummary: verSummary },
    );
    if (fs) children.push(fs);
  } else if (ret.oldest_version_note && ret.oldest_version_label) {
    children.push(
      domEl(
        "div",
        { class: "saved-versions-list" },
        domEl(
          "div",
          { class: "saved-version-row" },
          domEl(
            "div",
            { class: "saved-version-meta" },
            domEl("strong", { text: `Oldest version · ${ret.oldest_version_label}` }),
            domEl("span", { class: "muted", text: "Will be replaced when a new version is saved" }),
          ),
          domEl("span", { class: "pill pill-warn saved-replaced-next", text: ret.oldest_version_note }),
        ),
      ),
    );
  }

  if (!children.length) {
    box.hidden = true;
    setChildren(box);
    return;
  }
  box.hidden = false;
  setChildren(box, ...children);
}

async function openSavedItemModal(id, preferredVersionId = "") {
  const modal = $("#modal-saved-open");
  if (!modal) return;
  rememberModalTrigger();
  savedOpenTarget = null;
  savedOpenSelectedVersionId = "";
  if ($("#saved-open-tag")) $("#saved-open-tag").textContent = "On this computer";
  $("#saved-open-title").textContent = "Saved copy";
  $("#saved-open-meta").textContent = "Loading…";
  if ($("#saved-open-hosts")) {
    $("#saved-open-hosts").hidden = true;
    setChildren($("#saved-open-hosts"));
  }
  if ($("#saved-open-version-warn")) {
    $("#saved-open-version-warn").textContent = "";
    $("#saved-open-version-warn").hidden = true;
  }
  $("#saved-open-note").hidden = true;
  if ($("#saved-open-retention")) {
    $("#saved-open-retention").hidden = true;
    setChildren($("#saved-open-retention"));
  }
  if ($("#saved-open-delete")) $("#saved-open-delete").hidden = true;
  if ($("#saved-open-rename")) $("#saved-open-rename").hidden = true;
  setChildren($("#saved-open-turns"));
  const openBB = $("#saved-open-bring-back");
  if (openBB) {
    openBB.textContent = "Bring back";
    openBB.disabled = true;
  }
  modal.hidden = false;
  const openDialogEl = modal.querySelector(".modal");
  if (openDialogEl) openDialogEl.scrollTop = 0;
  if ($("#saved-open-status")) $("#saved-open-status").textContent = "Loading saved copy…";
  const openTitleEl = $("#saved-open-title");
  if (openTitleEl && typeof openTitleEl.focus === "function") {
    try { openTitleEl.focus({ preventScroll: true }); } catch (_) { openTitleEl.focus(); }
  } else if ($("#saved-open-done")) {
    $("#saved-open-done").focus();
  }

  try {
    const res = await call("OpenSavedItem", id);
    if (!res || !res.ok || !res.item) {
      $("#saved-open-meta").textContent = (res && res.error) || "Could not open this saved copy.";
      if ($("#saved-open-status")) $("#saved-open-status").textContent = $("#saved-open-meta").textContent;
      return;
    }
    const it = res.item;
    const ret = it.retention || {};
    savedOpenTarget = it;
    const storageLbl = it.storage_label || ret.storage_label || "On this computer";
    if ($("#saved-open-tag")) $("#saved-open-tag").textContent = storageLbl;
    $("#saved-open-title").textContent = it.name;
    const exactWhen = it.exact_saved_at || it.when_label || it.saved_at || "Unknown date";
    $("#saved-open-meta").textContent = `${it.kind_label} · ${it.program} · Last saved ${exactWhen} · ${it.size_label}`;
    renderSavedHostPills($("#saved-open-hosts"), it, null);
    const verWarnEl = $("#saved-open-version-warn");
    if (verWarnEl && res.version_warning) {
      verWarnEl.textContent = res.version_warning;
      verWarnEl.hidden = false;
    }
    renderSavedOpenRetention(it, preferredVersionId);
    if ($("#saved-open-delete")) $("#saved-open-delete").hidden = false;
    if ($("#saved-open-rename")) $("#saved-open-rename").hidden = false;
    if (openBB) {
      openBB.textContent = ret.preserve_action || (it.storage_kind === "library" ? "Restore a local copy" : "Bring back");
      openBB.disabled = res.can_bring_back === false;
    }
    if (res.preview_note) {
      $("#saved-open-note").textContent = res.preview_note;
      $("#saved-open-note").hidden = false;
    }
    const turns = Array.isArray(res.preview_turns) ? res.preview_turns : [];
    if (turns.length) {
      setChildren(
        $("#saved-open-turns"),
        turns.map((t) =>
          domEl(
            "div",
            { class: "saved-turn" },
            domEl("div", { class: "saved-turn-role", text: t.role || "Message" }),
            domEl("div", { class: "saved-turn-text", text: t.text || "" }),
          ),
        ),
      );
    }
    if ($("#saved-open-status")) $("#saved-open-status").textContent = `Loaded ${it.name}.`;
  } catch (err) {
    $("#saved-open-meta").textContent = safeErrorText(err && err.message ? err.message : err) || "Could not open this saved copy.";
    if ($("#saved-open-status")) $("#saved-open-status").textContent = $("#saved-open-meta").textContent;
  }
}

function closeSavedOpenModal() {
  const modal = $("#modal-saved-open");
  if (!modal || modal.hidden) return;
  modal.hidden = true;
  savedOpenTarget = null;
  restoreModalFocus();
}

function openSavedRenameModal(item, onCancel = null) {
  const modal = $("#modal-saved-rename");
  if (!modal || !item) return;
  rememberModalTrigger();
  savedRenameTarget = item;
  savedRenameOnCancel = typeof onCancel === "function" ? onCancel : null;
  $("#saved-rename-sub").textContent = `Current name: ${item.name}`;
  const inp = $("#saved-rename-input");
  inp.value = item.name || "";
  $("#saved-rename-err").hidden = true;
  $("#saved-rename-submit").disabled = false;
  modal.hidden = false;
  inp.focus();
  inp.select();
}

function closeSavedRenameModal(runCancel = true) {
  const modal = $("#modal-saved-rename");
  if (!modal || modal.hidden) return;
  const cancelFn = savedRenameOnCancel;
  modal.hidden = true;
  savedRenameTarget = null;
  savedRenameOnCancel = null;
  if (runCancel && cancelFn) {
    cancelFn();
    return;
  }
  restoreModalFocus();
}

async function submitSavedRename() {
  if (!savedRenameTarget) return;
  const newName = $("#saved-rename-input").value.trim();
  const errEl = $("#saved-rename-err");
  if (!newName) {
    errEl.textContent = "Please enter a short name for this saved copy.";
    errEl.hidden = false;
    $("#saved-rename-input").focus();
    return;
  }
  errEl.hidden = true;
  $("#saved-rename-submit").disabled = true;
  try {
    const res = await call("RenameSavedItem", savedRenameTarget.id, newName);
    if (!res || !res.ok) {
      errEl.textContent = (res && res.error) || "Could not rename this saved copy.";
      errEl.hidden = false;
      $("#saved-rename-submit").disabled = false;
      return;
    }
    closeSavedRenameModal(false);
    showToast({ ok: true, summary: res.summary || "Renamed saved copy" }, false);
    await loadSavedItems();
  } catch (err) {
    errEl.textContent = safeErrorText(err && err.message ? err.message : err) || "Could not rename this saved copy.";
    errEl.hidden = false;
    $("#saved-rename-submit").disabled = false;
  }
}

let savedBringBackLimitations = {
  "Codex": "Your conversation comes back. Permissions you had given start fresh.",
  "OpenCode": "Opens as a new OpenCode chat with your earlier messages.",
  "Grok": "Opens as a new Grok chat with your earlier messages.",
  "Antigravity": "Antigravity can't take over old chats. A new chat starts and gets your earlier messages to read.",
};

function updateSavedBringBackProgramUI(program) {
  const prog = program || "the program";
  const labelEl = $("#saved-bb-program-label");
  if (labelEl) labelEl.textContent = `Open plainly in ${prog}`;
  const noteEl = $("#saved-bb-limitation");
  if (noteEl) {
    const note = savedBringBackLimitations[prog] || "";
    noteEl.textContent = note;
    noteEl.hidden = !note;
  }
}

let savedBringBackFolderState = { missing: false, originalFolder: "", notice: "", actions: [], choice: "", alternateFolder: "" };
let savedBringBackCanRestore = true;

function renderSavedBringBackFolderUI() {
  const box = $("#saved-bb-folder-box");
  if (!box) return;
  box.hidden = !savedBringBackFolderState.missing;
  const msgEl = $("#saved-bb-folder-msg");
  if (msgEl) msgEl.textContent = savedBringBackFolderState.notice || "";
  const createBtn = $("#saved-bb-folder-create");
  const pickBtn = $("#saved-bb-folder-pick");
  const altWrap = $("#saved-bb-alt-folder-wrap");
  const altInput = $("#saved-bb-alt-folder");
  const noteEl = $("#saved-bb-folder-choice-note");
  const ch = savedBringBackFolderState.choice;
  const actions = Array.isArray(savedBringBackFolderState.actions) ? savedBringBackFolderState.actions : [];
  const canCreate = actions.length === 0 || actions.includes("Create folder");
  if (createBtn) {
    createBtn.hidden = !canCreate;
    createBtn.classList.toggle("btn-primary", ch === "create");
    createBtn.setAttribute("aria-pressed", ch === "create" ? "true" : "false");
  }
  if (pickBtn) {
    pickBtn.classList.toggle("btn-primary", ch === "pick_other");
    pickBtn.setAttribute("aria-pressed", ch === "pick_other" ? "true" : "false");
  }
  if (altWrap) altWrap.hidden = ch !== "pick_other";
  if (altInput && document.activeElement !== altInput) {
    altInput.value = savedBringBackFolderState.alternateFolder || "";
  }
  if (noteEl) {
    if (ch === "create" && savedBringBackFolderState.originalFolder) {
      noteEl.textContent = `Will create "${savedBringBackFolderState.originalFolder}" when you click Bring back.`;
      noteEl.hidden = false;
    } else if (ch === "pick_other") {
      noteEl.textContent = savedBringBackFolderState.alternateFolder
        ? `Will bring back into "${savedBringBackFolderState.alternateFolder}".`
        : "Pick or enter an existing folder above, then click Bring back.";
      noteEl.hidden = false;
    } else {
      noteEl.textContent = "";
      noteEl.hidden = true;
    }
  }
}

async function pickSavedBringBackFolder() {
  savedBringBackFolderState.choice = "pick_other";
  if ($("#saved-bb-err")) $("#saved-bb-err").hidden = true;
  renderSavedBringBackFolderUI();
  try {
    const picked = await call("PickRestoreFolder", savedBringBackFolderState.alternateFolder || "");
    if (typeof picked === "string" && picked.trim()) {
      savedBringBackFolderState.alternateFolder = picked.trim();
      renderSavedBringBackFolderUI();
    }
  } catch (_) {
    // Allow manual path entry in #saved-bb-alt-folder when native picker is unavailable.
  }
  if ($("#saved-bb-alt-folder")) $("#saved-bb-alt-folder").focus();
}

function setSavedBringBackStopMode(mode, liveCell, message) {
  savedBringBackStopState = {
    mode: mode || "",
    liveHost: (liveCell && liveCell.live_host) || (mode ? savedBringBackStopState.liveHost : "") || "",
    message: message || "",
  };
  const isStopStep = mode === "confirm" || mode === "unconfirmed";
  const formFields = $("#saved-bb-form-fields");
  const versionsEl = $("#saved-bb-versions");
  const folderBox = $("#saved-bb-folder-box");
  const stopBox = $("#saved-bb-stop-box");
  const stopSub = $("#saved-bb-stop-sub");
  const closeX = $("#saved-bb-close");
  const cancelBtn = $("#saved-bb-cancel");
  const submitBtn = $("#saved-bb-submit");
  const keepBtn = $("#saved-bb-keep-running");
  const stopConfirmBtn = $("#saved-bb-stop-confirm");
  const checkAgainBtn = $("#saved-bb-check-again");
  const detachBtn = $("#saved-bb-detach-unreachable");
  const titleEl = $("#saved-bb-title");
  const tagEl = $("#saved-bb-tag");
  const bodyEl = $("#modal-saved-bring-back .saved-bb-body");

  if (formFields) formFields.hidden = isStopStep;
  if (versionsEl) {
    if (isStopStep) {
      versionsEl.hidden = true;
    } else {
      const hasVersions = Boolean(savedBringBackTarget && Array.isArray(savedBringBackTarget.versions) && savedBringBackTarget.versions.length > 0);
      versionsEl.hidden = !hasVersions;
    }
  }
  if (folderBox) {
    folderBox.hidden = isStopStep || !savedBringBackFolderState.missing;
  }
  if (stopBox) stopBox.hidden = !isStopStep;

  // Override 1: NEVER show both Close/Cancel AND Keep it running together.
  if (closeX) closeX.hidden = isStopStep;
  if (cancelBtn) cancelBtn.hidden = isStopStep;
  if (submitBtn) submitBtn.hidden = isStopStep;
  if (keepBtn) keepBtn.hidden = !isStopStep;

  if (isStopStep) {
    const liveHost = savedBringBackStopState.liveHost || "another computer";
    if (tagEl) tagEl.textContent = "Move cell";
    if (titleEl) {
      titleEl.textContent = mode === "unconfirmed"
        ? `Waiting for ${liveHost}`
        : "Stop the other copy first?";
    }
    if ($("#saved-bb-stop-title")) {
      $("#saved-bb-stop-title").textContent = mode === "unconfirmed"
        ? `We can't confirm the old cell stopped on ${liveHost}.`
        : `${(savedBringBackTarget && savedBringBackTarget.name) || "This cell"} is running on ${liveHost}.`;
    }
    const bodyMsg = message || (
      mode === "unconfirmed"
        ? "No second copy has started."
        : "Only one copy of this cell can run at a time."
    );
    if ($("#saved-bb-stop-msg")) {
      $("#saved-bb-stop-msg").textContent = bodyMsg;
    }
    if (stopSub) {
      if (mode === "unconfirmed") {
        const sub = `Reconnect ${liveHost} and check again.`;
        stopSub.textContent = sub;
        stopSub.hidden = /check again/i.test(bodyMsg);
      } else {
        const sub = `Stopping it interrupts its work. The old chat stays on ${liveHost}.`;
        stopSub.textContent = sub;
        stopSub.hidden = /stopping it interrupts/i.test(bodyMsg);
      }
    }
    if (stopConfirmBtn) {
      stopConfirmBtn.hidden = mode !== "confirm";
      stopConfirmBtn.textContent = `Stop on ${liveHost} and continue`;
      stopConfirmBtn.disabled = false;
    }
    if (checkAgainBtn) {
      checkAgainBtn.hidden = mode !== "unconfirmed";
      checkAgainBtn.disabled = false;
    }
    if (detachBtn) {
      detachBtn.hidden = mode !== "unconfirmed";
      detachBtn.disabled = false;
    }
    if (bodyEl) bodyEl.scrollTop = 0;
    // Decisions.txt: Default to keeping it running.
    if (keepBtn && typeof keepBtn.focus === "function") keepBtn.focus();
  } else {
    if (tagEl) {
      tagEl.textContent = (savedBringBackTarget && savedBringBackTarget.storage_label) || "On this computer";
    }
    if (titleEl) titleEl.textContent = "Bring back saved copy";
    if (stopSub) stopSub.hidden = false;
    if (stopConfirmBtn) stopConfirmBtn.hidden = true;
    if (checkAgainBtn) checkAgainBtn.hidden = true;
    if (detachBtn) detachBtn.hidden = true;
  }
}

function renderSavedBringBackVersions(item, preferredVersionId) {
  const wrap = $("#saved-bb-versions");
  if (!wrap) return;
  const versions = (item && Array.isArray(item.versions)) ? item.versions : [];
  if (!versions.length) {
    savedBringBackSelectedVersionId = "";
    wrap.hidden = true;
    setChildren(wrap);
    return;
  }
  // Override 2: newest version (index 0) selected by default unless user explicitly chose another.
  savedBringBackSelectedVersionId = preferredVersionId || item.default_version_id || versions[0].version_id || "0";
  const fs = buildSavedVersionFieldset(versions, "saved-bb-ver", savedBringBackSelectedVersionId, (vid) => {
    savedBringBackSelectedVersionId = vid;
  });
  wrap.hidden = !fs;
  setChildren(wrap, fs);
}

async function openSavedBringBackModal(item, preferredVersionId = "") {
  const modal = $("#modal-saved-bring-back");
  if (!modal || !item) return;
  rememberModalTrigger();
  savedBringBackTarget = item;
  savedBringBackCanRestore = true;
  savedBringBackFolderState = { missing: false, originalFolder: "", notice: "", actions: [], choice: "", alternateFolder: "" };
  setSavedBringBackStopMode("", null, "");
  const exactWhen = item.exact_saved_at || item.when_label || item.saved_at || "";
  const whenPhrase = /^Last saved\b/i.test(String(exactWhen)) ? exactWhen : `Last saved ${exactWhen}`;
  $("#saved-bb-sub").textContent = `${item.name} · ${item.program} · ${whenPhrase}`;
  renderSavedHostPills($("#saved-bb-hosts"), item, null);
  renderSavedBringBackVersions(item, preferredVersionId);
  if ($("#saved-bb-version-warn")) {
    $("#saved-bb-version-warn").textContent = "";
    $("#saved-bb-version-warn").hidden = true;
  }
  if ($("#saved-bb-preflight-box")) {
    $("#saved-bb-preflight-box").hidden = true;
  }
  if ($("#saved-bb-recovery-box")) {
    $("#saved-bb-recovery-box").hidden = true;
  }
  renderSavedBringBackFolderUI();
  const sel = $("#saved-bb-program");
  if (sel) sel.value = item.program || "Claude Code";
  updateSavedBringBackProgramUI((sel && sel.value) || item.program || "Claude Code");
  $("#saved-bb-mode-cell").checked = item.kind === "cell";
  $("#saved-bb-mode-program").checked = item.kind !== "cell";
  $("#saved-bb-err").hidden = true;
  if ($("#saved-bb-status")) {
    $("#saved-bb-status").textContent = "";
    $("#saved-bb-status").hidden = true;
  }
  $("#saved-bb-submit").disabled = false;
  modal.hidden = false;
  const dialogEl = modal.querySelector(".modal");
  const bodyEl = modal.querySelector(".saved-bb-body");
  if (dialogEl) dialogEl.scrollTop = 0;
  if (bodyEl) bodyEl.scrollTop = 0;
  const topFocusTarget = modal.querySelector("#saved-bb-versions input[type='radio']:checked")
    || $("#saved-bb-program")
    || $("#saved-bb-title");
  if (topFocusTarget && typeof topFocusTarget.focus === "function") {
    try { topFocusTarget.focus({ preventScroll: true }); } catch (_) { topFocusTarget.focus(); }
  }
  if (dialogEl || bodyEl) {
    if (dialogEl) dialogEl.scrollTop = 0;
    if (bodyEl) bodyEl.scrollTop = 0;
    requestAnimationFrame(() => {
      if (dialogEl) dialogEl.scrollTop = 0;
      if (bodyEl) bodyEl.scrollTop = 0;
    });
  }

  try {
    const dlg = await call("GetRestoreDialog", item.id);
    if (dlg && dlg.ok && savedBringBackTarget && savedBringBackTarget.id === item.id) {
      if (dlg.item) {
        savedBringBackTarget = dlg.item;
        renderSavedBringBackVersions(dlg.item, preferredVersionId || dlg.selected_version_id || "");
        const checkedVer = modal.querySelector("#saved-bb-versions input[type='radio']:checked");
        if (checkedVer && typeof checkedVer.focus === "function") {
          try { checkedVer.focus({ preventScroll: true }); } catch (_) { checkedVer.focus(); }
        }
        if (dialogEl) dialogEl.scrollTop = 0;
        if (bodyEl) bodyEl.scrollTop = 0;
      }
      renderSavedHostPills($("#saved-bb-hosts"), dlg.item || item, dlg.live_cell || null);
      if (Array.isArray(dlg.programs)) {
        const nextNotes = {};
        for (const p of dlg.programs) {
          if (p && p.program && p.limitation_note) nextNotes[p.program] = p.limitation_note;
        }
        savedBringBackLimitations = nextNotes;
      }
      if (sel && dlg.default_program) sel.value = dlg.default_program;
      updateSavedBringBackProgramUI((sel && sel.value) || dlg.default_program || item.program);
      const verWarnEl = $("#saved-bb-version-warn");
      if (verWarnEl && dlg.version_warning) {
        verWarnEl.textContent = dlg.version_warning;
        verWarnEl.hidden = false;
      }
      if (dlg.preflight && !dlg.preflight.ok) {
        const pfMsg = dlg.preflight.ownership_error || dlg.preflight.program_error || dlg.preflight.space_error || "";
        if (pfMsg && $("#saved-bb-preflight-box")) {
          $("#saved-bb-preflight-msg").textContent = pfMsg;
          $("#saved-bb-preflight-box").hidden = false;
          if ($("#saved-bb-recheck")) $("#saved-bb-recheck").hidden = Boolean(dlg.preflight.program_ok);
        }
      }
      if (dlg.can_restore === false) {
        savedBringBackCanRestore = false;
        $("#saved-bb-submit").disabled = true;
      }
      if (dlg.folder_missing) {
        savedBringBackFolderState = {
          missing: true,
          originalFolder: dlg.original_folder || "",
          notice: dlg.folder_notice || "",
          actions: Array.isArray(dlg.folder_actions) ? dlg.folder_actions : [],
          choice: "",
          alternateFolder: "",
        };
        renderSavedBringBackFolderUI();
      }
    }
  } catch (_) {
    // Keep built-in program list and limitation notes if backend dialog lookup is unavailable.
  }
}

function closeSavedBringBackModal() {
  const modal = $("#modal-saved-bring-back");
  if (!modal || modal.hidden) return;
  modal.hidden = true;
  savedBringBackTarget = null;
  savedBringBackSelectedVersionId = "";
  savedBringBackCanRestore = true;
  savedBringBackFolderState = { missing: false, originalFolder: "", notice: "", actions: [], choice: "", alternateFolder: "" };
  setSavedBringBackStopMode("", null, "");
  restoreModalFocus();
}

async function recheckSavedBringBackLiveHost() {
  if (!savedBringBackTarget) return;
  const btn = $("#saved-bb-check-again");
  const statusEl = $("#saved-bb-status");
  if (btn) btn.disabled = true;
  if (statusEl) {
    statusEl.textContent = "Checking live status…";
    statusEl.hidden = false;
  }
  try {
    const live = await call("CheckLiveCellStatus", savedBringBackTarget.id);
    if (statusEl) {
      statusEl.textContent = "";
      statusEl.hidden = true;
    }
    renderSavedHostPills($("#saved-bb-hosts"), savedBringBackTarget, live);
    if (live && !live.running) {
      setSavedBringBackStopMode("", null, "");
      await submitSavedBringBack(false);
      return;
    }
    if (live && live.running && live.reachable) {
      setSavedBringBackStopMode("confirm", live, `${savedBringBackTarget.name} is running on ${live.live_host || "another computer"}. Only one copy of this cell can run at a time.`);
      return;
    }
    setSavedBringBackStopMode("unconfirmed", live, `We still can't reach ${(live && live.live_host) || "the other computer"}. No second copy has started.`);
  } catch (err) {
    setSavedBringBackStopMode("unconfirmed", null, safeErrorText(err && err.message ? err.message : err) || "Could not check live status yet. No second copy has started.");
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function submitSavedBringBack(stopConfirmed = false, detachUnreachable = false) {
  if (!savedBringBackTarget || !savedBringBackCanRestore) return;
  const mode = $("#saved-bb-mode-program").checked ? "program" : "cell";
  const sel = $("#saved-bb-program");
  const targetProgram = (sel && sel.value) || savedBringBackTarget.program || "";
  const errEl = $("#saved-bb-err");
  const statusEl = $("#saved-bb-status");
  errEl.hidden = true;
  if (statusEl) {
    statusEl.textContent = stopConfirmed
      ? `Stopping on ${savedBringBackStopState.liveHost || "the other computer"} and bringing back…`
      : "Bringing back saved copy…";
    statusEl.hidden = false;
  }
  if ($("#saved-bb-recovery-box")) $("#saved-bb-recovery-box").hidden = true;
  $("#saved-bb-submit").disabled = true;
  if ($("#saved-bb-stop-confirm")) $("#saved-bb-stop-confirm").disabled = true;
  if ($("#saved-bb-detach-unreachable")) $("#saved-bb-detach-unreachable").disabled = true;
  const req = {
    id: savedBringBackTarget.id,
    mode,
    target_program: targetProgram,
    version_id: savedBringBackSelectedVersionId || "",
    stop_confirmed: Boolean(stopConfirmed),
    detach_unreachable: Boolean(detachUnreachable),
    confirmed: true,
  };
  if (savedBringBackFolderState.missing) {
    req.folder_choice = savedBringBackFolderState.choice || "";
    if (savedBringBackFolderState.choice === "pick_other") {
      const altEl = $("#saved-bb-alt-folder");
      req.alternate_folder = (altEl ? altEl.value.trim() : "") || savedBringBackFolderState.alternateFolder || "";
    }
  }
  try {
    const res = await call("BringBackSavedItem", req);
    if (statusEl) {
      statusEl.textContent = "";
      statusEl.hidden = true;
    }
    if (!res || !res.ok) {
      if (res && res.cancelled) {
        closeSavedBringBackModal();
        showToast({ ok: true, status: "ok", summary: res.summary || "Bring back cancelled. Nothing was changed." }, false);
        return;
      }
      if (res && res.needs_stop_confirm) {
        renderSavedHostPills($("#saved-bb-hosts"), savedBringBackTarget, res.live_cell || null);
        setSavedBringBackStopMode("confirm", res.live_cell || null, res.error || "");
        return;
      }
      if (res && res.stop_unconfirmed) {
        renderSavedHostPills($("#saved-bb-hosts"), savedBringBackTarget, res.live_cell || null);
        setSavedBringBackStopMode("unconfirmed", res.live_cell || null, res.error || "");
        return;
      }
      setSavedBringBackStopMode("", null, "");
      if (res && res.folder_missing) {
        savedBringBackFolderState.missing = true;
        if (res.original_folder) savedBringBackFolderState.originalFolder = res.original_folder;
        if (res.error) savedBringBackFolderState.notice = res.error;
        if (Array.isArray(res.folder_actions)) savedBringBackFolderState.actions = res.folder_actions;
        renderSavedBringBackFolderUI();
        const bodyEl = $("#modal-saved-bring-back .saved-bb-body");
        if (bodyEl) bodyEl.scrollTop = 0;
      }
      if (res && res.version_blocked) {
        savedBringBackCanRestore = false;
        const verWarnEl = $("#saved-bb-version-warn");
        if (verWarnEl && (res.version_warning || res.error)) {
          verWarnEl.textContent = res.version_warning || res.error;
          verWarnEl.hidden = false;
        }
      }
      if (res && (res.program_missing || res.space_insufficient || res.ownership_denied) && $("#saved-bb-preflight-box")) {
        $("#saved-bb-preflight-msg").textContent = res.error || "";
        $("#saved-bb-preflight-box").hidden = false;
        if ($("#saved-bb-recheck")) $("#saved-bb-recheck").hidden = !res.program_missing;
      }
      if (res && res.recovery_offered && $("#saved-bb-recovery-box")) {
        $("#saved-bb-recovery-msg").textContent = res.detail || "You can try again or restore a local copy.";
        $("#saved-bb-recovery-box").hidden = false;
      }
      errEl.textContent = (res && res.error) || "Could not bring back this saved copy.";
      errEl.hidden = false;
      $("#saved-bb-submit").disabled = !savedBringBackCanRestore;
      return;
    }
    closeSavedBringBackModal();
    showToast({ ok: true, status: "ok", summary: res.summary || "Ready to bring back", output: res.detail || "" }, false);
  } catch (err) {
    if (statusEl) {
      statusEl.textContent = "";
      statusEl.hidden = true;
    }
    setSavedBringBackStopMode("", null, "");
    errEl.textContent = safeErrorText(err && err.message ? err.message : err) || "Could not bring back this saved copy.";
    errEl.hidden = false;
    $("#saved-bb-submit").disabled = false;
  }
}

function confirmDeleteSavedItem(item, onCancel = null) {
  if (!item) return;
  openConfirmModal({
    title: "Delete saved copy?",
    body: item.delete_confirm_body || formatSavedDeleteFallback(item),
    confirmLabel: "Delete saved copy",
    confirmClass: "btn-danger",
    onCancel,
    onConfirm: async () => {
      const res = await call("DeleteSavedItem", item.id, true);
      if (!res || !res.ok) {
        showToast({ ok: false, status: "error", summary: (res && res.error) || "Could not delete this saved copy." }, false);
        return;
      }
      showToast({ ok: true, summary: res.summary || "Deleted saved copy" }, false);
      announceSavedStatus("Saved copy deleted. Local chats unchanged.");
      await loadSavedItems();
    },
  });
}

if ($("#saved-from-file")) {
  $("#saved-from-file").onclick = () => {
    openConfirmModal({
      title: "Bring back from file",
      body: "Choose a password-locked saved file on this computer. Only your password opens it — we cannot recover it.",
      confirmLabel: "OK",
      confirmClass: "btn-primary",
      onConfirm: async () => {},
    });
  };
}
if ($("#saved-scope-all")) $("#saved-scope-all").onclick = () => setSavedScope("all");
if ($("#saved-scope-local")) $("#saved-scope-local").onclick = () => setSavedScope("local");
if ($("#saved-scope-library")) $("#saved-scope-library").onclick = () => setSavedScope("library");
if ($("#saved-type-filter")) $("#saved-type-filter").onchange = (e) => setSavedTypeFilter(e.target.value);
if ($("#saved-retention-toggle")) $("#saved-retention-toggle").onclick = toggleSavedRetentionDetails;

// Keyboard ArrowLeft / ArrowRight / Home / End navigation across the Saved scope segmented buttons.
const savedScopeGroup = document.querySelector(".saved-scope-bar .segmented");
if (savedScopeGroup) {
  savedScopeGroup.addEventListener("keydown", (e) => {
    if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) return;
    const btns = Array.from(savedScopeGroup.querySelectorAll("button:not([hidden])"));
    const idx = btns.indexOf(document.activeElement);
    if (idx < 0 || !btns.length) return;
    e.preventDefault();
    let nextIdx = idx;
    if (e.key === "ArrowRight") nextIdx = (idx + 1) % btns.length;
    else if (e.key === "ArrowLeft") nextIdx = (idx + btns.length - 1) % btns.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = btns.length - 1;
    const next = btns[nextIdx];
    next.focus();
    const sc = next.dataset && next.dataset.savedScope;
    if (sc) setSavedScope(sc);
  });
}

// Keyboard ArrowDown / ArrowUp / Home / End navigation across Saved list View buttons.
if ($("#saved-list")) {
  $("#saved-list").addEventListener("keydown", (e) => {
    if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) return;
    const btns = Array.from($("#saved-list").querySelectorAll(".saved-v2-item button"));
    const idx = btns.indexOf(document.activeElement);
    if (idx < 0 || !btns.length) return;
    e.preventDefault();
    let nextIdx = idx;
    if (e.key === "ArrowDown") nextIdx = (idx + 1) % btns.length;
    else if (e.key === "ArrowUp") nextIdx = (idx + btns.length - 1) % btns.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = btns.length - 1;
    btns[nextIdx].focus();
  });
}
if ($("#saved-offline-retry")) {
  $("#saved-offline-retry").onclick = () => {
    announceSavedStatus("Checking saved copies…");
    loadSavedItems();
  };
}
if (typeof window !== "undefined") {
  window.addEventListener("online", () => { if (typeof renderSavedView === "function") renderSavedView(); });
  window.addEventListener("offline", () => { if (typeof renderSavedView === "function") renderSavedView(); });
}

if ($("#saved-search")) {
  $("#saved-search").addEventListener("input", () => loadSavedItems());
  $("#saved-search").addEventListener("keydown", (e) => {
    if (e.key === "Escape" && e.target.value) {
      e.preventDefault();
      e.target.value = "";
      loadSavedItems("");
    }
  });
}
if ($("#saved-open-close")) $("#saved-open-close").onclick = closeSavedOpenModal;
if ($("#saved-open-done")) $("#saved-open-done").onclick = closeSavedOpenModal;
if ($("#saved-open-delete")) {
  $("#saved-open-delete").onclick = () => {
    const it = savedOpenTarget;
    const verId = savedOpenSelectedVersionId;
    closeSavedOpenModal();
    if (it) confirmDeleteSavedItem(it, () => openSavedItemModal(it.id, verId));
  };
}
if ($("#saved-open-rename")) {
  $("#saved-open-rename").onclick = () => {
    const it = savedOpenTarget;
    const verId = savedOpenSelectedVersionId;
    closeSavedOpenModal();
    if (it) openSavedRenameModal(it, () => openSavedItemModal(it.id, verId));
  };
}
if ($("#saved-open-bring-back")) {
  $("#saved-open-bring-back").onclick = () => {
    const it = savedOpenTarget;
    const verId = savedOpenSelectedVersionId;
    closeSavedOpenModal();
    if (it) openSavedBringBackModal(it, verId);
  };
}
if ($("#modal-saved-open")) $("#modal-saved-open").onclick = (e) => { if (e.target === $("#modal-saved-open")) closeSavedOpenModal(); };

if ($("#saved-rename-close")) $("#saved-rename-close").onclick = closeSavedRenameModal;
if ($("#saved-rename-cancel")) $("#saved-rename-cancel").onclick = closeSavedRenameModal;
if ($("#saved-rename-submit")) $("#saved-rename-submit").onclick = submitSavedRename;
if ($("#modal-saved-rename")) $("#modal-saved-rename").onclick = (e) => { if (e.target === $("#modal-saved-rename")) closeSavedRenameModal(); };

if ($("#saved-bb-close")) $("#saved-bb-close").onclick = closeSavedBringBackModal;
if ($("#saved-bb-cancel")) $("#saved-bb-cancel").onclick = closeSavedBringBackModal;
if ($("#saved-bb-keep-running")) $("#saved-bb-keep-running").onclick = closeSavedBringBackModal;
if ($("#saved-bb-submit")) $("#saved-bb-submit").onclick = () => submitSavedBringBack(false);
if ($("#saved-bb-stop-confirm")) $("#saved-bb-stop-confirm").onclick = () => submitSavedBringBack(true);
if ($("#saved-bb-check-again")) $("#saved-bb-check-again").onclick = recheckSavedBringBackLiveHost;
if ($("#saved-bb-detach-unreachable")) $("#saved-bb-detach-unreachable").onclick = () => submitSavedBringBack(true, true);
if ($("#saved-bb-recheck")) {
  $("#saved-bb-recheck").onclick = () => {
    if (savedBringBackTarget) openSavedBringBackModal(savedBringBackTarget, savedBringBackSelectedVersionId);
  };
}
if ($("#saved-bb-folder-create")) {
  $("#saved-bb-folder-create").onclick = () => {
    savedBringBackFolderState.choice = "create";
    if ($("#saved-bb-err")) $("#saved-bb-err").hidden = true;
    renderSavedBringBackFolderUI();
  };
}
if ($("#saved-bb-folder-pick")) $("#saved-bb-folder-pick").onclick = pickSavedBringBackFolder;
if ($("#saved-bb-folder-cancel")) $("#saved-bb-folder-cancel").onclick = closeSavedBringBackModal;
if ($("#saved-bb-alt-folder")) {
  $("#saved-bb-alt-folder").addEventListener("input", (e) => {
    savedBringBackFolderState.alternateFolder = e.target.value.trim();
    renderSavedBringBackFolderUI();
  });
}
if ($("#saved-bb-program")) $("#saved-bb-program").onchange = (e) => { updateSavedBringBackProgramUI(e.target.value); };
if ($("#modal-saved-bring-back")) $("#modal-saved-bring-back").onclick = (e) => { if (e.target === $("#modal-saved-bring-back")) closeSavedBringBackModal(); };


// ---- Marketplace (T9: strictly public & free skills; look, search, preview, install)
let mpBusy = false;
let mpLoaded = false;
let mpData = null;
let mpError = "";
let mpSelectedKey = "";
let mpPreviewBusy = false;
let mpPreviewData = null;
let mpPreviewError = "";
let mpPendingOverwrite = null; // { id, tenant, source, message }
let mpPendingUninstall = null; // { id, title, message }
let mpSearchTimer = null;

function mpItemKey(it) {
  return `${it.source || ""}:${it.tenant || ""}:${it.id || ""}`;
}

async function loadMarketplace(force = false) {
  if (mpBusy && !force) return;
  mpBusy = true;
  mpError = "";
  const query = ($("#mp-search") && $("#mp-search").value) || "";
  const category = ($("#mp-category") && $("#mp-category").value) || "";
  const installedOnly = !!($("#mp-installed-only") && $("#mp-installed-only").checked);
  renderMarketplace();
  try {
    const res = await call("MarketplaceBrowse", query, category, installedOnly);
    mpLoaded = true;
    if (res && res.ok) {
      mpData = res;
      mpError = "";
      syncMarketplaceCategories(res.categories || [], category);
    } else {
      mpError = (res && res.error_message) || "Couldn't load the Marketplace catalog right now.";
    }
  } catch (err) {
    mpError = safeErrorText(err && err.message) || "Couldn't load the Marketplace catalog right now.";
  } finally {
    mpBusy = false;
    renderMarketplace();
  }
}

function syncMarketplaceCategories(categories, current) {
  const sel = $("#mp-category");
  if (!sel) return;
  const opts = [domEl("option", { value: "", text: "All categories" })];
  for (const cat of categories) {
    opts.push(domEl("option", { value: cat, text: cat }));
  }
  setChildren(sel, opts);
  sel.value = current || "";
}

function renderMarketplace() {
  const listEl = $("#mp-list");
  const metaEl = $("#mp-meta");
  const pillEl = $("#mp-installed-pill");
  const statusEl = $("#mp-status");
  if (!listEl) return;

  if (mpData && mpData.privacy_note && $("#mp-privacy-banner")) {
    $("#mp-privacy-banner").textContent = mpData.privacy_note;
  }
  if (pillEl) {
    const n = (mpData && mpData.installed_count) || 0;
    pillEl.textContent = `${n} installed`;
    pillEl.hidden = !mpLoaded;
  }
  if (metaEl) {
    if (mpBusy && !mpLoaded) metaEl.textContent = "Loading free public skills…";
    else if (mpData) metaEl.textContent = `${plural(mpData.items ? mpData.items.length : 0, "public free skill")} shown`;
  }
  if (statusEl) {
    if (mpError) {
      statusEl.textContent = mpError;
      statusEl.hidden = false;
    } else {
      statusEl.textContent = "";
      statusEl.hidden = true;
    }
  }

  if (mpBusy && !mpLoaded) {
    setChildren(listEl, domEl("div", { class: "panel-card muted", text: "Loading public free skills…" }));
    return;
  }
  const items = (mpData && Array.isArray(mpData.items)) ? mpData.items : [];
  if (!items.length) {
    const emptyMsg = mpError
      ? "Marketplace is unavailable right now. Try Refresh."
      : "No public free skills match your search.";
    setChildren(listEl, domEl("div", { class: "panel-card muted", text: emptyMsg }));
    return;
  }

  const cards = items.map((it) => {
    const key = mpItemKey(it);
    const active = key === mpSelectedKey;
    const badges = [
      domEl("span", { class: "pill pill-good", text: "Free" }),
    ];
    if (it.installed) {
      badges.push(domEl("span", { class: "pill pill-accent", text: it.installed_version ? `Installed (${it.installed_version})` : "Installed" }));
    }
    const metaLine = [it.author || "Community", it.version || "", it.category || ""].filter(Boolean).join(" · ");
    const previewBtn = domEl("button", { type: "button", class: "btn btn-sm", text: "Preview" });
    previewBtn.onclick = (e) => {
      e.stopPropagation();
      openMarketplacePreview(it);
    };
    const card = domEl("div", { class: `panel-card mp-card${active ? " is-selected" : ""}`, tabindex: "0", role: "button" },
      domEl("div", { class: "mp-card-head" },
        domEl("div", { class: "mp-card-title", text: it.title || it.id }),
        domEl("div", { class: "mp-card-badges" }, badges)
      ),
      domEl("div", { class: "mp-card-meta muted", text: metaLine }),
      domEl("div", { class: "mp-card-desc", text: it.description || it.summary || "" }),
      domEl("div", { class: "mp-card-foot" }, previewBtn)
    );
    card.onclick = () => openMarketplacePreview(it);
    card.onkeydown = (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        openMarketplacePreview(it);
      }
    };
    return card;
  });
  setChildren(listEl, cards);
}

async function openMarketplacePreview(it) {
  if (!it || !it.id) return;
  mpSelectedKey = mpItemKey(it);
  mpPreviewBusy = true;
  mpPreviewError = "";
  mpPreviewData = null;
  mpPendingOverwrite = null;
  mpPendingUninstall = null;
  renderMarketplace();
  renderMarketplacePreview();
  try {
    const res = await call("MarketplacePreview", it.id, it.tenant || "", it.source || "");
    if (res && res.ok && res.preview) {
      mpPreviewData = res.preview;
    } else {
      mpPreviewError = (res && res.error_message) || "Couldn't load preview for this skill.";
    }
  } catch (err) {
    mpPreviewError = safeErrorText(err && err.message) || "Couldn't load preview for this skill.";
  } finally {
    mpPreviewBusy = false;
    renderMarketplacePreview();
  }
}

function renderMarketplacePreview() {
  const el = $("#mp-preview");
  if (!el) return;
  if (mpPreviewBusy) {
    setChildren(el, domEl("div", { class: "muted", text: "Loading preview…" }));
    return;
  }
  if (mpPreviewError) {
    setChildren(el, domEl("div", { class: "mp-alert-err", role: "alert", text: mpPreviewError }));
    return;
  }
  if (!mpPreviewData || !mpPreviewData.item) {
    setChildren(el, domEl("div", { class: "mp-preview-empty muted", text: "Select a skill to preview its description, files, and permissions before installing." }));
    return;
  }

  const p = mpPreviewData;
  const it = p.item;
  const badges = [domEl("span", { class: "pill pill-good", text: "Public & Free" })];
  if (p.already_installed) {
    badges.push(domEl("span", { class: "pill pill-accent", text: p.installed_version ? `Installed (${p.installed_version})` : "Installed" }));
  }

  const fileRows = (p.files || []).map((f) =>
    domEl("li", { class: "mp-file-item" },
      domEl("code", { text: f.path }),
      f.executable ? domEl("span", { class: "pill pill-warn", text: "script" }) : null
    )
  );

  const installBtn = domEl("button", {
    type: "button",
    class: "btn btn-primary btn-sm",
    text: p.already_installed ? "Reinstall / Update" : "Install skill",
  });
  installBtn.onclick = () => installMarketplaceSkill(it, false);

  const actions = [installBtn];
  if (p.already_installed) {
    const unBtn = domEl("button", { type: "button", class: "btn btn-sm btn-danger", text: "Uninstall" });
    unBtn.onclick = () => uninstallMarketplaceSkill(it.id, false);
    actions.push(unBtn);
  }

  const confirmNodes = [];
  if (mpPendingOverwrite && mpPendingOverwrite.id === it.id) {
    const yesBtn = domEl("button", { type: "button", class: "btn btn-primary btn-sm", text: "Replace existing files" });
    yesBtn.onclick = () => installMarketplaceSkill(it, true);
    const noBtn = domEl("button", { type: "button", class: "btn btn-sm", text: "Cancel" });
    noBtn.onclick = () => { mpPendingOverwrite = null; renderMarketplacePreview(); };
    confirmNodes.push(
      domEl("div", { class: "mp-confirm-box", role: "alert" },
        domEl("div", { text: mpPendingOverwrite.message }),
        domEl("div", { class: "btn-group mt-8" }, yesBtn, noBtn)
      )
    );
  }
  if (mpPendingUninstall && mpPendingUninstall.id === it.id) {
    const yesBtn = domEl("button", { type: "button", class: "btn btn-danger btn-sm", text: "Remove skill" });
    yesBtn.onclick = () => uninstallMarketplaceSkill(it.id, true);
    const noBtn = domEl("button", { type: "button", class: "btn btn-sm", text: "Cancel" });
    noBtn.onclick = () => { mpPendingUninstall = null; renderMarketplacePreview(); };
    confirmNodes.push(
      domEl("div", { class: "mp-confirm-box", role: "alert" },
        domEl("div", { text: mpPendingUninstall.message }),
        domEl("div", { class: "btn-group mt-8" }, yesBtn, noBtn)
      )
    );
  }

  const metaParts = [
    `Author: ${it.author || "Community"}`,
    `Version: ${it.version || "latest"}`,
    it.license ? `License: ${it.license}` : "",
  ].filter(Boolean).join(" · ");

  setChildren(el,
    domEl("div", { class: "mp-prev-head" },
      domEl("h3", { text: it.title || it.id }),
      domEl("div", { class: "mp-card-badges" }, badges)
    ),
    domEl("div", { class: "muted hint-text", text: metaParts }),
    domEl("p", { class: "mp-prev-summary", text: p.plain_summary || p.full_description || "" }),
    p.full_description && p.full_description !== p.plain_summary
      ? domEl("div", { class: "mp-prev-desc", text: p.full_description })
      : null,
    domEl("div", { class: "mp-prev-block" },
      domEl("div", { class: "mp-prev-label", text: "What this installs" }),
      domEl("div", { class: `mp-perm-note ${p.permissions_level === "includes-scripts" ? "is-warn" : ""}`, text: p.permissions_summary || "" }),
      domEl("ul", { class: "mp-file-list" }, fileRows),
      p.install_dir ? domEl("div", { class: "muted hint-text", text: `Folder: ${p.install_dir}` }) : null
    ),
    domEl("div", { class: "mp-privacy-note muted", text: p.privacy_note || "" }),
    domEl("div", { class: "btn-group mp-prev-actions" }, actions),
    confirmNodes
  );
}

async function installMarketplaceSkill(it, overwrite) {
  if (!it || !it.id) return;
  try {
    const res = await call("MarketplaceInstall", it.id, it.tenant || "", it.source || "", !!overwrite);
    if (res && res.needs_confirm_overwrite) {
      mpPendingOverwrite = { id: it.id, tenant: it.tenant || "", source: it.source || "", message: res.confirm_message };
      renderMarketplacePreview();
      return;
    }
    mpPendingOverwrite = null;
    if (res && res.ok) {
      showToast({ ok: true, summary: res.message || `Installed ${it.title || it.id}.` });
      await loadMarketplace(true);
      await openMarketplacePreview(it);
    } else {
      mpPreviewError = (res && res.error_message) || "Couldn't install this skill.";
      renderMarketplacePreview();
    }
  } catch (err) {
    mpPreviewError = safeErrorText(err && err.message) || "Couldn't install this skill.";
    renderMarketplacePreview();
  }
}

async function uninstallMarketplaceSkill(id, confirmed) {
  if (!id) return;
  try {
    const res = await call("MarketplaceUninstall", id, !!confirmed);
    if (res && res.needs_confirm_delete) {
      mpPendingUninstall = { id, title: res.title || id, message: res.confirm_message };
      renderMarketplacePreview();
      return;
    }
    mpPendingUninstall = null;
    if (res && res.ok) {
      showToast({ ok: true, summary: res.message || `Removed ${id}.` });
      const prevItem = mpPreviewData && mpPreviewData.item;
      await loadMarketplace(true);
      if (prevItem && prevItem.id === id) {
        await openMarketplacePreview(prevItem);
      }
    } else {
      mpPreviewError = (res && res.error_message) || "Couldn't remove this skill.";
      renderMarketplacePreview();
    }
  } catch (err) {
    mpPreviewError = safeErrorText(err && err.message) || "Couldn't remove this skill.";
    renderMarketplacePreview();
  }
}

if ($("#mp-refresh")) $("#mp-refresh").onclick = () => loadMarketplace(true);
if ($("#mp-category")) $("#mp-category").onchange = () => loadMarketplace(true);
if ($("#mp-installed-only")) $("#mp-installed-only").onchange = () => loadMarketplace(true);
if ($("#mp-search")) {
  $("#mp-search").oninput = () => {
    if (mpSearchTimer) clearTimeout(mpSearchTimer);
    mpSearchTimer = setTimeout(() => loadMarketplace(true), 200);
  };
}

// ---- Private session save & opt-in daily auto-save (T2 / T12-5) ----
const SAVE_LIBRARY_PRIVACY_LINE = "Saved on this computer only. Your a4sx keys and program sign-ins are never included. What was written in the chat stays in it, passwords too. We remove keys and tokens we recognise from this copy. Check it before you rely on that.";
const SAVE_PRIVACY_LINE = "Your a4sx keys and program sign-ins are never included. What was written in the chat stays in it, passwords too.";
let saveModalKind = "";
let saveModalTarget = "";
let saveModalDest = "library";
let saveModalBusy = false;
let saveRedactionSeq = 0;
let dailyAutoSaveState = { enabled: false, privacy_notice: SAVE_LIBRARY_PRIVACY_LINE };
let dailyAutoSaveBusy = false;

function renderDailyAutoSaveUI() {
  const on = Boolean(dailyAutoSaveState && dailyAutoSaveState.enabled);
  const statusEl = $("#setup-autosave-status");
  const btn = $("#setup-autosave-toggle");
  const hintEl = $("#setup-autosave-hint");
  const chk = $("#save-session-autosave");
  if (statusEl) {
    statusEl.textContent = on
      ? "Save automatically once a day: on"
      : "Save automatically once a day: off";
  }
  const lastStatusEl = $("#setup-autosave-last-status");
  if (lastStatusEl) {
    const lastStatus = (dailyAutoSaveState && dailyAutoSaveState.last_auto_save_status) || "";
    const hasErr = Boolean(dailyAutoSaveState && dailyAutoSaveState.last_error);
    lastStatusEl.textContent = lastStatus;
    lastStatusEl.hidden = !lastStatus;
    lastStatusEl.setAttribute("role", hasErr ? "alert" : "status");
    lastStatusEl.classList.toggle("host-setup-err", hasErr);
  }
  if (hintEl) {
    hintEl.textContent = SAVE_LIBRARY_PRIVACY_LINE;
  }
  if (btn) {
    btn.textContent = on ? "Turn off" : "Turn on";
    btn.disabled = dailyAutoSaveBusy;
    btn.setAttribute("aria-pressed", on ? "true" : "false");
  }
  if (chk) {
    chk.checked = on;
    chk.disabled = dailyAutoSaveBusy;
  }
  const savedToggle = $("#saved-autosave-toggle");
  if (savedToggle) {
    savedToggle.checked = on;
    savedToggle.disabled = dailyAutoSaveBusy;
    savedToggle.setAttribute("aria-checked", on ? "true" : "false");
    savedToggle.setAttribute("aria-label", on ? "Save every day (on)" : "Save every day (off)");
  }
}

function jumpToDailyAutoSaveToggle() {
  switchView("home");
  const row = $("#setup-autosave-row");
  const toggle = $("#setup-autosave-toggle");
  if (row && typeof row.scrollIntoView === "function") {
    row.scrollIntoView({ behavior: "smooth", block: "center" });
  }
  if (toggle && typeof toggle.focus === "function") {
    toggle.focus();
  }
}

async function loadDailyAutoSave() {
  if (!SAVED_BACKUP_UI_ENABLED) return;
  try {
    const st = await call("DailyAutoSaveStatus");
    if (st && typeof st === "object") {
      dailyAutoSaveState = st;
      renderDailyAutoSaveUI();
    }
  } catch (_) {}
}

async function setDailyAutoSave(enabled) {
  if (dailyAutoSaveBusy) return;
  dailyAutoSaveBusy = true;
  renderDailyAutoSaveUI();
  try {
    const st = await call("SetDailyAutoSave", Boolean(enabled));
    if (st && typeof st === "object") {
      dailyAutoSaveState = st;
    }
  } catch (_) {
    // Keep previous state on failure.
  } finally {
    dailyAutoSaveBusy = false;
    renderDailyAutoSaveUI();
  }
}

function clearSaveFilePasswordFields() {
  const passEl = $("#save-session-file-pass");
  const repeatEl = $("#save-session-file-pass-repeat");
  const toggleBtn = $("#save-session-file-pass-toggle");
  if (passEl) { passEl.value = ""; passEl.type = "password"; }
  if (repeatEl) { repeatEl.value = ""; repeatEl.type = "password"; }
  if (toggleBtn) { toggleBtn.textContent = "Show"; toggleBtn.setAttribute("aria-pressed", "false"); }
}

let saveModalAtVersionLimit = false;

// Protected-file UI stays gated off until the open/restore dialog is wired and copy-reviewed.
const PROTECTED_FILE_UI_ENABLED = false;

function updateSaveSessionDestUI() {
  const isFile = PROTECTED_FILE_UI_ENABLED && saveModalDest === "file";
  const libNote = $("#save-session-library-note");
  const cueEl = $("#save-session-redaction-cue");
  const verWarn = $("#save-session-version-warn");
  const fileHint = $("#save-session-file-hint");
  const filePanel = $("#save-session-file-panel");
  const autoWrap = $("#save-session-autosave-wrap");
  const fileBtn = $("#save-session-file-btn");
  const confirmBtn = $("#save-session-confirm");
  const statusEl = $("#save-session-status");
  const errEl = $("#save-session-err");
  if (libNote) libNote.hidden = isFile;
  if (cueEl) cueEl.hidden = isFile;
  if (verWarn) verWarn.hidden = isFile || !saveModalAtVersionLimit;
  if (fileHint) fileHint.hidden = !PROTECTED_FILE_UI_ENABLED || isFile;
  if (filePanel) filePanel.hidden = !isFile;
  if (autoWrap) autoWrap.hidden = isFile;
  if (fileBtn) fileBtn.hidden = !PROTECTED_FILE_UI_ENABLED || isFile;
  if (statusEl) { statusEl.textContent = ""; statusEl.hidden = true; }
  if (errEl) { errEl.textContent = ""; errEl.hidden = true; }
  if (confirmBtn && !saveModalBusy) {
    confirmBtn.textContent = isFile
      ? "Save protected file…"
      : (saveModalAtVersionLimit ? "Review replacement" : "Save now");
  }
}

async function loadSaveRedactionPreview(kind, target) {
  const cueEl = $("#save-session-redaction-cue");
  if (!cueEl) return;
  const seq = ++saveRedactionSeq;
  cueEl.textContent = "Pre-save check: Checking for recognised keys and tokens…";
  cueEl.classList.remove("has-findings");
  try {
    const res = await call("PreviewSaveRedaction", kind, target);
    if (seq !== saveRedactionSeq) return;
    if (res && res.summary) {
      cueEl.textContent = res.summary;
      cueEl.classList.toggle("has-findings", Number(res.secrets_detected || 0) > 0);
    } else {
      cueEl.textContent = "Pre-save check: Recognised keys and tokens are blacked out before saving. Check before you rely on that.";
    }
  } catch (_) {
    if (seq !== saveRedactionSeq) return;
    cueEl.textContent = "Pre-save check: Recognised keys and tokens are blacked out before saving. Check before you rely on that.";
  }
}

function closeSaveSessionModal() {
  const modal = $("#modal-save-session");
  if (!modal) return;
  saveRedactionSeq++;
  clearSaveFilePasswordFields();
  modal.hidden = true;
  restoreModalFocus();
}

function openSaveSessionModal(kind, target, initialDest = "library") {
  const modal = $("#modal-save-session");
  if (!modal || !target) return;
  rememberModalTrigger();
  confirmKey = "";
  saveModalKind = kind;
  saveModalTarget = target;
  saveModalDest = (PROTECTED_FILE_UI_ENABLED && initialDest === "file") ? "file" : "library";
  const titleEl = $("#save-session-title");
  const targetEl = $("#save-session-target");
  const privacyEl = $("#save-session-privacy");
  const statusEl = $("#save-session-status");
  const errEl = $("#save-session-err");
  const confirmBtn = $("#save-session-confirm");
  const libRadio = $("#save-session-dest-library");
  const fileRadio = $("#save-session-dest-file");
  const ackEl = $("#save-session-file-ack");
  if (libRadio) libRadio.checked = saveModalDest !== "file";
  if (fileRadio) fileRadio.checked = saveModalDest === "file";
  if (ackEl) ackEl.checked = false;
  clearSaveFilePasswordFields();
  let displayName = target;
  if (kind === "chat") {
    const sess = sessionIndex.get(target);
    if (sess && sess.name) displayName = sess.name;
  }
  if (titleEl) titleEl.textContent = kind === "cell" ? `Save cell “${displayName}”` : `Save chat “${displayName}”`;
  const tagEl = $("#save-session-tag");
  if (tagEl) tagEl.textContent = kind === "cell" ? "Cell · Running" : "Chat · Running";
  const existing = (savedState && Array.isArray(savedState.items))
    ? savedState.items.find((it) => it && it.name && it.name.toLowerCase() === String(displayName || "").toLowerCase())
    : null;
  const lastSavedEl = $("#save-session-last-saved");
  if (lastSavedEl) {
    lastSavedEl.textContent = existing && (existing.exact_saved_at || existing.when_label)
      ? `Last saved · ${existing.exact_saved_at || existing.when_label}`
      : "Last saved · Never";
  }
  const maxVer = Number((existing && existing.max_versions) || 5);
  const verCount = Number((existing && existing.version_count) || 0);
  saveModalAtVersionLimit = Boolean(existing && verCount >= maxVer && maxVer > 0);
  const verWarnEl = $("#save-session-version-warn");
  if (verWarnEl) {
    if (saveModalAtVersionLimit) {
      let oldestLabel = "";
      if (Array.isArray(existing.versions) && existing.versions.length > 0) {
        const oldest = existing.versions[existing.versions.length - 1];
        oldestLabel = (oldest && (oldest.when_label || oldest.exact_saved_at || oldest.saved_at)) || "";
      }
      verWarnEl.textContent = oldestLabel
        ? `A new version replaces the oldest · ${oldestLabel}`
        : "A new version replaces the oldest saved version.";
      verWarnEl.hidden = false;
    } else {
      verWarnEl.textContent = "";
      verWarnEl.hidden = true;
    }
  }
  if (targetEl) targetEl.textContent = kind === "cell"
    ? "Includes chat, name, group, and settings while this cell keeps running."
    : "Saves this open chat without interrupting it.";
  if (privacyEl) privacyEl.textContent = SAVE_LIBRARY_PRIVACY_LINE;
  const progEl = $("#save-session-progress");
  if (statusEl) { statusEl.textContent = ""; statusEl.hidden = true; }
  if (progEl) progEl.hidden = true;
  if (errEl) { errEl.textContent = ""; errEl.hidden = true; }
  if (confirmBtn) { confirmBtn.disabled = false; }
  updateSaveSessionDestUI();
  modal.hidden = false;
  const dialogBox = modal.querySelector(".modal");
  if (dialogBox) dialogBox.scrollTop = 0;
  const modalBody = modal.querySelector(".modal-body");
  if (modalBody) modalBody.scrollTop = 0;
  renderDailyAutoSaveUI();
  loadDailyAutoSave();
  loadSaveRedactionPreview(kind, target);
  if (titleEl && typeof titleEl.focus === "function") titleEl.focus({ preventScroll: true });
}

async function runSaveSessionModal() {
  if (saveModalBusy || !saveModalTarget) return;
  const statusEl = $("#save-session-status");
  const progEl = $("#save-session-progress");
  const errEl = $("#save-session-err");
  const confirmBtn = $("#save-session-confirm");
  if (saveModalDest === "file") {
    const passEl = $("#save-session-file-pass");
    const repeatEl = $("#save-session-file-pass-repeat");
    const ackEl = $("#save-session-file-ack");
    const pass = passEl ? passEl.value : "";
    const repeat = repeatEl ? repeatEl.value : "";
    if (!pass) {
      if (errEl) { errEl.textContent = "Enter a password to lock this file."; errEl.hidden = false; }
      if (passEl && typeof passEl.focus === "function") passEl.focus();
      return;
    }
    if (pass !== repeat) {
      if (errEl) { errEl.textContent = "Passwords do not match. Re-enter the same password in both fields."; errEl.hidden = false; }
      if (repeatEl && typeof repeatEl.focus === "function") repeatEl.focus();
      return;
    }
    if (ackEl && !ackEl.checked) {
      if (errEl) { errEl.textContent = "Confirm that you will keep your password somewhere safe."; errEl.hidden = false; }
      if (typeof ackEl.focus === "function") ackEl.focus();
      return;
    }
    saveModalBusy = true;
    if (confirmBtn) { confirmBtn.disabled = true; confirmBtn.textContent = "Saving…"; }
    if (statusEl) { statusEl.textContent = ""; statusEl.hidden = true; }
    if (errEl) { errEl.textContent = ""; errEl.hidden = true; }
    try {
      const res = await call("SaveProtectedFile", saveModalKind, saveModalTarget, pass, "");
      if (res && res.cancelled) {
        if (confirmBtn) confirmBtn.textContent = "Save protected file…";
      } else if (res && res.ok) {
        if (statusEl) {
          statusEl.textContent = res.message || "Saved protected file on this computer.";
          statusEl.hidden = false;
        }
        if (confirmBtn) confirmBtn.textContent = "Save another copy…";
      } else {
        if (errEl) {
          errEl.textContent = (res && res.error) || "Could not save the protected file right now.";
          errEl.hidden = false;
        }
        if (confirmBtn) confirmBtn.textContent = "Save protected file…";
      }
    } catch (err) {
      if (errEl) {
        errEl.textContent = String((err && err.message) || err || "Could not save the protected file right now.");
        errEl.hidden = false;
      }
      if (confirmBtn) confirmBtn.textContent = "Save protected file…";
    } finally {
      clearSaveFilePasswordFields();
      saveModalBusy = false;
      if (confirmBtn) confirmBtn.disabled = false;
    }
    return;
  }

  saveModalBusy = true;
  if (confirmBtn) { confirmBtn.disabled = true; confirmBtn.textContent = "Saving…"; }
  if (statusEl) { statusEl.textContent = "Waiting for a safe copy…"; statusEl.hidden = false; }
  if (progEl) progEl.hidden = false;
  if (errEl) { errEl.textContent = ""; errEl.hidden = true; }
  try {
    const method = saveModalKind === "cell" ? "SaveCell" : "SaveChat";
    const res = await call(method, saveModalTarget);
    if (progEl) progEl.hidden = true;
    if (res && res.ok) {
      if (statusEl) {
        statusEl.textContent = res.message || "Saved privately on this computer.";
        statusEl.hidden = false;
      }
      if ($("#save-session-last-saved")) {
        $("#save-session-last-saved").textContent = res.saved_at
          ? `Last saved · ${res.saved_at}`
          : "Last saved · Just now";
      }
      if (confirmBtn) confirmBtn.textContent = "Save again";
      if (typeof loadSavedItems === "function") loadSavedItems();
    } else {
      if (statusEl) { statusEl.textContent = ""; statusEl.hidden = true; }
      if (errEl) {
        errEl.textContent = (res && res.error) || "Could not save right now.";
        errEl.hidden = false;
      }
      if (confirmBtn) confirmBtn.textContent = "Save now";
    }
  } catch (err) {
    if (progEl) progEl.hidden = true;
    if (statusEl) { statusEl.textContent = ""; statusEl.hidden = true; }
    if (errEl) {
      errEl.textContent = String((err && err.message) || err || "Could not save right now.");
      errEl.hidden = false;
    }
    if (confirmBtn) confirmBtn.textContent = "Save now";
  } finally {
    saveModalBusy = false;
    if (confirmBtn) confirmBtn.disabled = false;
  }
}

if ($("#save-session-close")) $("#save-session-close").onclick = closeSaveSessionModal;
if ($("#save-session-cancel")) $("#save-session-cancel").onclick = closeSaveSessionModal;
if ($("#save-session-confirm")) $("#save-session-confirm").onclick = runSaveSessionModal;
if ($("#save-session-dest-library")) {
  $("#save-session-dest-library").onchange = () => {
    saveModalDest = "library";
    updateSaveSessionDestUI();
  };
}
if ($("#save-session-dest-file")) {
  $("#save-session-dest-file").onchange = () => {
    saveModalDest = "file";
    updateSaveSessionDestUI();
  };
}
if ($("#save-session-file-btn")) {
  $("#save-session-file-btn").onclick = () => {
    saveModalDest = "file";
    const fileRadio = $("#save-session-dest-file");
    if (fileRadio) fileRadio.checked = true;
    updateSaveSessionDestUI();
    const passEl = $("#save-session-file-pass");
    if (passEl && typeof passEl.focus === "function") passEl.focus();
  };
}
if ($("#save-session-file-pass-toggle")) {
  $("#save-session-file-pass-toggle").onclick = () => {
    const passEl = $("#save-session-file-pass");
    const repeatEl = $("#save-session-file-pass-repeat");
    const btn = $("#save-session-file-pass-toggle");
    if (!passEl || !btn) return;
    const showing = passEl.type === "text";
    const nextType = showing ? "password" : "text";
    passEl.type = nextType;
    if (repeatEl) repeatEl.type = nextType;
    btn.textContent = showing ? "Show" : "Hide";
    btn.setAttribute("aria-pressed", showing ? "false" : "true");
  };
}
if ($("#save-session-autosave")) {
  $("#save-session-autosave").onchange = (e) => setDailyAutoSave(Boolean(e.target.checked));
}
if ($("#setup-autosave-toggle")) {
  $("#setup-autosave-toggle").onclick = () => setDailyAutoSave(!(dailyAutoSaveState && dailyAutoSaveState.enabled));
}
if ($("#saved-autosave-toggle")) {
  $("#saved-autosave-toggle").onchange = async (e) => {
    const next = Boolean(e.target.checked);
    await setDailyAutoSave(next);
    announceSavedStatus(dailyAutoSaveState && dailyAutoSaveState.enabled ? "Save every day turned on." : "Save every day turned off.");
  };
}
if ($("#modal-save-session")) {
  $("#modal-save-session").addEventListener("keydown", guardConfirmKey);
  $("#modal-save-session").addEventListener("keyup", guardConfirmKey);
  $("#modal-save-session").onclick = (e) => {
    if (e.target === $("#modal-save-session")) closeSaveSessionModal();
  };
}

window.A4SXOpenSaveFileModal = (kind, target) => openSaveSessionModal(kind, target, "file");
window.A4SXMeshNameById = (meshID) => meshNameById(meshID);
window.A4SXLocalCellStatus = (binding) => {
  if (!snap || !binding || !binding.cellName) return { found: false, running: false, state: "unknown" };
  const wantName = String(binding.cellName).trim().toLowerCase();
  const wantMesh = String(binding.meshID || "").trim().toLowerCase();
  const wantHost = String(binding.host || "").trim().toLowerCase();
  const localHost = snap.host ? String(snap.host).trim().toLowerCase() : "";
  if (wantHost && localHost && wantHost !== localHost) {
    return { found: false, running: false, state: "unknown" };
  }
  const lc = cellsOf(snap).find((c) => {
    if (!c || String(c.name || "").trim().toLowerCase() !== wantName) return false;
    const cm = String(c.mesh_id || "").trim().toLowerCase();
    return !wantMesh || !cm || cm === wantMesh;
  });
  if (lc) {
    const st = localCellState(lc, snap);
    const trouble = st.pluginIssue || (typeof cellTrouble === "function" ? cellTrouble(lc, snap) : ((lc.local && typeof lc.local.state_text === "string" && lc.local.state_text) || ""));
    return {
      found: true,
      running: Boolean(st.running && !st.pluginInactive),
      attached: Boolean(st.running),
      pluginInactive: Boolean(st.pluginInactive),
      trouble,
      state: st.pluginInactive ? "needs_attention" : st.state,
      stale: st.stale,
    };
  }
  // A program is found by its cell's name only: not one that belongs to a cell of the same name in another mesh.
  const elsewhere = cellsOf(snap).some((c) => c && c.mesh_id && String(c.name || "").trim().toLowerCase() === wantName);
  const ours = (x) => {
    if (!x || !wantMesh) return x;
    const mid = String(x.mesh_id || "").trim().toLowerCase();
    return (mid ? mid === wantMesh : !elsewhere) ? x : null;
  };
  const ps = ours(findByNameCI(live && live.proxies, binding.cellName)) || ours(findByNameCI(snap.proxies, binding.cellName));
  if (ps) {
    const run = Boolean(ps.reachable) && String(ps.mesh || "").toLowerCase() !== "stopped";
    return { found: true, running: run, state: run ? "running" : "stopped", stale: false };
  }
  const f = ours(findByNameCI(snap.flows, binding.cellName));
  if (f) {
    const fst = String(f.state || "").toLowerCase();
    const run = fst === "live" || fst === "online" || fst === "running";
    return { found: true, running: run, state: run ? "running" : (fst === "stale" ? "stale" : "stopped"), stale: fst === "stale" };
  }
  return { found: false, running: false, state: "unknown" };
};
window.A4SXHighlightBoundCell = (binding) => {
  for (const r of $$("#sidebar-tree .tree-row.is-counterpart")) {
    r.classList.remove("is-counterpart");
  }
  if (!binding) return;
  const host = String(binding.host || "").toLowerCase();
  const iid = String(binding.instanceID || "");
  const mid = String(binding.meshID || "");
  const cellName = String(binding.cellName || "").toLowerCase();
  for (const r of $$("#sidebar-tree .tree-row[data-select-kind='cell']")) {
    const rHost = String(r.dataset.host || "").toLowerCase();
    const rInst = String(r.dataset.instanceId || "");
    const rMesh = String(r.dataset.meshId || "");
    const rName = String(r.dataset.selectId || "").toLowerCase();
    const matchInst = iid && rInst && rInst === iid && (!host || !rHost || rHost === host);
    const matchTuple = !iid && host && mid && cellName && rHost === host && rMesh === mid && rName === cellName;
    if (matchInst || matchTuple) {
      r.classList.add("is-counterpart");
    }
  }
};
window.A4SXOpenBoundCellMenu = (binding, x, y, triggerEl) => {
  if (!binding || !binding.cellName) return false;
  const c = localCellAt(binding.cellName, binding.meshID, binding.instanceID);
  if (!isConfirmedLocalCell(c, null)) return false;
  const host = String(binding.host || "").toLowerCase();
  const localHost = (snap && snap.host) ? String(snap.host).toLowerCase() : "";
  if (host && localHost && host !== localHost) return false;
  if (binding.instanceID && c.instance_id && binding.instanceID !== c.instance_id) return false;
  if (binding.meshID && c.mesh_id && binding.meshID !== c.mesh_id) return false;
  openCtxMenu(`Cell · ${c.name}`, cellMenuItems(c.name, c.mesh_id, null, c.instance_id), x, y, triggerEl);
  return true;
};

// Single UI switch mirroring Go's SavedBackupUIEnabled (strictly false / OFF by default).
window.SAVED_BACKUP_UI_ENABLED = SAVED_BACKUP_UI_ENABLED;

function applySavedBackupGate() {
  const on = SAVED_BACKUP_UI_ENABLED === true;
  window.SAVED_BACKUP_UI_ENABLED = on;
  const btn = $("#tb-saved-btn");
  if (btn) btn.hidden = !on;
  const sec = $("#view-saved");
  if (sec) {
    sec.hidden = !on;
    if (!on) sec.classList.remove("on");
  }
  const autosaveRow = $("#setup-autosave-row");
  if (autosaveRow) autosaveRow.hidden = !on;
  const l4SavedCard = $("#l4-acct-saved-card");
  if (l4SavedCard) l4SavedCard.hidden = !on;
  const l4ChatSavedBtn = $("#l4-chat-saved-btn");
  if (l4ChatSavedBtn) l4ChatSavedBtn.hidden = !on;
  if (!on && currentView === "saved") {
    switchView("home");
  }
}

applySavedBackupGate();
call("SavedBackupEnabled")
  .then((enabled) => {
    SAVED_BACKUP_UI_ENABLED = enabled === true;
    applySavedBackupGate();
    if (SAVED_BACKUP_UI_ENABLED) loadDailyAutoSave();
  })
  .catch(() => {
    SAVED_BACKUP_UI_ENABLED = false;
    applySavedBackupGate();
  });

// ---- Layout 4 structural shell (A4SX_APP_LAYOUT4=1): begin
let l4MoreSettingsTab = "programs";
let l4InitializedOnce = false;
const L4_APPROVE_ARM_DELAY_MS = 1000;
let l4ClockNow = () => Date.now();
const l4NeedsAnswerRowMeta = new Map();
const l4NeedsAnswerInFlight = new Map();
let l4NeedsAnswerArmTimer = null;
const peopleRowMeta = new Map(); // the same for the lists on People
let peopleArmTimer = null;

function layout4NowMs() {
  return typeof l4ClockNow === "function" ? l4ClockNow() : Date.now();
}

function layout4PendingItemKey(meshID, item) {
  return `${meshID || ""}|${(item && item.kind) || ""}|${(item && (item.ref || item.cellName)) || ""}`;
}

// armRows: Approve takes no click until its row has stood in its place, with the same words, for a second. Returns the
// shortest time until another one is ready. rows: the shown items in their order.
function armRows(metaMap, meshID, items, now) {
  let wait = Infinity;
  const keys = new Set();
  items.forEach((it, index) => {
    const key = layout4PendingItemKey(meshID, it);
    const words = JSON.stringify([it.title, it.personName, it.emailText, it.actionText]);
    keys.add(key);
    let meta = metaMap.get(key);
    if (!meta || meta.index !== index || meta.words !== words) {
      meta = { index, words, seenAt: meta ? meta.seenAt : now, movedAt: now };
      metaMap.set(key, meta);
    }
    const rem = L4_APPROVE_ARM_DELAY_MS - (now - meta.movedAt);
    if (rem > 0 && rem < wait) wait = rem;
  });
  for (const k of [...metaMap.keys()]) if (!keys.has(k)) metaMap.delete(k);
  return wait;
}

function isLayout4ApproveArmed(itemKey, nowMs, metaMap = l4NeedsAnswerRowMeta) {
  const meta = metaMap.get(itemKey);
  if (!meta) return false;
  const since = Math.max(Number(meta.seenAt) || 0, Number(meta.movedAt) || 0);
  return (nowMs - since) >= L4_APPROVE_ARM_DELAY_MS;
}

function mergeLayout4InFlightItems(meshID, items) {
  const list = Array.isArray(items) ? items.slice() : [];
  const presentKeys = new Set(list.map((it) => layout4PendingItemKey(meshID, it)));
  const missingInFlight = [];
  for (const [k, entry] of l4NeedsAnswerInFlight.entries()) {
    if (!entry || entry.meshID !== meshID || presentKeys.has(k)) continue;
    missingInFlight.push(entry);
  }
  missingInFlight.sort((a, b) => (a.index || 0) - (b.index || 0));
  for (const entry of missingInFlight) {
    const pos = Math.max(0, Math.min(Number(entry.index) || 0, list.length));
    list.splice(pos, 0, entry.item);
  }
  return list;
}

async function approveLayout4PendingItem(meshID, item, itemKey, rowIndex) {
  if (!meshID || meshID !== meshSel || !item || !item.ref || approvalsBusy) return false;
  if (l4NeedsAnswerInFlight.has(itemKey)) return false;
  if (!isLayout4ApproveArmed(itemKey, layout4NowMs())) return false;
  l4NeedsAnswerInFlight.set(itemKey, { meshID, item, index: rowIndex, startedAt: layout4NowMs() });
  renderLayout4NeedsAnswerBox(meshID);
  try {
    if (item.kind === "cell") {
      await approveMeshCellAction(meshID, item.ref, item.cellName);
    } else if (item.kind === "request") {
      await approveMeshRequestAction(meshID, item.ref);
    }
  } finally {
    l4NeedsAnswerInFlight.delete(itemKey);
    renderLayout4NeedsAnswerBox(meshSel); // another mesh may be open by now: never this one's cells there
  }
  return true;
}

function normalizeLayout4MeshSubTab(sub) {
  const s = String(sub || "cells").toLowerCase().trim();
  if (s === "requests" || s === "approvals" || s === "invites" || s === "people" || s === "members") return "members";
  if (s === "policy" || s === "traffic-rules" || s === "traffic_rules" || s === "rules") return "rules";
  if (s === "settings") return "settings";
  return "cells";
}

function applyLayout4DeepLinkFromSearch(searchStr) {
  if (!layout4Enabled()) return false;
  const raw = typeof searchStr === "string"
    ? searchStr
    : ((typeof location !== "undefined" && location && typeof location.search === "string") ? location.search : "");
  if (!raw) return false;
  let tab = "";
  try {
    const params = new URLSearchParams(raw.startsWith("?") ? raw : "?" + raw);
    tab = String(params.get("tab") || "").trim().toLowerCase();
  } catch (_) {
    return false;
  }
  if (!tab) return false;
  if (["requests", "approvals", "invites", "people", "members", "policy", "rules", "traffic-rules", "settings", "cells"].includes(tab)) {
    if (currentView !== "mesh") switchView("mesh");
    switchMeshSubTab(tab);
    return true;
  }
  return false;
}

function ensureLayout4PeopleBadgeEl() {
  const tab = $("#msub-tab-members");
  if (!tab) return null;
  let badge = $("#l4-people-badge");
  if (!badge && layout4Enabled()) {
    badge = domEl("span", { id: "l4-people-badge", class: "subtab-badge", hidden: true, text: "0" });
    tab.appendChild(document.createTextNode(" "));
    tab.appendChild(badge);
  }
  return badge;
}

function syncLayout4PeopleBadge(count) {
  const on = layout4Enabled();
  const badge = ensureLayout4PeopleBadgeEl();
  if (!badge) return;
  if (!on || !count || count <= 0) {
    badge.textContent = "0";
    badge.hidden = true;
    return;
  }
  badge.textContent = String(count);
  badge.hidden = false;
}

function approvingNote(ref) {
  return ref && ref === approvingRef ? domEl("div", { class: "muted fact-text", role: "status", text: "If your browser asks, approve it there." }) : null;
}
async function approveMeshRequestAction(targetMesh, reqID) {
  if (!targetMesh || !reqID || approvalsBusy) return;
  approvalsBusy = true;
  approvingRef = reqID;
  renderMeshApprovalsView(targetMesh);
  let res;
  try { res = await call("ApproveMeshRequest", targetMesh, reqID); }
  catch (err) { res = { ok: false, status: "error", summary: "Couldn't approve request", error: String((err && err.message) || err) }; }
  finally { approvalsBusy = false; approvingRef = ""; }
  showToast(res && res.ok ? { ...res, summary: "Request approved", cell: "", output: res.output || reqID } : res, false);
  if (mayHaveChanged(res)) {
    peerLiveCache.delete(targetMesh);
    invalidateMeshRequestsFilterCache(targetMesh);
  }
  await loadMeshRequests(targetMesh);
  loadSnap();
}

function confirmDenyRequestAction(targetMesh, reqID, who) {
  if (!targetMesh || !reqID) return;
  openConfirmModal({
    title: `Deny join request from ${who || reqID}?`,
    body: `This will reject join request ${reqID} for this mesh.`,
    confirmLabel: "Deny request",
    showReason: true,
    reasonLabel: "Denial reason (optional)",
    onConfirm: async (reason) => {
      const res = await call("DenyMeshRequest", targetMesh, reqID, reason || "");
      showToast(res && res.ok ? { ...res, summary: "Request denied", cell: "", output: res.output || reqID } : res, false);
      if (mayHaveChanged(res)) {
        peerLiveCache.delete(targetMesh);
        invalidateMeshRequestsFilterCache(targetMesh);
      }
      await loadMeshRequests(targetMesh);
      loadSnap();
    },
  });
}

// Who or what asks, in fixed places and always with the email or "no email known": what people choose themselves is quoted.
function pendingItemLead(it) {
  if (it.kind === "request") {
    const parts = [];
    if (it.personQuoted) {
      parts.push(domEl("span", { class: "l4-needs-answer-person", text: it.personQuoted }));
      parts.push(" ");
    }
    parts.push(domEl("span", { class: "l4-needs-answer-email", text: it.emailText }));
    parts.push(" ");
    parts.push(domEl("span", { class: "l4-needs-answer-action", text: it.actionText }));
    return domEl("div", { class: "l4-needs-answer-item-lead" }, ...parts);
  } else if (it.kind === "cell") {
    const parts = [
      domEl("span", { class: "l4-needs-answer-item-name", text: it.title }),
    ];
    if (it.ownerKnown) {
      parts.push(" · ");
      if (it.personQuoted) {
        parts.push(domEl("span", { class: "l4-needs-answer-action", text: "from" }));
        parts.push(" ");
        parts.push(domEl("span", { class: "l4-needs-answer-person", text: it.personQuoted }));
        parts.push(" ");
        parts.push(domEl("span", { class: "l4-needs-answer-email", text: it.emailText }));
      } else {
        parts.push(domEl("span", { class: "l4-needs-answer-action", text: "from" }));
        parts.push(" ");
        parts.push(domEl("span", { class: "l4-needs-answer-email", text: it.emailText }));
      }
    } else {
      parts.push(" · ");
      parts.push(domEl("span", { class: "l4-needs-answer-owner-unknown", text: "Owner not known" }));
      parts.push(" ");
      parts.push(domEl("span", { class: "l4-needs-answer-email", text: "no email known" }));
    }
    parts.push(" · ");
    parts.push(domEl("span", { class: "l4-needs-answer-action", text: it.actionText }));
    return domEl("div", { class: "l4-needs-answer-item-lead" }, ...parts);
  } else {
    return domEl("div", { class: "l4-needs-answer-item-lead" },
      domEl("span", { class: "l4-needs-answer-item-name", text: it.title }),
      " · ",
      domEl("span", { class: "l4-needs-answer-action", text: it.actionText })
    );
  }
}

function pendingCellItem(c) {
  const ref = String(c.instance_id || c.cell_id || c.name || "").trim();
  const rawCellName = String(c.name || c.cell_name || "").trim();
  const fallbackLabel = friendlyCellLabel("", ref);
  const hasCellName = Boolean(rawCellName || (fallbackLabel && fallbackLabel !== "this cell"));
  const cellName = rawCellName || (hasCellName ? fallbackLabel : "Pending cell");
  const quotedCell = hasCellName ? quoteOf(cellName) : "";

  const rawOwnerName = String(
    c.owner_display_name
    || c.owner_name
    || (typeof c.owner === "string" ? c.owner : (c.owner && (c.owner.display_name || c.owner.name)))
    || ""
  ).trim();
  const rawOwnerEmail = String(
    c.owner_email
    || c.email
    || (c.owner && typeof c.owner === "object" ? (c.owner.email || "") : "")
    || ""
  ).trim();
  const ownerKnown = Boolean(rawOwnerName || rawOwnerEmail);
  const personQuoted = rawOwnerName ? quoteOf(rawOwnerName) : "";
  const emailText = rawOwnerEmail || "no email known";
  const when = c.created_at ? ago(c.created_at) + " ago" : (c.last_seen ? ago(c.last_seen) + " ago" : "");
  const hasFreelyChosenName = Boolean(hasCellName || rawOwnerName);
  const title = hasCellName ? `Cell ${quotedCell}` : "Pending cell";
  return {
    kind: "cell",
    ref,
    cellName,
    hasCellName,
    quotedCell,
    personName: rawOwnerName,
    personQuoted,
    email: rawOwnerEmail,
    emailText,
    ownerKnown,
    actionText: "waiting for approval",
    title,
    when,
    foreignNote: hasFreelyChosenName ? "People choose this name themselves." : "",
  };
}

function pendingRequestItem(r) {
  const rid = String(r.request_id || r.id || "").trim();
  const rawCellName = String(r.cell_name || r.cell || "").trim();
  const rawPersonName = String(r.requester_name || r.display_name || r.requester || r.handle || "").trim();
  const rawEmail = String(r.email || r.requester_email || "").trim();
  const personQuoted = rawPersonName ? quoteOf(rawPersonName) : "";
  const emailText = rawEmail || "no email known";
  const quotedCell = rawCellName ? quoteOf(rawCellName) : "";
  const who = personQuoted || rawEmail || "Requester";
  const actionText = rawCellName
    ? `wants to add the cell ${quotedCell}`
    : "wants to join this mesh";
  const when = r.created_at ? ago(r.created_at) + " ago" : "";
  const hasFreelyChosenName = Boolean(rawPersonName || rawCellName);
  const title = rawCellName
    ? `Request for cell ${quotedCell}`
    : (personQuoted ? `Join request from ${personQuoted}` : "Join request");
  return {
    kind: "request",
    ref: rid,
    cellName: rawCellName || rawPersonName || rawEmail || rid || "Join request",
    hasCellName: Boolean(rawCellName),
    quotedCell,
    personName: rawPersonName,
    personQuoted,
    email: rawEmail,
    emailText,
    ownerKnown: Boolean(rawPersonName || rawEmail),
    who,
    actionText,
    title,
    when,
    foreignNote: hasFreelyChosenName ? "People choose this name themselves." : "",
  };
}

function collectLayout4PendingItems(meshID) {
  if (!meshID) return [];
  const items = [...pendingCellsForMesh(meshID).map(pendingCellItem), ...pendingRequestsForMesh(meshID).map(pendingRequestItem)];
  if (!items.length && requestCountForMesh(meshID) > 0) {
    const cnt = requestCountForMesh(meshID);
    items.push({
      kind: "request_summary",
      ref: "",
      cellName: cnt === 1 ? "Pending join request" : `${cnt} pending join requests`,
      hasCellName: false,
      quotedCell: "",
      personName: "",
      personQuoted: "",
      email: "",
      emailText: "",
      ownerKnown: false,
      actionText: "Review in People to approve or deny.",
      title: cnt === 1 ? "Pending join request" : `${cnt} pending join requests`,
      when: "",
      foreignNote: "",
    });
  }
  return items;
}

function renderLayout4NeedsAnswerBox(meshID) {
  const box = $("#l4-needs-answer-box");
  if (!box) return;
  if (!layout4Enabled() || !meshID) {
    l4NeedsAnswerRowMeta.clear();
    if (l4NeedsAnswerArmTimer) { clearTimeout(l4NeedsAnswerArmTimer); l4NeedsAnswerArmTimer = null; }
    box.hidden = true;
    box.replaceChildren();
    return;
  }
  const items = mergeLayout4InFlightItems(meshID, collectLayout4PendingItems(meshID));
  if (!items.length) {
    l4NeedsAnswerRowMeta.clear();
    if (l4NeedsAnswerArmTimer) { clearTimeout(l4NeedsAnswerArmTimer); l4NeedsAnswerArmTimer = null; }
    box.hidden = true;
    box.replaceChildren();
    return;
  }
  const visibleItems = items.slice(0, 3);
  const overflowCount = Math.max(0, items.length - visibleItems.length);
  const now = layout4NowMs();
  const earliestUnarmedMs = armRows(l4NeedsAnswerRowMeta, meshID, visibleItems, now);
  if (l4NeedsAnswerArmTimer) {
    clearTimeout(l4NeedsAnswerArmTimer);
    l4NeedsAnswerArmTimer = null;
  }
  if (Number.isFinite(earliestUnarmedMs) && earliestUnarmedMs > 0) {
    l4NeedsAnswerArmTimer = setTimeout(() => {
      l4NeedsAnswerArmTimer = null;
      if (meshSel === meshID) renderLayout4NeedsAnswerBox(meshID);
    }, earliestUnarmedMs + 10);
  }

  const first = visibleItems[0];
  const headingText = items.length > 1 ? `${first.title} (+${items.length - 1} more)` : first.title;
  const rows = visibleItems.map((it, idx) => {
    const itemKey = layout4PendingItemKey(meshID, it);
    const inFlight = l4NeedsAnswerInFlight.has(itemKey);
    const armed = isLayout4ApproveArmed(itemKey, now);
    const actionBtns = [];
    if (it.kind === "cell" && it.ref) {
      actionBtns.push(
        domEl("button", {
          class: "btn btn-xs btn-primary" + (!armed && !inFlight ? " l4-approve-cooling" : ""),
          type: "button",
          disabled: Boolean(approvalsBusy || inFlight),
          "aria-disabled": (!armed && !inFlight) ? "true" : undefined,
          dataset: { approveArmed: armed ? "1" : "0", approving: inFlight ? "1" : "0" },
          text: inFlight ? "Approving…" : "Approve",
          onclick: () => approveLayout4PendingItem(meshID, it, itemKey, idx),
        }),
        domEl("button", {
          class: "btn btn-xs btn-danger-outline",
          type: "button",
          disabled: Boolean(approvalsBusy || inFlight),
          text: "Deny",
          onclick: () => confirmDenyCellAction(meshID, it.ref, it.cellName),
        })
      );
    } else if (it.kind === "request" && it.ref) {
      actionBtns.push(
        domEl("button", {
          class: "btn btn-xs btn-primary" + (!armed && !inFlight ? " l4-approve-cooling" : ""),
          type: "button",
          disabled: Boolean(approvalsBusy || inFlight),
          "aria-disabled": (!armed && !inFlight) ? "true" : undefined,
          dataset: { approveArmed: armed ? "1" : "0", approving: inFlight ? "1" : "0" },
          text: inFlight ? "Approving…" : "Approve",
          onclick: () => approveLayout4PendingItem(meshID, it, itemKey, idx),
        }),
        domEl("button", {
          class: "btn btn-xs btn-danger-outline",
          type: "button",
          disabled: Boolean(approvalsBusy || inFlight),
          text: "Deny",
          onclick: () => confirmDenyRequestAction(meshID, it.ref, it.who),
        })
      );
    } else {
      actionBtns.push(
        domEl("button", {
          class: "btn btn-xs btn-primary",
          type: "button",
          text: "Review in People",
          onclick: () => switchMeshSubTab("members"),
        })
      );
    }

    return domEl("div", {
      class: "l4-needs-answer-item",
      dataset: {
        pendingKind: it.kind,
        pendingName: it.cellName,
        pendingKey: itemKey,
        approving: inFlight ? "1" : "0",
      },
    },
      domEl("div", { class: "l4-needs-answer-item-info" },
        pendingItemLead(it),
        it.when ? domEl("div", { class: "muted hint-text", text: it.when }) : null,
        it.foreignNote ? domEl("div", { class: "l4-needs-answer-note", text: it.foreignNote }) : null
      ),
      domEl("div", { class: "btn-group l4-needs-answer-actions" }, ...actionBtns)
    );
  });

  const overflowEl = overflowCount > 0
    ? domEl("div", { class: "l4-needs-answer-more" },
        domEl("span", { class: "l4-needs-answer-more-text", text: `3 shown, +${overflowCount} more` }),
        domEl("button", {
          class: "btn btn-xs btn-ghost l4-needs-answer-more-btn",
          type: "button",
          text: "Review in People",
          onclick: () => switchMeshSubTab("members"),
        })
      )
    : null;

  box.replaceChildren(
    domEl("div", { class: "l4-needs-answer-head" },
      domEl("div", { class: "l4-needs-answer-titles" },
        domEl("div", { class: "l4-needs-answer-eyebrow", text: "Needs your answer" }),
        domEl("h3", { class: "l4-needs-answer-title", text: headingText }),
        domEl("div", { class: "l4-needs-answer-mesh", text: `Mesh: ${quoteOf(meshNameById(meshID))}` })
      ),
      domEl("button", {
        class: "btn btn-xs btn-ghost",
        type: "button",
        text: "Review in People",
        onclick: () => switchMeshSubTab("members"),
      })
    ),
    domEl("div", { class: "l4-needs-answer-list" }, ...rows),
    ...(overflowEl ? [overflowEl] : [])
  );
  box.hidden = false;
}

function mountLayout4SettingsInline(on) {
  const host = $("#l4-more-settings-host");
  const overlayShell = document.querySelector("#settings-overlay .settings-shell");
  const settingsBody = document.querySelector("#settings-overlay .settings-body") || (host ? host.querySelector(".settings-body") : null);
  if (!host || !overlayShell || !settingsBody) return;
  if (on) {
    if (settingsBody.parentNode !== host) host.appendChild(settingsBody);
  } else {
    if (settingsBody.parentNode !== overlayShell) overlayShell.appendChild(settingsBody);
  }
}

function selectLayout4MoreSettingsTab(tab, explicitSection) {
  const normalized = ["programs", "general", "diagnostics", "restart"].includes(tab) ? tab : "programs";
  l4MoreSettingsTab = normalized;
  for (const b of $$("#l4-more-settings-tabs [data-l4-ssec]")) {
    const active = b.dataset.l4Ssec === normalized;
    b.classList.toggle("on", active);
    b.setAttribute("aria-selected", active ? "true" : "false");
  }
  const host = $("#l4-more-settings-host");
  const restartPanel = $("#l4-more-restart-panel");
  if (normalized === "restart") {
    if (host) host.hidden = true;
    if (restartPanel) restartPanel.hidden = false;
    renderLayout4MoreRestartPanel();
    return;
  }
  if (host) host.hidden = false;
  if (restartPanel) restartPanel.hidden = true;
  if (normalized === "programs") {
    selectSettingsSection("programs");
  } else if (normalized === "diagnostics") {
    selectSettingsSection("details");
  } else {
    const targetSec = explicitSection === "appearance" ? "appearance" : "host";
    selectSettingsSection(targetSec);
    // General is one page here: updates, and below them theme and "Back to the old view", which have no tab of their own
    for (const s of $$("#settings-content .ssec")) if (["host", "appearance"].includes(s.dataset.ssec)) s.classList.add("on");
    if (targetSec === "appearance") {
      const sec = $("#settings-content .ssec[data-ssec='appearance']");
      if (sec && sec.scrollIntoView) sec.scrollIntoView({ block: "start" });
    }
  }
}

function renderLayout4MoreRestartPanel() {
  const rows = $("#l4-more-restart-rows");
  if (!rows) return;
  const againRow = $("#setup-again-row");
  const wdToggle = $("#setup-watchdog-toggle");
  const asToggle = $("#setup-autostart-toggle");
  const statusText = (sel) => (($(sel) || {}).textContent || "").trim() || "Checking…";
  const cards = [];
  if (againRow && !againRow.hidden) {
    const againBtn = $("#setup-again-open");
    cards.push(
      domEl("div", { class: "l4-acct-row" },
        domEl("div", { class: "l4-acct-row-info" },
          domEl("div", { class: "l4-acct-row-title", text: "Open chats again after a restart" }),
          domEl("div", { class: "muted hint-text", text: "Pick which local chats reopen after your computer restarts." })
        ),
        domEl("button", {
          class: "btn btn-sm",
          type: "button",
          text: (againBtn && againBtn.textContent) || "Choose chats…",
          onclick: () => openAgainModal(),
        })
      )
    );
  }
  if (wdToggle) {
    cards.push(
      domEl("div", { class: "l4-acct-row" },
        domEl("div", { class: "l4-acct-row-info" },
          domEl("div", { class: "l4-acct-row-title", text: "Keep cells running" }),
          domEl("div", { class: "muted fact-text", text: statusText("#setup-watchdog-status") })
        ),
        domEl("button", {
          class: "btn btn-sm",
          type: "button",
          text: "Open This computer",
          onclick: () => switchView("home"),
        })
      )
    );
  }
  if (asToggle) {
    cards.push(
      domEl("div", { class: "l4-acct-row" },
        domEl("div", { class: "l4-acct-row-info" },
          domEl("div", { class: "l4-acct-row-title", text: "Start at sign-in" }),
          domEl("div", { class: "muted fact-text", text: statusText("#setup-autostart-status") })
        ),
        domEl("button", {
          class: "btn btn-sm",
          type: "button",
          text: "Manage on This computer",
          onclick: () => switchView("home"),
        })
      )
    );
  }
  if (!cards.length) {
    cards.push(domEl("div", { class: "muted hint-text", text: "Manage restart behavior in This computer." }));
  }
  rows.replaceChildren(...cards);
}

function renderLayout4AccountInline() {
  const wrap = $("#l4-account-inline");
  if (!wrap) return;
  const on = layout4Enabled();
  wrap.hidden = !on;
  if (!on) return;

  const signedIn = snap ? isSignedIn(snap.me) : null;
  const inProg = !!(loginState && loginState.in_progress);
  const usage = (w1cUsageOverride && typeof w1cUsageOverride === "object") ? w1cUsageOverride : ((snap && snap.usage) || {});
  const plan = (usage.mesh_plan || {}).plan_name || usage.plan || "";
  const ident = snap ? accountIdentity(snap.me) : "";

  const pill = $("#l4-acct-status-pill");
  const idEl = $("#l4-acct-identity");
  const subEl = $("#l4-acct-plan-sub");
  const actEl = $("#l4-acct-auth-actions");
  const billEl = $("#l4-acct-billing-summary");
  const logoutAllBtn = $("#l4-acct-logout-all");
  const savedCard = $("#l4-acct-saved-card");

  if (logoutAllBtn) logoutAllBtn.disabled = !!logoutBusy;
  if (savedCard) savedCard.hidden = !SAVED_BACKUP_UI_ENABLED;

  if (signedIn === null) {
    if (pill) { pill.textContent = "Checking…"; pill.className = "pill pill-dim"; }
    if (idEl) idEl.textContent = "Checking a4sx…";
    if (subEl) subEl.textContent = "Checking sign-in status…";
    if (actEl) actEl.replaceChildren();
    if (billEl) billEl.textContent = "Checking plan details…";
  } else if (signedIn) {
    if (pill) { pill.textContent = "Signed in"; pill.className = "pill pill-ok"; }
    if (idEl) idEl.textContent = ident || "Signed in";
    if (subEl) subEl.textContent = plan ? `Current plan: ${plan}` : "Connected to your a4sx account";
    if (actEl) {
      actEl.replaceChildren(
        logoutBusy
          ? domEl("span", { class: "act-busy", text: "Signing out…" })
          : domEl("button", { class: "btn btn-sm btn-danger-outline", dataset: { acct: "logout" }, type: "button", text: "Sign out" })
      );
    }
    if (billEl) {
      billEl.textContent = plan ? `Plan: ${plan}` : "Manage your plan, subscriptions, and invoices on the website.";
    }
  } else {
    if (pill) { pill.textContent = inProg ? "Signing in" : "Signed out"; pill.className = "pill " + (inProg ? "pill-accent" : "pill-warn"); }
    if (idEl) idEl.textContent = inProg ? "Waiting for browser approval" : "Not signed in";
    if (subEl) subEl.textContent = "Sign in via your browser to sync meshes, traffic rules, invites, and cells.";
    if (actEl) {
      actEl.replaceChildren(
        inProg
          ? domEl("button", { class: "btn btn-sm", dataset: { acct: "cancel-login" }, type: "button", text: "Cancel sign-in" })
          : domEl("button", { class: "btn btn-primary btn-sm", "data-signin": true, type: "button", text: "Sign in to a4sx" })
      );
    }
    if (billEl) billEl.textContent = "Sign in to view your current plan and billing receipts.";
  }
}

function renderLayout4ChatView() {
  const listEl = $("#l4-chat-list");
  if (!listEl) return;
  const savedBtn = $("#l4-chat-saved-btn");
  if (savedBtn) savedBtn.hidden = !SAVED_BACKUP_UI_ENABLED;

  const keyCard = $("#l4-chat-keypage-card");
  if (keyCard) {
    if (cellKeyPageStatus && cellKeyPageStatus.available && cellKeyPageServerHasPage()) {
      keyCard.hidden = false;
      keyCard.replaceChildren(
        domEl("div", { class: "card-heading compact" },
          domEl("div", null,
            domEl("h3", { text: "Cell chat" }),
            domEl("div", { class: "muted panel-row-sub", text: "Open your cells' chat page in your browser." })
          ),
          domEl("button", {
            class: "btn btn-sm btn-primary",
            type: "button",
            text: "Open cell chat ↗",
            onclick: () => openQuestionsKeyPage(),
          })
        )
      );
    } else {
      keyCard.hidden = true;
      keyCard.replaceChildren();
    }
  }

  const sessions = (snap && Array.isArray(snap.sessions)) ? snap.sessions : [];
  const cells = snap ? cellsOf(snap) : [];
  const items = [];
  const pres = presenceSnapshot();
  for (const c of cells) {
    const on = pres.isCellOnline(c, c), isRun = on === true;   // the same answer as in the list on the left
    items.push(
      domEl("button", {
        type: "button",
        class: "l4-chat-row",
        role: "listitem",
        onclick: () => {
          switchView("home");
          selectEntity({ kind: "cell", id: c.name, meshID: c.mesh_id || "" }, true);
        },
      },
        domEl("span", { class: isRun ? "dot good" : "dot", "aria-hidden": "true" }),
        domEl("span", { class: "l4-chat-row-main" },
          domEl("strong", { text: c.name }),
          domEl("span", { class: "muted fact-text", text: [isRun ? "Running cell" : on === null ? "Status unavailable" : "Stopped cell", c.mesh_name || c.mesh_id || "This computer"].filter(Boolean).join(" · ") })
        ),
        domEl("span", { class: "l4-more-chevron", "aria-hidden": "true", text: "›" })
      )
    );
  }
  for (const s of sessions) {
    if (s.cell) continue;
    const title = displaySessionTitle(s);
    items.push(
      domEl("button", {
        type: "button",
        class: "l4-chat-row",
        role: "listitem",
        onclick: () => {
          switchView("home");
          selectEntity({ kind: "session", id: s.session_id || title }, true);
        },
      },
        domEl("span", { class: "dot", "aria-hidden": "true" }),
        domEl("span", { class: "l4-chat-row-main" },
          domEl("strong", { text: title }),
          domEl("span", { class: "muted fact-text", text: [s.harness ? harnessLabel(kindOf(s.harness, s.name), s.harness) : "Chat", "Not in a mesh"].join(" · ") })
        ),
        domEl("span", { class: "l4-more-chevron", "aria-hidden": "true", text: "›" })
      )
    );
  }
  if (!items.length) {
    listEl.replaceChildren(
      domEl("div", { class: "empty-card" },
        domEl("div", { text: "No chat is open on this computer right now." }),
        domEl("div", { class: "muted hint-text mt-6", text: "Saved chats are in the list on the left. Open a chat in Claude Code, Antigravity, or Cursor, or click + Add a chat." })
      )
    );
    return;
  }
  listEl.replaceChildren(...items);
}

function renderLayout4MoreView() {
  if (!layout4Enabled()) return;
  mountLayout4SettingsInline(true);
  selectLayout4MoreSettingsTab(l4MoreSettingsTab);
  syncLayout4VersionAbout();
  if (!hostStatusLoaded) loadHostStatus();
  loadAutostart();
  loadExperimentalUpdates();
  updateDataInfo();
}

const L4_PEER_FILTER_MIN_CELLS = 10;
const L4_HELLO_DISMISSED_KEY = "a4sx.ui.helloTipDismissed.v1";
const l4HelloDismissedMem = new Set();
let l4PeerFiltersExpanded = false;
let l4PeerFilterMeshID = "";

function formatLayout4MeshMemberCount(count) {
  const n = Number(count) || 0;
  return layout4Enabled() ? plural(n, "person", "people") : plural(n, "member");
}

function syncLayout4RailCellsHeader(totalCount, onlineText) {
  const titleEl = $("#l4-rail-cells-title");
  const onlineEl = $("#l4-rail-cells-online");
  if (titleEl) {
    titleEl.textContent = typeof totalCount === "number" ? `MESH CELLS · ${totalCount}` : "MESH CELLS";
  }
  if (onlineEl) {
    onlineEl.textContent = onlineText || "";
    onlineEl.hidden = !onlineText;
  }
}

function syncLayout4VersionAbout() {
  const aboutMeta = $("#l4-more-about-meta");
  if (!aboutMeta) return;
  const appVer = (typeof updateState !== "undefined" && updateState && updateState.app_version) || (info && info.app_version) || "dev";
  aboutMeta.textContent = `a4sx Mesh ${appVer}`;
}

function setLayout4MeshOverflowOpen(open) {
  const btn = $("#l4-mesh-overflow-btn");
  const menu = $("#l4-mesh-overflow-menu");
  if (!btn || !menu) return;
  const show = Boolean(open) && layout4Enabled();
  menu.hidden = !show;
  btn.setAttribute("aria-expanded", show ? "true" : "false");
}

function triggerLayout4MeshOverflowAction(action) {
  setLayout4MeshOverflowOpen(false);
  if (action === "join") {
    openJoinMeshModal();
  } else if (action === "invite") {
    const meshes = meshesOf(snap);
    if (!meshSel && meshes.length) meshSel = meshes[0].mesh_id;
    switchMeshSubTab("invites");
    renderMesh();
    const emailEl = $("#invite-email");
    if (emailEl && typeof emailEl.focus === "function") emailEl.focus();
  } else if (action === "web") {
    openHttpsURL(meshPageURL(meshSel));
  }
}

function syncLayout4PeerFilterBar(totalCellCount, meshID) {
  const bar = $("#peer-filter-bar");
  const toggle = $("#l4-peer-filter-toggle");
  const drawer = $("#l4-peer-filter-drawer");
  const meta = $("#peer-count-meta");
  if (!layout4Enabled()) {
    l4PeerFiltersExpanded = false;
    if (bar) bar.hidden = false;
    if (toggle) {
      toggle.hidden = true;
      toggle.setAttribute("aria-expanded", "false");
      toggle.classList.remove("on");
    }
    if (drawer) drawer.hidden = false;
    if (meta) meta.hidden = false;
    return;
  }
  const mid = String(meshID || "");
  if (mid !== l4PeerFilterMeshID) {
    l4PeerFilterMeshID = mid;
    l4PeerFiltersExpanded = false;
  }
  // a filter that is set stays visible, or a small mesh looks empty and nothing says why
  const filtering = Boolean(peerFilter) || peerStatusFilter !== "all" || peerOwnerFilter !== "all";
  const showBar = (Number(totalCellCount) || 0) >= L4_PEER_FILTER_MIN_CELLS || filtering;
  if (!showBar) {
    l4PeerFiltersExpanded = false;
    if (bar) bar.hidden = true;
    if (toggle) {
      toggle.hidden = true;
      toggle.setAttribute("aria-expanded", "false");
      toggle.classList.remove("on");
    }
    if (drawer) drawer.hidden = true;
    if (meta) meta.hidden = true;
    return;
  }
  if (bar) bar.hidden = false;
  if (toggle) {
    toggle.hidden = false;
    toggle.setAttribute("aria-expanded", l4PeerFiltersExpanded ? "true" : "false");
    toggle.classList.toggle("on", l4PeerFiltersExpanded);
  }
  if (drawer) drawer.hidden = !l4PeerFiltersExpanded;
  if (meta) meta.hidden = false;
}

function toggleLayout4PeerFilters(force) {
  if (!layout4Enabled()) return;
  l4PeerFiltersExpanded = typeof force === "boolean" ? force : !l4PeerFiltersExpanded;
  const toggle = $("#l4-peer-filter-toggle");
  const drawer = $("#l4-peer-filter-drawer");
  if (toggle) {
    toggle.setAttribute("aria-expanded", l4PeerFiltersExpanded ? "true" : "false");
    toggle.classList.toggle("on", l4PeerFiltersExpanded);
  }
  if (drawer) drawer.hidden = !l4PeerFiltersExpanded;
}

function readDismissedHelloMeshes() {
  const out = new Set(l4HelloDismissedMem);
  try {
    if (typeof localStorage !== "undefined" && localStorage) {
      const raw = localStorage.getItem(L4_HELLO_DISMISSED_KEY);
      if (raw) {
        const arr = JSON.parse(raw);
        if (Array.isArray(arr)) {
          for (const id of arr) if (id) out.add(String(id));
        }
      }
    }
  } catch {}
  return out;
}

function isHelloTipDismissed(meshID) {
  if (!meshID) return false;
  return readDismissedHelloMeshes().has(String(meshID));
}

function dismissHelloTip(meshID) {
  const key = String(meshID || "__all__");
  const set = readDismissedHelloMeshes();
  set.add(key);
  l4HelloDismissedMem.add(key);
  try {
    if (typeof localStorage !== "undefined" && localStorage) {
      localStorage.setItem(L4_HELLO_DISMISSED_KEY, JSON.stringify([...set]));
    }
  } catch {}
  const tipBox = $("#first-message-tip");
  if (tipBox) tipBox.hidden = true;
}

function meshHasCarriedMessages(meshID, meshObj, peerCells, snapData, liveData) {
  if (meshObj && typeof meshObj === "object") {
    for (const k of ["message_count", "messages_total", "total_messages", "messages_1h", "msg_count"]) {
      if ((Number(meshObj[k]) || 0) > 0) return true;
    }
    if (meshObj.has_messages === true || (typeof meshObj.last_message_at === "string" && meshObj.last_message_at.trim() !== "")) {
      return true;
    }
  }
  const cellNames = new Set(
    (Array.isArray(peerCells) ? peerCells : [])
      .map((c) => (c && c.name ? String(c.name).toLowerCase() : ""))
      .filter(Boolean)
  );
  if (liveData && typeof liveData === "object") {
    if (liveData.hour) {
      const h = liveData.hour;
      if ((Number(h.delivered) || 0) + (Number(h.sent) || 0) + (Number(h.in) || 0) + (Number(h.out) || 0) > 0) return true;
    }
    if (Array.isArray(liveData.recent)) {
      const hasEv = liveData.recent.some((ev) => {
        if (!ev) return false;
        const isMsg = ev.kind === "delivered" || ev.kind === "sent" || ev.op === "msg";
        if (!isMsg) return false;
        if (meshID && ev.mesh_id && ev.mesh_id !== meshID) return false;
        if (cellNames.size > 0 && ev.cell && !cellNames.has(String(ev.cell).toLowerCase())) return false;
        return true;
      });
      if (hasEv) return true;
    }
    if (liveData.cell_hour && typeof liveData.cell_hour === "object") {
      for (const [cname, ch] of Object.entries(liveData.cell_hour)) {
        if (cellNames.size > 0 && !cellNames.has(String(cname).toLowerCase())) continue;
        if (ch && ((Number(ch.delivered) || 0) + (Number(ch.sent) || 0) + (Number(ch.in) || 0) + (Number(ch.out) || 0) > 0)) return true;
      }
    }
    if (liveData.proxies && typeof liveData.proxies === "object") {
      for (const [cname, ps] of Object.entries(liveData.proxies)) {
        if (cellNames.size > 0 && !cellNames.has(String(cname).toLowerCase())) continue;
        const ctr = ps && ps.counters;
        if (ctr && ((Number(ctr.msgs_in) || 0) + (Number(ctr.msgs_out) || 0) + (Number(ctr.delivered) || 0) + (Number(ctr.sent) || 0) > 0)) return true;
      }
    }
  }
  if (snapData && typeof snapData === "object") {
    if (snapData.flows && typeof snapData.flows === "object") {
      for (const [cname, f] of Object.entries(snapData.flows)) {
        if (cellNames.size > 0 && !cellNames.has(String(cname).toLowerCase())) continue;
        if (!f || typeof f !== "object") continue;
        if ((Number(f.msgs_in) || 0) + (Number(f.msgs_out) || 0) + (Number(f.messages) || 0) + (Number(f.sent) || 0) + (Number(f.delivered) || 0) + (Number(f.total) || 0) + (Number(f.count) || 0) > 0) {
          return true;
        }
        if (Array.isArray(f.peers) && f.peers.some((p) => p && ((Number(p.messages) || 0) + (Number(p.msgs) || 0) + (Number(p.sent) || 0) + (Number(p.delivered) || 0) + (Number(p.count) || 0) > 0))) {
          return true;
        }
        if (Array.isArray(f.edges) && f.edges.length > 0) return true;
      }
    }
    if (snapData.proxies && typeof snapData.proxies === "object") {
      for (const [cname, ps] of Object.entries(snapData.proxies)) {
        if (cellNames.size > 0 && !cellNames.has(String(cname).toLowerCase())) continue;
        const ctr = ps && ps.counters;
        if (ctr && ((Number(ctr.msgs_in) || 0) + (Number(ctr.msgs_out) || 0) + (Number(ctr.delivered) || 0) + (Number(ctr.sent) || 0) > 0)) return true;
      }
    }
    if (snapData.traffic && typeof snapData.traffic === "object") {
      if ((Number(snapData.traffic.total_messages) || 0) > 0) return true;
      if (Array.isArray(snapData.traffic.routes) && snapData.traffic.routes.some((r) => r && ((Number(r.sent) || 0) + (Number(r.delivered) || 0) + (Number(r.messages) || 0) + (Number(r.count) || 0) > 0))) {
        return true;
      }
    }
  }
  return false;
}

function renderFirstMessageTip(meshID, meshObj, peerCells, snapData, liveData) {
  const tipBox = $("#first-message-tip");
  const tipText = $("#first-message-tip-text");
  if (!tipBox || !tipText) return;
  const onlineCells = (Array.isArray(peerCells) ? peerCells : []).filter((c) => c && c.presence === "online" && c.name);
  if (onlineCells.length < 2 || isHelloTipDismissed(meshID) || meshHasCarriedMessages(meshID, meshObj, peerCells, snapData, liveData)) {
    tipBox.hidden = true;
    return;
  }
  const a = onlineCells[0].name;
  const b = onlineCells[1].name;
  tipText.replaceChildren(
    domEl("strong", { text: `Ask ${a} to say hello to ${b}.` })
  );
  tipBox.hidden = false;
}

function syncLayout4NavState() {
  const activeView = currentView === "saved" ? "chat" : currentView;
  for (const b of $$("#l4-primary-nav .l4-rail-btn, #l4-bottom-nav .l4-bnav-btn")) {
    const target = b.dataset.l4View;
    const isNarrowMoreSub = b.classList.contains("l4-bnav-btn") && target === "more" && (activeView === "home" || activeView === "traffic");
    const on = target === activeView || isNarrowMoreSub;
    b.classList.toggle("on", on);
    if (on) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  }
}

function syncLayout4NarrowBackBar() {
  const bar = $("#l4-narrow-back-bar");
  const lbl = $("#l4-narrow-back-label");
  const titleEl = $("#l4-narrow-bar-title");
  if (!bar) return;
  const isNarrow = layout4Enabled() && typeof window !== "undefined" && window.innerWidth < 540;
  if (!isNarrow) {
    bar.hidden = true;
    return;
  }
  const chatDetail = $("#cs-chat-detail");
  const chatDetailOpen = Boolean(chatDetail && !chatDetail.hidden);
  const inspOpen = Boolean(overlayInspectorOpen);
  const isMoreSubView = currentView === "home" || currentView === "traffic";
  const showBack = chatDetailOpen || inspOpen || isMoreSubView;
  bar.hidden = !showBack;
  if (!showBack) return;
  if (chatDetailOpen) {
    if (lbl) lbl.textContent = "Chat";
    if (titleEl) titleEl.textContent = "Conversation";
  } else if (inspOpen) {
    if (lbl) lbl.textContent = "Back";
    if (titleEl) titleEl.textContent = "Details";
  } else if (isMoreSubView) {
    if (lbl) lbl.textContent = "More";
    if (titleEl) titleEl.textContent = currentView === "traffic" ? "Traffic" : "This computer";
  } else {
    if (lbl) lbl.textContent = "Back";
    if (titleEl) titleEl.textContent = ($("#topbar-title") && $("#topbar-title").textContent) || "";
  }
}

function applyLayout4Mode() {
  const on = layout4Enabled();
  if (document.documentElement) {
    document.documentElement.classList.toggle("layout4", on);
    if (on) document.documentElement.dataset.layout4 = "1";
    else delete document.documentElement.dataset.layout4;
  }
  if (document.body) {
    document.body.classList.toggle("layout4", on);
    if (on) document.body.dataset.layout4 = "1";
    else delete document.body.dataset.layout4;
  }

  const railNav = $("#l4-primary-nav");
  if (railNav) railNav.hidden = !on;
  const bottomNav = $("#l4-bottom-nav");
  if (bottomNav) bottomNav.hidden = !on;
  const overflowWrap = $("#l4-mesh-overflow-wrap");
  if (overflowWrap) overflowWrap.hidden = !on;
  setLayout4MeshOverflowOpen(false);
  l4PeerFiltersExpanded = false;
  syncLayout4VersionAbout();
  syncPrimaryActionEmphasis();
  const chatView = $("#view-chat");
  if (chatView) {
    chatView.hidden = !on;
    if (!on) chatView.classList.remove("on");
  }
  const moreView = $("#view-more");
  if (moreView) {
    moreView.hidden = !on;
    if (!on) moreView.classList.remove("on");
  }

  for (const id of ["#msub-tab-approvals", "#msub-tab-invites", "#msub-tab-discover"]) {
    const el = $(id);
    if (el) el.hidden = on;
  }

  mountLayout4SettingsInline(on);
  applySidebarListVisibility();
  syncLayout4NavState();
  syncLayout4NarrowBackBar();
  renderLayout4AccountInline();

  if (on) {
    ensureLayout4PeopleBadgeEl();
    switchMeshSubTab(meshSubTab);
    updateApprovalsBadge();
    if (!l4InitializedOnce) {
      l4InitializedOnce = true;
      if (currentView === "home" && !selectedItem && snap && isSignedIn(snap.me) && meshesOf(snap).length > 0) {
        switchView("mesh");
      }
    }
  } else {
    syncLayout4PeopleBadge(0);
    renderLayout4NeedsAnswerBox("");
    if (currentView === "chat" || currentView === "more") {
      switchView("home");
    }
  }
}

for (const b of $$("#l4-primary-nav .l4-rail-btn, #l4-bottom-nav .l4-bnav-btn")) {
  b.onclick = () => {
    const target = b.dataset.l4View;
    if (target) switchView(target);
  };
}
if ($("#l4-rail-add-cell")) {
  $("#l4-rail-add-cell").onclick = () => openCreateCellModal(meshSel || "");
}
if ($("#l4-rail-add-chat")) {
  $("#l4-rail-add-chat").onclick = () => openAddChatModal(meshSel || "");
}
if ($("#l4-narrow-back-btn")) {
  $("#l4-narrow-back-btn").onclick = () => {
    const detailEl = $("#cs-chat-detail");
    if (detailEl && !detailEl.hidden && typeof window.A4SXCloseChatDetail === "function") {
      window.A4SXCloseChatDetail();
      syncLayout4NarrowBackBar();
      return;
    }
    if (overlayInspectorOpen) {
      closeOverlayDrawers();
      syncLayout4NarrowBackBar();
      return;
    }
    if (currentView === "home" || currentView === "traffic") {
      switchView("more");
      return;
    }
    if (navIndex > 0) {
      navIndex--;
      applyNavHistoryEntry(navHistory[navIndex]);
      syncLayout4NarrowBackBar();
      return;
    }
    switchView("mesh");
  };
}
if ($("#l4-acct-keys-web")) {
  $("#l4-acct-keys-web").onclick = () => openHttpsURL(webBaseURL() + "/account");
}
if ($("#l4-acct-billing-web")) {
  $("#l4-acct-billing-web").onclick = () => openHttpsURL(webBaseURL() + "/account#billing");
}
if ($("#l4-acct-open-saved")) {
  $("#l4-acct-open-saved").onclick = () => switchView("saved");
}
if ($("#l4-chat-saved-btn")) {
  $("#l4-chat-saved-btn").onclick = () => switchView("saved");
}
if ($("#l4-chat-add-btn")) {
  $("#l4-chat-add-btn").onclick = () => openAddChatModal(meshSel || "");
}
if ($("#l4-more-go-home")) {
  $("#l4-more-go-home").onclick = () => switchView("home");
}
if ($("#l4-more-go-traffic")) {
  $("#l4-more-go-traffic").onclick = () => switchView("traffic");
}
if ($("#l4-more-settings-tabs")) {
  $("#l4-more-settings-tabs").onclick = (e) => {
    const btn = e.target.closest("button[data-l4-ssec]");
    if (!btn) return;
    selectLayout4MoreSettingsTab(btn.dataset.l4Ssec);
  };
}
if ($("#l4-more-open-web")) {
  $("#l4-more-open-web").onclick = () => openHttpsURL(webBaseURL());
}
if ($("#l4-more-open-guide")) {
  $("#l4-more-open-guide").onclick = () => openHttpsURL(webBaseURL() + "/guide");
}
if ($("#l4-mesh-overflow-btn")) {
  $("#l4-mesh-overflow-btn").onclick = (e) => {
    e.stopPropagation();
    const menu = $("#l4-mesh-overflow-menu");
    setLayout4MeshOverflowOpen(Boolean(menu && menu.hidden));
  };
}
if ($("#l4-mesh-overflow-menu")) {
  $("#l4-mesh-overflow-menu").onclick = (e) => {
    const item = e.target.closest("[data-l4-mesh-ov]");
    if (!item) return;
    triggerLayout4MeshOverflowAction(item.dataset.l4MeshOv);
  };
}
if ($("#l4-peer-filter-toggle")) {
  $("#l4-peer-filter-toggle").onclick = () => toggleLayout4PeerFilters();
}
if ($("#first-message-tip-close")) {
  $("#first-message-tip-close").onclick = () => dismissHelloTip(meshSel || "__all__");
}
if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
  document.addEventListener("click", (e) => {
    const menu = $("#l4-mesh-overflow-menu");
    if (!menu || menu.hidden) return;
    const wrap = $("#l4-mesh-overflow-wrap");
    if (wrap && !wrap.contains(e.target)) setLayout4MeshOverflowOpen(false);
  });
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    const menu = $("#l4-mesh-overflow-menu");
    if (menu && !menu.hidden) {
      e.preventDefault();
      e.stopPropagation();
      setLayout4MeshOverflowOpen(false);
      const btn = $("#l4-mesh-overflow-btn");
      if (btn && typeof btn.focus === "function") btn.focus();
    }
  });
}
if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
  window.addEventListener("resize", () => syncLayout4NarrowBackBar());
}
// ---- Layout 4 structural shell (A4SX_APP_LAYOUT4=1): end
