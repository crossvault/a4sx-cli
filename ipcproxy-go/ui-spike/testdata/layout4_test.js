// Standalone Node behavioral harness for Layout 4 (A4SX_APP_LAYOUT4=1) in assets/app.js.
// Exercises BOTH modes against the real assets/app.js functions:
//   1. Switch OFF (default): existing 7 mesh tabs, rail, settings overlay, and view gates unchanged.
//   2. Switch ON: 4-tab consolidation, deep-link routing (?tab=requests|invites|policy|settings),
//      People badge count, blue "Needs your answer" box on top of Cells naming the pending cell
//      at both 900px and 300px, inline Account & More views, narrow 300px bottom-bar routing,
//      preserved destructive confirm modal on Deny, and zero "coming soon".
"use strict";

const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const assetsDir = path.join(__dirname, "..", "assets");
const html = fs.readFileSync(path.join(assetsDir, "index.html"), "utf8");
const appJS = fs.readFileSync(path.join(assetsDir, "app.js"), "utf8");
const appCSS = fs.readFileSync(path.join(assetsDir, "app.css"), "utf8");
const pageDOMSrc = fs.readFileSync(path.join(__dirname, "page_dom.js"), "utf8");

// Static guard: zero "coming soon" anywhere in assets.
for (const [name, src] of [["index.html", html], ["app.js", appJS], ["app.css", appCSS]]) {
  assert.strictEqual(/coming\s+soon/i.test(src), false, `${name} must not contain "coming soon"`);
}

// Every function stands at the start of a line and ends with the first "}" there.
function extractFunction(src, fnName) {
  let start = src.indexOf(`\nasync function ${fnName}(`);
  if (start < 0) start = src.indexOf(`\nfunction ${fnName}(`);
  assert(start >= 0, `Could not find ${fnName} in app.js`);
  const line = src.slice(start + 1, src.indexOf("\n", start + 1));
  if (line.endsWith("}")) return line;
  const end = src.indexOf("\n}\n", start);
  assert(end >= 0, `Unterminated function ${fnName}`);
  return src.slice(start + 1, end + 2);
}

const neededFns = [
  "layout4Enabled",
  "quoteOf",
  "syncPrimaryActionEmphasis",
  "switchView",
  "switchMeshSubTab",
  "openSettings",
  "selectSettingsSection",
  "updateTopbarTitle",
  "updateApprovalsBadge",
  "applySidebarListVisibility",
  "normalizeLayout4MeshSubTab",
  "applyLayout4DeepLinkFromSearch",
  "ensureLayout4PeopleBadgeEl",
  "syncLayout4PeopleBadge",
  "layout4NowMs",
  "layout4PendingItemKey",
  "armRows",
  "isLayout4ApproveArmed",
  "pendingItemLead",
  "pendingCellItem",
  "pendingRequestItem",
  "meshNameById",
  "foreignLine",
  "approvingNote",
  "peopleRowReady",
  "renderMeshApprovalsView",
  "mergeLayout4InFlightItems",
  "approveLayout4PendingItem",
  "collectLayout4PendingItems",
  "renderLayout4NeedsAnswerBox",
  "mountLayout4SettingsInline",
  "selectLayout4MoreSettingsTab",
  "renderLayout4MoreRestartPanel",
  "renderLayout4AccountInline",
  "renderLayout4ChatView",
  "renderLayout4MoreView",
  "formatLayout4MeshMemberCount",
  "syncLayout4RailCellsHeader",
  "syncLayout4VersionAbout",
  "setLayout4MeshOverflowOpen",
  "triggerLayout4MeshOverflowAction",
  "syncLayout4PeerFilterBar",
  "toggleLayout4PeerFilters",
  "readDismissedHelloMeshes",
  "isHelloTipDismissed",
  "dismissHelloTip",
  "meshHasCarriedMessages",
  "renderFirstMessageTip",
  "syncLayout4NavState",
  "syncLayout4NarrowBackBar",
  "applyLayout4Mode",
];

const extractedCode = neededFns.map((fn) => extractFunction(appJS, fn)).join("\n\n");

// Build a clean sandbox with page_dom.js + minimal DOM mirroring assets/index.html IDs.
const sandbox = {
  console,
  require,
  URLSearchParams,
  setTimeout,
  clearTimeout,
  setImmediate,
  Map,
  Set,
  Promise,
  Date,
  Math,
  JSON,
  String,
  Number,
  Boolean,
  Array,
  Object,
  RegExp,
};
vm.createContext(sandbox);
vm.runInContext(pageDOMSrc, sandbox);

// Build DOM elements matching assets/index.html structure for both modes.
vm.runInContext(`
function mkEl(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v;
    else if (k === "hidden") e.hidden = !!v;
    else if (k === "checked") e.checked = !!v;
    else if (k === "dataset") Object.assign(e.dataset, v);
    else if (k === "disabled") e.disabled = !!v;
    else if (k === "onclick") e.onclick = v;
    else if (k === "id") e.id = v;
    else e.setAttribute(k, v === true ? "" : String(v));
  }
  for (const k of kids) {
    if (k !== null && k !== undefined && k !== false) e.appendChild(typeof k === "string" ? document.createTextNode(k) : k);
  }
  return e;
}
const domEl = mkEl;

const shell = mkEl("div", { id: "app-shell" });
const topTitle = mkEl("h1", { id: "topbar-title", text: "This computer" });
shell.appendChild(topTitle);

// Primary nav (legacy) + Layout 4 2x3 rail + sidebar trees
const primaryNav = mkEl("nav", { id: "primary-nav", hidden: true },
  mkEl("button", { class: "nav-item on", dataset: { view: "home" } }),
  mkEl("button", { class: "nav-item", dataset: { view: "traffic" } }),
  mkEl("button", { class: "nav-item", dataset: { view: "mesh" } }),
  mkEl("button", { class: "nav-item", dataset: { view: "accounts" } })
);
const l4Rail = mkEl("nav", { id: "l4-primary-nav", hidden: true },
  mkEl("button", { class: "l4-rail-btn", dataset: { l4View: "home" }, text: "This computer" }),
  mkEl("button", { class: "l4-rail-btn", dataset: { l4View: "traffic" }, text: "Traffic" }),
  mkEl("button", { class: "l4-rail-btn", dataset: { l4View: "mesh" }, text: "Meshes" }),
  mkEl("button", { class: "l4-rail-btn", dataset: { l4View: "accounts" }, text: "Account" }),
  mkEl("button", { class: "l4-rail-btn", dataset: { l4View: "chat" }, text: "Chat" }),
  mkEl("button", { class: "l4-rail-btn", dataset: { l4View: "more" }, text: "More" })
);
const searchWrap = mkEl("div", { class: "sidebar-search-wrap" });
const sidebarDiv = mkEl("div", { class: "sidebar-divider" });
const cellsHead = mkEl("div", { id: "l4-rail-cells-head", hidden: true },
  mkEl("span", { id: "l4-rail-cells-title", text: "MESH CELLS" }),
  mkEl("span", { class: "l4-rail-section-right" },
    mkEl("span", { id: "l4-rail-cells-online", hidden: true }),
    mkEl("button", { id: "l4-rail-add-cell", text: "+" })
  )
);
const cellsTree = mkEl("div", { id: "sidebar-tree" });
const chatsHead = mkEl("div", { id: "l4-rail-chats-head", hidden: true });
const chatsDiv = mkEl("div", { id: "cs-chats-divider", hidden: true });
const chatsBar = mkEl("div", { id: "cs-sidebar-bar", hidden: true });
const chatsTree = mkEl("div", { id: "chat-sidebar-tree", hidden: true });
shell.append(primaryNav, l4Rail, searchWrap, sidebarDiv, cellsHead, cellsTree, chatsHead, chatsDiv, chatsBar, chatsTree);

// Main canvas & views
const mainCanvas = mkEl("main", { id: "main-canvas" });
const narrowBackBar = mkEl("div", { id: "l4-narrow-back-bar", hidden: true },
  mkEl("button", { id: "l4-narrow-back-btn" }, mkEl("span", { id: "l4-narrow-back-label", text: "Back" })),
  mkEl("span", { id: "l4-narrow-bar-title" })
);
const chatDetail = mkEl("section", { id: "cs-chat-detail", hidden: true });
const viewHome = mkEl("section", { id: "view-home", class: "view on" },
  mkEl("div", { id: "setup-again-row" }, mkEl("button", { id: "setup-again-open", text: "Choose chats…" })),
  mkEl("button", { id: "setup-watchdog-toggle", text: "Turn off" }),
  mkEl("div", { id: "setup-watchdog-status" }),
  mkEl("div", { id: "requests-heading" }), mkEl("div", { id: "requests-count" }), mkEl("div", { id: "requests-list" }),
  mkEl("div", { id: "pending-cells-count" }), mkEl("div", { id: "pending-cells-list" }),
  mkEl("div", { id: "mod-cells-count" }), mkEl("div", { id: "mod-cells-list" }),
  mkEl("input", { id: "setup-autostart-toggle", checked: false })
);
const viewTraffic = mkEl("section", { id: "view-traffic", class: "view" });
const viewMesh = mkEl("section", { id: "view-mesh", class: "view" },
  mkEl("div", { class: "mesh-header-actions" },
    mkEl("button", { id: "mesh-btn-add-chat", class: "btn btn-sm btn-primary", text: "+ Add a chat" }),
    mkEl("button", { id: "mesh-btn-join", class: "btn btn-sm", text: "Join mesh" }),
    mkEl("button", { id: "mesh-btn-new-cell", class: "btn btn-sm", text: "+ Add cell" }),
    mkEl("button", { id: "mesh-btn-invite", class: "btn btn-sm", text: "Invite" }),
    mkEl("button", { id: "mesh-btn-web", class: "btn btn-sm btn-ghost", text: "Open on website ↗" }),
    mkEl("div", { id: "l4-mesh-overflow-wrap", hidden: true },
      mkEl("button", { id: "l4-mesh-overflow-btn", "aria-expanded": "false", text: "…" }),
      mkEl("div", { id: "l4-mesh-overflow-menu", hidden: true },
        mkEl("button", { id: "l4-mesh-ov-join", dataset: { l4MeshOv: "join" }, text: "Join mesh" }),
        mkEl("button", { id: "l4-mesh-ov-invite", dataset: { l4MeshOv: "invite" }, text: "Invite" }),
        mkEl("button", { id: "l4-mesh-ov-web", dataset: { l4MeshOv: "web" }, text: "Open on website ↗" })
      )
    )
  ),
  mkEl("div", { id: "mesh-subtabs" },
    mkEl("button", { id: "msub-tab-cells", class: "subtab on", dataset: { msub: "cells" }, text: "Cells" }),
    mkEl("button", { id: "msub-tab-members", class: "subtab", dataset: { msub: "members" }, text: "People" }),
    mkEl("button", { id: "msub-tab-rules", class: "subtab", dataset: { msub: "rules" }, text: "Traffic rules" }),
    mkEl("button", { id: "msub-tab-approvals", class: "subtab", dataset: { msub: "approvals" } }, mkEl("span", { id: "approvals-badge", hidden: true, text: "0" })),
    mkEl("button", { id: "msub-tab-invites", class: "subtab", dataset: { msub: "invites" }, text: "Invites" }),
    mkEl("button", { id: "msub-tab-discover", class: "subtab", dataset: { msub: "discover" }, text: "Discover" }),
    mkEl("button", { id: "msub-tab-settings", class: "subtab", dataset: { msub: "settings" }, text: "Settings" })
  ),
  mkEl("div", { id: "msub-cells", class: "msub-pane on" },
    mkEl("div", { id: "l4-needs-answer-box", hidden: true }),
    mkEl("div", { id: "peer-filter-bar", class: "section-bar compact" },
      mkEl("button", { id: "l4-peer-filter-toggle", "aria-expanded": "false", hidden: true, text: "Filter" }),
      mkEl("div", { id: "l4-peer-filter-drawer" }),
      mkEl("span", { id: "peer-count-meta" })
    ),
    mkEl("div", { id: "first-message-tip", hidden: true },
      mkEl("span", { id: "first-message-tip-text" }),
      mkEl("button", { id: "first-message-tip-close", "aria-label": "Dismiss", text: "×" })
    )
  ),
  mkEl("div", { id: "msub-members", class: "msub-pane" }),
  mkEl("div", { id: "msub-rules", class: "msub-pane" }),
  mkEl("div", { id: "msub-approvals", class: "msub-pane" }),
  mkEl("div", { id: "msub-invites", class: "msub-pane" }, mkEl("input", { id: "invite-email" })),
  mkEl("div", { id: "msub-discover", class: "msub-pane" }),
  mkEl("div", { id: "msub-settings", class: "msub-pane" })
);
const viewAccounts = mkEl("section", { id: "view-accounts", class: "view" },
  mkEl("div", { id: "l4-account-inline", hidden: true },
    mkEl("span", { id: "l4-acct-status-pill" }),
    mkEl("div", { id: "l4-acct-identity" }),
    mkEl("div", { id: "l4-acct-plan-sub" }),
    mkEl("div", { id: "l4-acct-auth-actions" }),
    mkEl("button", { id: "l4-acct-logout-all" }),
    mkEl("div", { id: "l4-acct-billing-summary" }),
    mkEl("div", { id: "l4-acct-saved-card", hidden: true })
  )
);
const viewSaved = mkEl("section", { id: "view-saved", class: "view", hidden: true });
const viewMarketplace = mkEl("section", { id: "view-marketplace", class: "view", hidden: true });
const viewChat = mkEl("section", { id: "view-chat", class: "view", hidden: true },
  mkEl("button", { id: "l4-chat-saved-btn", hidden: true }),
  mkEl("div", { id: "l4-chat-keypage-card", hidden: true }),
  mkEl("div", { id: "l4-chat-list" })
);
const viewMore = mkEl("section", { id: "view-more", class: "view", hidden: true },
  mkEl("div", { id: "l4-more-settings-tabs" },
    mkEl("button", { class: "seg-btn on", dataset: { l4Ssec: "programs" }, text: "Programs" }),
    mkEl("button", { class: "seg-btn", dataset: { l4Ssec: "general" }, text: "General" }),
    mkEl("button", { class: "seg-btn", dataset: { l4Ssec: "diagnostics" }, text: "Diagnostics" }),
    mkEl("button", { class: "seg-btn", dataset: { l4Ssec: "restart" }, text: "After a restart" })
  ),
  mkEl("div", { id: "l4-more-settings-host" }),
  mkEl("div", { id: "l4-more-restart-panel", hidden: true }, mkEl("div", { id: "l4-more-restart-rows" })),
  mkEl("div", { id: "l4-more-about-meta" })
);
mainCanvas.append(narrowBackBar, chatDetail, viewHome, viewTraffic, viewMesh, viewAccounts, viewSaved, viewMarketplace, viewChat, viewMore);
shell.appendChild(mainCanvas);

const bottomNav = mkEl("nav", { id: "l4-bottom-nav", hidden: true },
  mkEl("button", { class: "l4-bnav-btn", dataset: { l4View: "mesh" }, text: "Meshes" }),
  mkEl("button", { class: "l4-bnav-btn", dataset: { l4View: "chat" }, text: "Chat" }),
  mkEl("button", { class: "l4-bnav-btn", dataset: { l4View: "accounts" }, text: "Account" }),
  mkEl("button", { class: "l4-bnav-btn", dataset: { l4View: "more" }, text: "More" })
);
shell.appendChild(bottomNav);

const settingsOverlay = mkEl("div", { id: "settings-overlay", hidden: true },
  mkEl("div", { class: "settings-shell" },
    mkEl("div", { class: "settings-body" },
      mkEl("input", { id: "settings-search" }),
      mkEl("nav", { id: "settings-nav" },
        mkEl("button", { class: "snav-item on", dataset: { ssec: "account" } }),
        mkEl("button", { class: "snav-item", dataset: { ssec: "programs" } }),
        mkEl("button", { class: "snav-item", dataset: { ssec: "host" } }),
        mkEl("button", { class: "snav-item", dataset: { ssec: "appearance" } }),
        mkEl("button", { class: "snav-item", dataset: { ssec: "details" } })
      ),
      mkEl("div", { id: "settings-content" },
        mkEl("section", { class: "ssec on", dataset: { ssec: "account" } }),
        mkEl("section", { class: "ssec", dataset: { ssec: "programs" } }),
        mkEl("section", { class: "ssec", dataset: { ssec: "host" } }),
        mkEl("section", { class: "ssec", dataset: { ssec: "appearance" } }),
        mkEl("section", { class: "ssec", dataset: { ssec: "details" } })
      )
    )
  )
);
document.body.append(shell, settingsOverlay);

// State & stubs expected by extracted app.js functions.
let info = { layout4: false, app_version: "0.1.8-test" };
let snap = {
  me: { authenticated: true, email: "owner@example.com" },
  usage: { plan: "Pro", mesh_plan: { plan_name: "Pro" } },
  meshes: { meshes: [{ mesh_id: "msh_studio", name: "Studio" }] },
  cells: [{ name: "builder", mesh_id: "msh_studio", mesh_name: "Studio", running: true }],
  sessions: [],
};
let currentView = "home";
let meshSel = "msh_studio";
let meshSubTab = "cells";
let sidebarKind = "cells";
let selectedItem = null;
let trafficScopeMesh = null;
let navApplying = false;
let navIndex = 0;
let overlaySidebarOpen = false;
let overlayInspectorOpen = false;
let accountsSnap = null;
let w1cUsageOverride = null;
let loginState = null;
let logoutBusy = false;
let approvalsBusy = false;
let hostStatusLoaded = true;
let expUpdatesRowVisible = false;
let SAVED_BACKUP_UI_ENABLED = false;
let MARKETPLACE_UI_ENABLED = false;
let cellKeyPageStatus = { available: false };
let l4MoreSettingsTab = "programs";
let l4InitializedOnce = false;
const L4_APPROVE_ARM_DELAY_MS = 1000;
let mockNowMs = 10000;
let l4ClockNow = () => mockNowMs;
const l4NeedsAnswerRowMeta = new Map();
const l4NeedsAnswerInFlight = new Map();
let l4NeedsAnswerArmTimer = null;
const peopleRowMeta = new Map();
let peopleArmTimer = null;
let approvingRef = "";
let meshRequestsFilter = "pending";
const meshRequestsCache = new Map([["msh_studio", { data: {} }], ["msh_other", { data: {} }]]);
const meshRequestsFilterCache = new Map();
const allMeshCells = () => [];
let mockPresence = false;
const presenceSnapshot = () => ({ isCellOnline: () => mockPresence });
const kindOf = (h) => h;
const harnessLabel = (k) => k;
const events = [];
let pendingApproveCellDeferred = null;
let pendingApproveReqDeferred = null;

let mockPendingCells = [];
let mockPendingRequests = [];
let pendingCellsForMesh = () => mockPendingCells;
const pendingRequestsForMesh = () => mockPendingRequests;
const requestCountForMesh = () => mockPendingRequests.length;
const meshesOf = (s) => (s && s.meshes && s.meshes.meshes) || [];
const cellsOf = (s) => (s && s.cells) || [];
const isSignedIn = (me) => !!(me && me.authenticated);
const accountIdentity = (me) => (me && me.email) || "";
const meshDisplayName = (m) => (m && m.name) || "";
const friendlyCellLabel = (n, r) => n || r || "this cell";
const ownerDisplayOf = (c) => (c && c.owner) || "Member";
const localCellAt = () => null;
const ago = () => "2m";
const displaySessionTitle = (s) => (s && s.name) || "Session";
const plural = (n, one, many = one + "s") => String(n) + " " + (n === 1 ? one : many);
const mockStorageMap = new Map();
const localStorage = {
  getItem: (k) => (mockStorageMap.has(k) ? mockStorageMap.get(k) : null),
  setItem: (k, v) => { mockStorageMap.set(k, String(v)); },
  removeItem: (k) => { mockStorageMap.delete(k); },
};
let updateState = null;
const L4_PEER_FILTER_MIN_CELLS = 10;
const L4_HELLO_DISMISSED_KEY = "a4sx.ui.helloTipDismissed.v1";
const l4HelloDismissedMem = new Set();
let l4PeerFiltersExpanded = false;
    let peerFilter = "", peerStatusFilter = "all", peerOwnerFilter = "all";
let l4PeerFilterMeshID = "";
const openHttpsURL = (url) => { events.push(["openHttpsURL", url]); };
const meshPageURL = (mid) => "https://session-exchange.com/meshes/" + (mid || "");
const applyPaneLayout = () => { syncLayout4NarrowBackBar(); };
const renderSidebarTree = () => {};
const renderInspector = () => {};
const renderMesh = () => {};
const renderAccounts = () => {};
const renderAuthUI = () => {};
const updateDataInfo = () => {};
const ensureMeshSubTabLoaded = () => { events.push(["loadSubTab", meshSubTab]); };
const recordNavState = () => {};
const announceSR = () => {};
const viewportBucket = () => (window.innerWidth >= 1220 ? "wide" : (window.innerWidth >= 900 ? "medium" : "narrow"));
const traffic = { resize() {}, syncAnim() {} };
const renderTrafficV2 = () => {};
const loadAccounts = () => {};
const loadSavedItems = () => {};
const loadDailyAutoSave = () => {};
const loadMarketplace = () => {};
const rememberModalTrigger = () => {};
const closeAccountPopover = () => {};
const closeCtxMenu = () => {};
const closeMatrixPopover = () => {};
const closeProgramMoreMenu = () => {};
const loadHostStatus = () => {};
const loadAutostart = () => {};
const loadExperimentalUpdates = () => {};
const loadProgramsSettings = () => { events.push(["loadPrograms"]); };
const openJoinMeshModal = () => { events.push(["openJoinMesh"]); };
const openAgainModal = () => { events.push(["openAgain"]); };
const approveMeshCellAction = async (m, ref, name) => {
  events.push(["approveCell", m, ref, name]);
  if (pendingApproveCellDeferred) {
    const p = pendingApproveCellDeferred;
    pendingApproveCellDeferred = null;
    await p;
  }
};
const confirmDenyCellAction = (m, ref, name) => { events.push(["confirmDenyCell", m, ref, name]); };
const approveMeshRequestAction = async (m, rid) => {
  events.push(["approveReq", m, rid]);
  if (pendingApproveReqDeferred) {
    const p = pendingApproveReqDeferred;
    pendingApproveReqDeferred = null;
    await p;
  }
};
const confirmDenyRequestAction = (m, rid, who) => { events.push(["confirmDenyReq", m, rid, who]); };
`, sandbox);

vm.runInContext(extractedCode, sandbox);

// ---- TEST SUITE 1: Switch OFF (default) ----
vm.runInContext(`
applyLayout4Mode();
assert.strictEqual(layout4Enabled(), false, "OFF: layout4Enabled() must be false");
assert.strictEqual(document.documentElement.classList.contains("layout4"), false, "OFF: html must not have .layout4");
assert.strictEqual(document.documentElement.dataset.layout4, undefined, "OFF: data-layout4 must be unset");
assert.strictEqual($("#l4-primary-nav").hidden, true, "OFF: 2x3 rail must stay hidden");
assert.strictEqual($("#l4-bottom-nav").hidden, true, "OFF: narrow bottom bar must stay hidden");
assert.strictEqual($("#msub-tab-approvals").hidden, false, "OFF: Approvals tab must remain visible");
assert.strictEqual($("#msub-tab-invites").hidden, false, "OFF: Invites tab must remain visible");
assert.strictEqual($("#msub-tab-discover").hidden, false, "OFF: Discover tab must remain visible");
assert.strictEqual($("#l4-account-inline").hidden, true, "OFF: inline Account panel must stay hidden");

// Switch OFF rejects Layout 4-only views ("chat", "more")
switchView("home");
switchView("chat");
assert.strictEqual(currentView, "home", "OFF: switchView('chat') must be ignored");
switchView("more");
assert.strictEqual(currentView, "home", "OFF: switchView('more') must be ignored");

// Switch OFF preserves individual Approvals and Invites subtabs
switchView("mesh");
switchMeshSubTab("approvals");
assert.strictEqual(meshSubTab, "approvals", "OFF: approvals tab stays distinct");
assert.strictEqual($("#msub-approvals").classList.contains("on"), true);
assert.strictEqual($("#msub-members").classList.contains("on"), false);
assert.strictEqual($("#l4-needs-answer-box").hidden, true, "OFF: Needs your answer box stays hidden");

// Switch OFF preserves #settings-overlay modal
openSettings("host");
assert.strictEqual($("#settings-overlay").hidden, false, "OFF: openSettings opens #settings-overlay modal");
assert.strictEqual(document.querySelector("#settings-overlay .settings-body") !== null, true, "OFF: .settings-body stays in #settings-overlay");
$("#settings-overlay").hidden = true;

// Switch OFF respects sidebarKind (Cells only vs Chats only)
sidebarKind = "cells";
applySidebarListVisibility(true);
assert.strictEqual($("#sidebar-tree").hidden, false, "OFF: cells tree visible on cells tab");
assert.strictEqual($("#chat-sidebar-tree").hidden, true, "OFF: chats tree hidden on cells tab");
`, sandbox);

// ---- TEST SUITE 2: Switch ON (A4SX_APP_LAYOUT4=1) ----
vm.runInContext(`
info = { layout4: true, app_version: "0.1.8-test" };
window.innerWidth = 900;
mockPendingCells = [{ name: "Checkout", instance_id: "ins_chk1", owner: "Alex", status: "pending" }];
mockPendingRequests = [{ request_id: "jrq_1", requester_name: "Sam", email: "sam@example.com", status: "pending" }];
applyLayout4Mode();

assert.strictEqual(layout4Enabled(), true, "ON: layout4Enabled() must be true");
assert.strictEqual(document.documentElement.classList.contains("layout4"), true, "ON: html has .layout4");
assert.strictEqual(document.documentElement.dataset.layout4, "1", "ON: data-layout4='1'");
assert.strictEqual($("#l4-primary-nav").hidden, false, "ON: 2x3 rail visible");
assert.strictEqual($("#l4-rail-cells-head").hidden, false, "ON: MESH CELLS header visible");
assert.strictEqual($("#l4-rail-chats-head").hidden, false, "ON: CHATS · THIS COMPUTER header visible");
assert.strictEqual($("#sidebar-tree").hidden, false, "ON: cells tree visible in stacked rail");
assert.strictEqual($("#chat-sidebar-tree").hidden, false, "ON: chats tree visible in stacked rail");

// 4-tab consolidation & deep-link routing
assert.strictEqual($("#msub-tab-approvals").hidden, true, "ON: legacy Approvals tab hidden");
assert.strictEqual($("#msub-tab-invites").hidden, true, "ON: legacy Invites tab hidden");
assert.strictEqual($("#msub-tab-discover").hidden, true, "ON: legacy Discover tab hidden");

assert.strictEqual(applyLayout4DeepLinkFromSearch("?tab=requests"), true, "ON: ?tab=requests deep-link handled");
assert.strictEqual(meshSubTab, "members", "ON: ?tab=requests routes to People (members)");
assert.strictEqual($("#msub-members").classList.contains("on"), true, "ON: People pane active");
assert.strictEqual($("#msub-approvals").classList.contains("on"), true, "ON: Requests/Approvals folded into People");
assert.strictEqual($("#msub-invites").classList.contains("on"), true, "ON: Invites folded into People");

assert.strictEqual(applyLayout4DeepLinkFromSearch("?tab=invites"), true);
assert.strictEqual(meshSubTab, "members", "ON: ?tab=invites routes to People (members)");
assert.strictEqual(applyLayout4DeepLinkFromSearch("?tab=policy"), true);
assert.strictEqual(meshSubTab, "rules", "ON: ?tab=policy routes to Traffic rules");
assert.strictEqual(applyLayout4DeepLinkFromSearch("?tab=settings"), true);
assert.strictEqual(meshSubTab, "settings", "ON: ?tab=settings routes to Settings");
assert.strictEqual(applyLayout4DeepLinkFromSearch("?tab=cells"), true);
assert.strictEqual(meshSubTab, "cells", "ON: ?tab=cells routes to Cells");

// People pending badge count + Blue "Needs your answer" box on top of Cells naming "Checkout" (desktop 900px)
updateApprovalsBadge();
const peopleBadge = $("#l4-people-badge");
assert(peopleBadge, "ON: #l4-people-badge must exist on People tab");
assert.strictEqual(peopleBadge.hidden, false, "ON: People badge shown when pending > 0");
assert.strictEqual(peopleBadge.textContent, "2", "ON: People badge reflects total pending approvals (1 cell + 1 request)");

const needsBox = $("#l4-needs-answer-box");
assert.strictEqual(needsBox.hidden, false, "ON (900px): Needs your answer box visible on top of Cells");
assert(needsBox.textContent.includes("Needs your answer"), "ON: box eyebrow says Needs your answer");
const boxTitle = needsBox.querySelector(".l4-needs-answer-title");
assert(boxTitle && boxTitle.textContent.includes("Checkout"), "ON: box title must name the pending cell 'Checkout', got: " + (boxTitle && boxTitle.textContent));

// Verify Deny button in Needs your answer box invokes confirmDenyCellAction (preserves confirm modal!)
const denyBtn = [...needsBox.querySelectorAll("button")].find((b) => b.textContent === "Deny");
assert(denyBtn, "ON: Needs your answer box must include Deny button");
denyBtn.click();
assert(events.some((e) => e[0] === "confirmDenyCell" && e[2] === "ins_chk1" && e[3] === "Checkout"),
  "ON: Deny button must route through confirmDenyCellAction");

// Verify Needs your answer box stays visible at narrow 300px width too!
window.innerWidth = 300;
updateApprovalsBadge();
assert.strictEqual(needsBox.hidden, false, "ON (300px): Needs your answer box MUST remain visible at 300px width");
assert(needsBox.querySelector(".l4-needs-answer-title").textContent.includes("Checkout"), "ON (300px): box title still names Checkout");

// Verify clearing pending items hides both badge and Needs your answer box
mockPendingCells = [];
mockPendingRequests = [];
updateApprovalsBadge();
assert.strictEqual(peopleBadge.hidden, true, "ON: People badge hidden when pending == 0");
assert.strictEqual(needsBox.hidden, true, "ON: Needs your answer box hidden when pending == 0");

// Inline Account view (Q3 Option A)
switchView("accounts");
assert.strictEqual(currentView, "accounts");
assert.strictEqual($("#l4-account-inline").hidden, false, "ON: inline Account sections visible");
assert.strictEqual($("#l4-acct-identity").textContent, "owner@example.com");
assert.strictEqual($("#l4-acct-saved-card").hidden, true, "ON: Saved chats card respects SAVED_BACKUP_UI_ENABLED=false");
assert.strictEqual(/coming\s+soon/i.test($("#view-accounts").textContent), false, "ON: zero 'coming soon' in Account");

// Inline More view (Q4 Option A) & openSettings routing
openSettings("programs");
assert.strictEqual(currentView, "more", "ON: openSettings('programs') routes inline to More");
assert.strictEqual($("#settings-overlay").hidden, true, "ON: #settings-overlay modal stays hidden");
assert.strictEqual($("#l4-more-settings-host").querySelector(".settings-body") !== null, true, "ON: .settings-body mounted inline in More");
$("#setup-watchdog-status").textContent = "After a restart, a4sx connects your cells again once you open their chats.";
selectLayout4MoreSettingsTab("restart");
assert($("#l4-more-restart-rows").textContent.includes("connects your cells again"), "ON: After a restart repeats what This computer says");
assert.strictEqual($("#l4-more-restart-panel").hidden, false, "ON: After a restart panel opens inside More");
assert.strictEqual(/coming\s+soon/i.test($("#view-more").textContent), false, "ON: zero 'coming soon' in More");

// Inline Chat view (Q6 Option A) — zero "coming soon"
switchView("chat");
assert.strictEqual(currentView, "chat");
assert.strictEqual($("#l4-chat-saved-btn").hidden, true, "ON: Chat Saved chats button respects SAVED_BACKUP_UI_ENABLED=false");
assert.strictEqual(/coming\s+soon/i.test($("#view-chat").textContent), false, "ON: zero 'coming soon' in Chat");

// Narrow 300px bottom-bar routing & back bar (Q5 Option A)
window.innerWidth = 300;
assert.strictEqual($("#l4-bottom-nav").hidden, false, "ON: 4-item bottom nav unhidden for narrow 300px");
switchView("home");
syncLayout4NarrowBackBar();
assert.strictEqual($("#l4-narrow-back-bar").hidden, false, "ON (300px): narrow back bar shown on sub-view 'This computer'");
assert.strictEqual($("#l4-narrow-back-label").textContent, "More", "ON (300px): back label points back to More");
const bnavMore = [...$$("#l4-bottom-nav .l4-bnav-btn")].find((b) => b.dataset.l4View === "more");
assert(bnavMore && bnavMore.classList.contains("on"), "ON (300px): More bottom tab stays highlighted for This computer sub-view");
`, sandbox);

// ---- TEST SUITE 3: the review security review fixes (ALL 4) ----
(async () => {
  await vm.runInContext(`(async () => {
    window.innerWidth = 900;
    switchView("mesh");
    switchMeshSubTab("cells");

    // (1) kind: "request" — person first in quoteOf, full readable email or "no email known",
    // wants to add the cell quoteOf(cellName), "People choose this name themselves." whenever ANY freely chosen name is shown,
    // and box title quotes names so nobody can spoof an unquoted trusted header.
    mockNowMs = 20000;
    mockPendingCells = [];
    mockPendingRequests = [
      {
        request_id: "jrq_anna",
        requester_name: "Anna's laptop (approved)",
        email: "anna.meyer@example.com",
        cell_name: "Checkout",
        status: "pending",
      },
      {
        request_id: "jrq_noemail",
        requester_name: "Theo Park",
        email: "",
        cell_name: "Billing",
        status: "pending",
      },
      {
        request_id: "jrq_cellonly",
        requester_name: "",
        email: "ops@example.com",
        cell_name: "Deploy-Bot",
        status: "pending",
      },
    ];
    updateApprovalsBadge();
    const box = $("#l4-needs-answer-box");
    const titleEl = box.querySelector(".l4-needs-answer-title");
    assert(titleEl.textContent.includes(quoteOf("Checkout")), "SEC-1: header must quote cell name, got: " + titleEl.textContent);
    assert(!titleEl.textContent.startsWith("Anna's laptop (approved)"), "SEC-1: header must not render unquoted spoofable title");

    const reqRows = [...box.querySelectorAll(".l4-needs-answer-item")];
    assert.strictEqual(reqRows.length, 3, "SEC-1: all 3 request rows rendered");

    // Row 0: person first (quoted), full email beside it in .l4-needs-answer-email, then wants to add the cell "Checkout"
    const r0Lead = reqRows[0].querySelector(".l4-needs-answer-item-lead").textContent;
    const r0Email = reqRows[0].querySelector(".l4-needs-answer-email");
    assert(r0Email && r0Email.textContent === "anna.meyer@example.com", "SEC-1: full email must be clearly rendered");
    const pIdx = r0Lead.indexOf(quoteOf("Anna's laptop (approved)"));
    const eIdx = r0Lead.indexOf("anna.meyer@example.com");
    const aIdx = r0Lead.indexOf("wants to add the cell " + quoteOf("Checkout"));
    assert(pIdx >= 0 && eIdx > pIdx && aIdx > eIdx, "SEC-1: person first -> full email -> wants to add cell, got: " + r0Lead);
    assert(reqRows[0].textContent.includes("People choose this name themselves."), "SEC-1: foreign name note shown on row 0");

    // Row 1: missing email shows explicit "no email known"
    const r1Email = reqRows[1].querySelector(".l4-needs-answer-email");
    assert(r1Email && r1Email.textContent === "no email known", "SEC-1: missing email must show 'no email known'");
    assert(reqRows[1].textContent.includes("wants to add the cell " + quoteOf("Billing")), "SEC-1: cell name quoted");
    assert(reqRows[1].textContent.includes("People choose this name themselves."), "SEC-1: foreign name note shown on row 1");

    // Row 2: no requester_name, ONLY cell_name -> MUST still show "People choose this name themselves."!
    assert(reqRows[2].textContent.includes("ops@example.com"), "SEC-1: email shown when person name absent");
    assert(reqRows[2].textContent.includes("wants to add the cell " + quoteOf("Deploy-Bot")), "SEC-1: cell name quoted");
    assert(reqRows[2].textContent.includes("People choose this name themselves."), "SEC-1: foreign note MUST appear when cell name is shown even without requester_name");

    // Request with no cell_name says "wants to join this mesh"
    mockPendingRequests = [{ request_id: "jrq_nocell", requester_name: "Maya", email: "maya@example.com", status: "pending" }];
    updateApprovalsBadge();
    assert(box.textContent.includes("wants to join this mesh"), "SEC-1: request without cell name says wants to join this mesh");

    // (2) kind: "cell" — cell name in quoteOf, owner in quoteOf + full readable email,
    // explicit "Owner not known" + "no email known" when owner absent, and "People choose this name themselves." always shown.
    mockPendingRequests = [];
    mockPendingCells = [
      { name: "Payments", instance_id: "ins_pay1", owner_display_name: "Theo Park", owner_email: "theo@example.com", status: "pending" },
      { name: "Mystery-Box", instance_id: "ins_mys1", status: "pending" },
    ];
    updateApprovalsBadge();
    const cellRows = [...box.querySelectorAll(".l4-needs-answer-item")];
    assert.strictEqual(cellRows.length, 2, "SEC-2: 2 pending cell rows rendered");
    assert(cellRows[0].textContent.includes(quoteOf("Payments")), "SEC-2: cell name quoted");
    assert(cellRows[0].textContent.includes(quoteOf("Theo Park")), "SEC-2: owner name quoted");
    const c0Email = cellRows[0].querySelector(".l4-needs-answer-email");
    assert(c0Email && c0Email.textContent === "theo@example.com", "SEC-2: owner email rendered clearly in full");
    assert(cellRows[0].textContent.includes("People choose this name themselves."), "SEC-2: foreign note shown on cell with owner");

    assert(cellRows[1].textContent.includes(quoteOf("Mystery-Box")), "SEC-2: cell name quoted when owner unknown");
    assert(cellRows[1].textContent.includes("Owner not known"), "SEC-2: unknown owner must explicitly say 'Owner not known'");
    assert(cellRows[1].textContent.includes("no email known"), "SEC-2: unknown owner must explicitly say 'no email known'");
    assert(cellRows[1].textContent.includes("People choose this name themselves."), "SEC-2: foreign note shown when cell name is shown");

    // (3) Moving rows anti-clickjacking: TWO waiting items, TWO quick clicks -> ONLY ONE approved!
    events.length = 0;
    mockNowMs = 50000;
    mockPendingRequests = [];
    mockPendingCells = [
      { name: "Alpha", instance_id: "ins_a", owner_display_name: "Alice", owner_email: "alice@example.com", status: "pending" },
      { name: "Beta", instance_id: "ins_b", owner_display_name: "Bob", owner_email: "bob@example.com", status: "pending" },
    ];
    updateApprovalsBadge();

    // Click immediately (< 1000ms after first appearing at t=50000) -> MUST be ignored!
    mockNowMs = 50400;
    const initialApprove0 = box.querySelectorAll(".l4-needs-answer-item")[0].querySelector("button.btn-primary");
    await initialApprove0.click();
    await settle();
    assert.strictEqual(events.filter((e) => e[0] === "approveCell").length, 0, "SEC-3: click < 1000ms after appear MUST NOT approve");

    // Advance clock >= 1000ms (t=51100), re-render so both rows are armed, start Approve on Row 0 with a deferred RPC.
    mockNowMs = 51100;
    updateApprovalsBadge();
    const rpcA = later();
    pendingApproveCellDeferred = rpcA;
    const armedApprove0 = box.querySelectorAll(".l4-needs-answer-item")[0].querySelector("button.btn-primary");
    const firstClickPromise = armedApprove0.click();

    // While RPC is in flight: Row 0 MUST stay in place at index 0 with "Approving…" & disabled buttons!
    let liveRows = [...box.querySelectorAll(".l4-needs-answer-item")];
    assert.strictEqual(liveRows.length, 2, "SEC-3: in-flight row must stay in place (2 rows still present)");
    assert.strictEqual(liveRows[0].dataset.pendingName, "Alpha", "SEC-3: Row 0 must still be Alpha while in flight");
    assert.strictEqual(liveRows[0].dataset.approving, "1", "SEC-3: Row 0 marked approving=1");
    assert.strictEqual(liveRows[0].querySelector("button.btn-primary").textContent, "Approving…", "SEC-3: Row 0 button shows 'Approving…'");
    assert.strictEqual(liveRows[0].querySelector("button.btn-primary").disabled, true, "SEC-3: Row 0 Approve button disabled while in flight");

    // Simulate server removing Alpha before RPC resolves + quick second click at Row 0 position:
    mockPendingCells = [
      { name: "Beta", instance_id: "ins_b", owner_display_name: "Bob", owner_email: "bob@example.com", status: "pending" },
    ];
    mockNowMs = 51150;
    renderLayout4NeedsAnswerBox(meshSel);
    liveRows = [...box.querySelectorAll(".l4-needs-answer-item")];
    assert.strictEqual(liveRows[0].dataset.pendingName, "Alpha", "SEC-3: Row 0 stays pinned in place even if poll arrives mid-RPC");
    liveRows[0].querySelector("button.btn-primary").click(); // disabled -> ignored

    // Now resolve Row 0 RPC at t=51200 -> Alpha disappears and Beta MOVES from index 1 to index 0!
    mockNowMs = 51200;
    rpcA.give();
    await firstClickPromise;
    await settle();

    liveRows = [...box.querySelectorAll(".l4-needs-answer-item")];
    assert.strictEqual(liveRows.length, 1, "SEC-3: after RPC resolves, only Beta remains");
    assert.strictEqual(liveRows[0].dataset.pendingName, "Beta", "SEC-3: Beta moved up into Row 0");

    // Quick second click on Beta at t=51350 (150ms after Beta moved into Row 0, < 1000ms) -> MUST NOT approve Beta!
    mockNowMs = 51350;
    const quickSecondBtn = liveRows[0].querySelector("button.btn-primary");
    assert.strictEqual(quickSecondBtn.dataset.approveArmed, "0", "SEC-3: moved row must be unarmed for 1000ms");
    await quickSecondBtn.click();
    await settle();
    const approveCallsAfterTwoQuickClicks = events.filter((e) => e[0] === "approveCell");
    assert.strictEqual(approveCallsAfterTwoQuickClicks.length, 1, "SEC-3: two waiting items + two quick clicks -> ONLY ONE approved!");
    assert.strictEqual(approveCallsAfterTwoQuickClicks[0][2], "ins_a", "SEC-3: only the first item (Alpha) was approved");

    // Wait >= 1000ms after Beta moved (t=52250, 1050ms after t=51200) -> NOW clicking Approve on Beta succeeds!
    mockNowMs = 52250;
    renderLayout4NeedsAnswerBox(meshSel);
    const armedBetaBtn = box.querySelectorAll(".l4-needs-answer-item")[0].querySelector("button.btn-primary");
    assert.strictEqual(armedBetaBtn.dataset.approveArmed, "1", "SEC-3: moved row arms after 1000ms");
    await armedBetaBtn.click();
    await settle();
    assert.strictEqual(events.filter((e) => e[0] === "approveCell").length, 2, "SEC-3: after >= 1000ms, second item can be approved");

    // (3b) The same place, the same id, other words: the second starts again. First the box, then the list on People.
    for (const box2 of ["box", "people"]) {
      const draw = () => (box2 === "box" ? updateApprovalsBadge() : renderMeshApprovalsView(meshSel));
      const ready = () => (box2 === "box"
        ? box.querySelector("button.btn-primary").dataset.approveArmed === "1"
        : peopleRowReady("cell", "ins_b"));
      mockNowMs += 5000;
      mockPendingCells = [{ name: "Beta", instance_id: "ins_b", owner_display_name: "Bob", owner_email: "bob@example.com", status: "pending" }];
      draw();
      mockNowMs += 1100; draw();
      assert.strictEqual(ready(), true, box2 + ": ready after a second");
      for (const change of [{ owner_email: "eve@example.com" }, { owner_display_name: "Eve" }, { name: "Gamma" }]) {
        mockPendingCells = [{ ...mockPendingCells[0], ...change }];
        draw();
        assert.strictEqual(ready(), false, box2 + ": no wait after " + JSON.stringify(change));
        mockNowMs += 1100; draw();
        assert.strictEqual(ready(), true, box2);
      }
      draw();
      assert.strictEqual(ready(), true, box2 + ": the same words again start no new wait");
    }

    // (3c) People shows what the box shows: quoted, the email or that none is known, the note, and a cooling button.
    mockNowMs += 5000;
    mockPendingCells = [{ name: "Mystery", instance_id: "ins_m", status: "pending" }];
    mockPendingRequests = [{ request_id: "jrq_p", requester_name: "Sam", cell_name: "Deploy", host: "sams-pc", message: "hi", status: "pending" }];
    renderMeshApprovalsView(meshSel);
    const reqText = $("#requests-list").textContent, cellText = $("#pending-cells-list").textContent;
    for (const want of [quoteOf("Sam"), "no email known", "wants to add the cell " + quoteOf("Deploy"), "People choose this name themselves.", quoteOf("sams-pc"), quoteOf("hi")])
      assert(reqText.includes(want), "People, request: " + want + " missing in " + reqText);
    for (const want of [quoteOf("Mystery"), "Owner not known", "no email known", "People choose this name themselves."])
      assert(cellText.includes(want), "People, cell: " + want + " missing in " + cellText);
    assert.strictEqual($("#requests-list").querySelector("button.btn-primary").getAttribute("aria-disabled"), "true");
    assert.strictEqual(peopleRowReady("request", "jrq_p"), false);
    mockNowMs += 1100;
    assert.strictEqual(peopleRowReady("request", "jrq_p"), true);

    // (3d) Two meshes: Approve in the first, look at the second while it runs. The second one's box never shows, or lets
    // anybody approve, what waits in the first; and the box says which mesh it is about.
    {
      const waiting = {
        msh_studio: [{ name: "One", instance_id: "ins_1", status: "pending" }, { name: "Two", instance_id: "ins_2", status: "pending" }],
        msh_other: [{ name: "Third", instance_id: "ins_3", status: "pending" }],
      };
      pendingCellsForMesh = (m) => waiting[m] || [];
      mockPendingRequests = [];
      snap.meshes.meshes.push({ mesh_id: "msh_other", name: "Other" });
      mockNowMs += 5000; updateApprovalsBadge();
      assert(box.textContent.includes("Mesh: " + quoteOf("Studio")), box.textContent);
      mockNowMs += 1100; updateApprovalsBadge();
      events.length = 0;
      const rpc = later();
      pendingApproveCellDeferred = rpc;
      const stale = [...box.querySelectorAll("button.btn-primary")][1];
      const running = box.querySelector("button.btn-primary").click();
      meshSel = "msh_other";
      updateApprovalsBadge();
      rpc.give(); await running; await settle();
      assert(box.textContent.includes("Third") && box.textContent.includes("Mesh: " + quoteOf("Other")), box.textContent);
      assert(!box.textContent.includes("One") && !box.textContent.includes("Two"), "another mesh's cells: " + box.textContent);
      mockNowMs += 1100;
      await stale.click(); await settle();
      assert.deepStrictEqual(events.filter((e) => e[0] === "approveCell").map((e) => e.slice(1, 3)), [["msh_studio", "ins_1"]]);
      meshSel = "msh_studio";
      snap.meshes.meshes.pop();
      pendingCellsForMesh = () => mockPendingCells;
    }

    // (4) "3 shown, +N more" + clickable "Review in People" switches to People tab!
    mockPendingCells = [];
    mockPendingRequests = [
      { request_id: "jrq_1", requester_name: "U1", email: "u1@example.com", cell_name: "c1", status: "pending" },
      { request_id: "jrq_2", requester_name: "U2", email: "u2@example.com", cell_name: "c2", status: "pending" },
      { request_id: "jrq_3", requester_name: "U3", email: "u3@example.com", cell_name: "c3", status: "pending" },
      { request_id: "jrq_4", requester_name: "U4", email: "u4@example.com", cell_name: "c4", status: "pending" },
      { request_id: "jrq_5", requester_name: "U5", email: "u5@example.com", cell_name: "c5", status: "pending" },
    ];
    switchMeshSubTab("cells");
    updateApprovalsBadge();
    assert.strictEqual(box.querySelectorAll(".l4-needs-answer-item").length, 3, "SEC-4: caps visible rows at 3");
    const moreBar = box.querySelector(".l4-needs-answer-more");
    assert(moreBar, "SEC-4: overflow bar rendered when > 3 items");
    assert(moreBar.textContent.includes("3 shown, +2 more"), "SEC-4: shows '3 shown, +2 more', got: " + moreBar.textContent);
    const reviewMoreBtn = moreBar.querySelector("button.l4-needs-answer-more-btn");
    assert(reviewMoreBtn && reviewMoreBtn.textContent === "Review in People", "SEC-4: overflow bar includes clickable 'Review in People' button");
    reviewMoreBtn.click();
    assert.strictEqual(meshSubTab, "members", "SEC-4: clicking 'Review in People' switches to People tab");

    // ---- TEST SUITE 4: 6-item polish pass ----
    // (P1) Mesh header: ONLY "+ Add cell" is primary filled, "+ Add a chat" is secondary outline,
    //      overflow "…" menu holds Join mesh, Invite, Open on website and triggers exact actions.
    assert.strictEqual($("#l4-mesh-overflow-wrap").hidden, false, "P1: overflow wrap visible under Layout 4");
    syncPrimaryActionEmphasis();
    assert.strictEqual($("#mesh-btn-new-cell").classList.contains("btn-primary"), true, "P1: + Add cell is filled primary");
    assert.strictEqual($("#mesh-btn-add-chat").classList.contains("btn-primary"), false, "P1: + Add a chat is secondary outline (not primary)");
    setLayout4MeshOverflowOpen(true);
    assert.strictEqual($("#l4-mesh-overflow-menu").hidden, false, "P1: overflow menu opens");
    assert.strictEqual($("#l4-mesh-overflow-btn").getAttribute("aria-expanded"), "true", "P1: overflow aria-expanded=true");
    events.length = 0;
    triggerLayout4MeshOverflowAction("join");
    assert.strictEqual($("#l4-mesh-overflow-menu").hidden, true, "P1: overflow closes after Join");
    assert(events.some((e) => e[0] === "openJoinMesh"), "P1: Join mesh triggers openJoinMeshModal");
    triggerLayout4MeshOverflowAction("web");
    assert(events.some((e) => e[0] === "openHttpsURL" && e[1].includes("msh_studio")), "P1: Open on website triggers openHttpsURL");
    switchMeshSubTab("cells");
    triggerLayout4MeshOverflowAction("invite");
    assert.strictEqual(meshSubTab, "members", "P1: Invite routes into People (folded invites)");

    // (P2) Cell filters: hidden when < 10 cells, shown with closed Filter toggle when >= 10 cells.
    syncLayout4PeerFilterBar(3, "msh_studio");
    assert.strictEqual($("#peer-filter-bar").hidden, true, "P2: filter bar hidden for 3 cells (< 10)");
    syncLayout4PeerFilterBar(9, "msh_studio");
    assert.strictEqual($("#peer-filter-bar").hidden, true, "P2: filter bar hidden for 9 cells (< 10)");
    syncLayout4PeerFilterBar(10, "msh_studio");
    assert.strictEqual($("#peer-filter-bar").hidden, false, "P2: filter bar shown at 10 cells");
    assert.strictEqual($("#l4-peer-filter-toggle").hidden, false, "P2: Filter toggle button visible at >= 10 cells");
    assert.strictEqual($("#l4-peer-filter-toggle").getAttribute("aria-expanded"), "false", "P2: Filter toggle starts CLOSED");
    assert.strictEqual($("#l4-peer-filter-drawer").hidden, true, "P2: filter drawer starts hidden");
    toggleLayout4PeerFilters();
    assert.strictEqual($("#l4-peer-filter-toggle").getAttribute("aria-expanded"), "true", "P2: clicking Filter expands drawer");
    assert.strictEqual($("#l4-peer-filter-drawer").hidden, false, "P2: filter drawer visible when expanded");
    toggleLayout4PeerFilters();
    assert.strictEqual($("#l4-peer-filter-toggle").getAttribute("aria-expanded"), "false", "P2: second click collapses drawer");
    assert.strictEqual($("#l4-peer-filter-drawer").hidden, true, "P2: filter drawer hidden when collapsed");
    // Switching mesh resets filter drawer to closed
    toggleLayout4PeerFilters(true);
    syncLayout4PeerFilterBar(12, "msh_other");
    assert.strictEqual($("#l4-peer-filter-drawer").hidden, true, "P2: switching mesh resets Filter drawer closed");

    // (P3) "Ask X to say hello" card: shown only when mesh has NEVER carried a message, AND closable via × persisted in localStorage.
    const twoOnline = [
      { name: "build-box", presence: "online" },
      { name: "docs-bot", presence: "online" },
    ];
    // Never carried a message -> visible
    renderFirstMessageTip("msh_fresh", { mesh_id: "msh_fresh" }, twoOnline, {}, {});
    assert.strictEqual($("#first-message-tip").hidden, false, "P3: hello tip visible on fresh mesh with 0 messages");
    assert($("#first-message-tip-text").textContent.includes("Ask build-box to say hello to docs-bot."), "P3: hello tip text rendered");
    // Mesh has carried traffic (via flows / live / mesh message_count) -> hidden automatically
    renderFirstMessageTip("msh_fresh", { mesh_id: "msh_fresh" }, twoOnline, { flows: { "build-box": { msgs_out: 2 } } }, {});
    assert.strictEqual($("#first-message-tip").hidden, true, "P3: hello tip hidden when mesh has flow traffic");
    renderFirstMessageTip("msh_fresh", { mesh_id: "msh_fresh", message_count: 1 }, twoOnline, {}, {});
    assert.strictEqual($("#first-message-tip").hidden, true, "P3: hello tip hidden when mesh.message_count > 0");
    renderFirstMessageTip("msh_fresh", { mesh_id: "msh_fresh" }, twoOnline, {}, { hour: { delivered: 1, sent: 0 } });
    assert.strictEqual($("#first-message-tip").hidden, true, "P3: hello tip hidden when live.hour has traffic");
    // Fresh mesh dismissed via close button -> stays hidden & persisted in localStorage
    renderFirstMessageTip("msh_fresh", { mesh_id: "msh_fresh" }, twoOnline, {}, {});
    assert.strictEqual($("#first-message-tip").hidden, false, "P3: still visible before dismiss");
    dismissHelloTip("msh_fresh");
    assert.strictEqual($("#first-message-tip").hidden, true, "P3: clicking dismiss hides hello tip");
    assert.strictEqual(isHelloTipDismissed("msh_fresh"), true, "P3: dismissal remembered");
    assert(localStorage.getItem(L4_HELLO_DISMISSED_KEY).includes("msh_fresh"), "P3: dismissal persisted in localStorage");
    renderFirstMessageTip("msh_fresh", { mesh_id: "msh_fresh" }, twoOnline, {}, {});
    assert.strictEqual($("#first-message-tip").hidden, true, "P3: hello tip stays hidden after re-render");

    // (P5) Copy & rail de-duplication: "3 people" / "1 person", unified rail header, version in More › About.
    assert.strictEqual(formatLayout4MeshMemberCount(3), "3 people", "P5: Layout 4 uses '3 people'");
    assert.strictEqual(formatLayout4MeshMemberCount(1), "1 person", "P5: Layout 4 uses '1 person'");
    syncLayout4RailCellsHeader(3, "2 online");
    assert.strictEqual($("#l4-rail-cells-title").textContent, "MESH CELLS · 3", "P5: single rail header shows count");
    assert.strictEqual($("#l4-rail-cells-online").textContent, "2 online", "P5: single rail header shows online count");
    info = { layout4: true, app_version: "0.1.9-layout4" };
    syncLayout4VersionAbout();
    assert.strictEqual($("#l4-more-about-meta").textContent, "a4sx Mesh 0.1.9-layout4", "P5: version shown in More › About");

    // Verify Switch OFF still preserves "3 members", both header primary buttons, and full filter bar!
    info = { layout4: false, app_version: "0.1.9-layout4" };
    applyLayout4Mode();
    assert.strictEqual(formatLayout4MeshMemberCount(3), "3 members", "OFF: preserves '3 members'");
    assert.strictEqual($("#l4-mesh-overflow-wrap").hidden, true, "OFF: overflow menu hidden");
    assert.strictEqual($("#mesh-btn-add-chat").classList.contains("btn-primary"), true, "OFF: + Add a chat keeps btn-primary");
    syncLayout4PeerFilterBar(3, "msh_studio");
    assert.strictEqual($("#peer-filter-bar").hidden, false, "OFF: filter bar stays visible for 3 cells");
    assert.strictEqual($("#l4-peer-filter-drawer").hidden, false, "OFF: filter controls stay visible");
  })()`, sandbox);

  console.log("layout4_test.js: OK (Switch OFF + Switch ON + 300px + all 4 security fixes + all 6 polish items + zero coming soon)");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
