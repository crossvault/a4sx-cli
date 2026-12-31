package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// Point 1: A Claude Code chat without our plugin active must NOT appear green/online in the cell list/table,
// sidebar, roster, or A4SXLocalCellStatus — while wizard step 4 still tells the truth ("can't receive messages yet",
// "Set up", "reopen the chat") and does not draw a green self-chip.
func TestMacClicks0005_Point1_NonPluginCellNotGreenAcrossUI(t *testing.T) {
	src := appJS(t)
	runPage(t,
		pageFuncs(t, src, "domEl", "cellsOf", "findByNameCI", "meshCellKey", "localCellState", "isLocalCellRunning",
			"cellTrouble", "cellStatePill", "cellDisplayStatePill", "cellDotSpec", "isPresenceUnavailable",
			"presenceSnapshot", "meshCellStatus")+
			jsPart(t, src, "window.A4SXLocalCellStatus = (binding) => {", "\nwindow.A4SXHighlightBoundCell =")+
			`
let live = { source: "v1/status", proxies: { other: { cell: "other", instance_id: "ins_other1", mesh_id: "msh_demo", reachable: true, mesh: "up", watchers: 0, inbox: false, harness: "claude-code" } } };
let liveFetchFailed = false;
let snap = {
  host: "mac-mini",
  errors: {},
  cells: { cells: [{ name: "other", mesh_id: "msh_demo", mesh_name: "demo", instance_id: "ins_other1", local: { state: "running", attached: true } }] },
  proxies: live.proxies,
  flows: { other: { state: "running", harness: "claude-code" } },
  sessions: [{ session_id: "sid-noplugin", pid: 4242, live: true, cell: "other", instance_id: "ins_other1", mesh: "demo", harness: "claude-code", a4sx: false }],
  host_setup: { harnesses: [{ id: "claude-code", name: "Claude Code", installed: true, plugin_installed: false }] },
};
`, `
const c = cellsOf(snap)[0];
const st = localCellState(c, snap, live);
const trouble = cellTrouble(c, snap);
assert.ok(trouble.toLowerCase().includes("reopen the chat"), "expected plugin setup/reopen trouble, got: " + JSON.stringify(trouble));

const pill = cellDisplayStatePill(st.running, trouble, st.f, st.loc, false, false);
assert.ok(!pill.className.includes("pill-ok"), "table pill must NOT be green pill-ok: " + pill.className + " / " + pill.textContent);
assert.strictEqual(pill.textContent, "needs attention");

const dot = cellDotSpec(st.running, trouble, false, false, false);
assert.ok(!dot.cls.includes("is-online"), "table dot must NOT be green is-online: " + dot.cls);

const pres = presenceSnapshot(snap, live);
assert.strictEqual(pres.isCellOnline(c, c), false, "presenceSnapshot must NOT report non-plugin cell as online");

const sbStatus = meshCellStatus({ name: "other", local: true, own: true, online: pres.isCellOnline(c, c), trouble, rec: c });
assert.notStrictEqual(sbStatus.kind, "online", "sidebar status must NOT be online: " + JSON.stringify(sbStatus));
assert.ok(!sbStatus.dotClass.includes("is-online"), "sidebar dot must NOT be green: " + sbStatus.dotClass);

const leftSt = window.A4SXLocalCellStatus({ cellName: "other", meshID: "msh_demo" });
assert.strictEqual(leftSt.found, true);
assert.strictEqual(leftSt.running, false, "A4SXLocalCellStatus must NOT report non-plugin Claude Code chat as running/green");
`)
}

// Point 3: (a) Wizard surfaces "refusing to start: a live agent named ... already runs on island ..." + guidance to pick another name.
// (b) Home table / renderLive must NOT mark the non-running duplicate-named cell in mesh B as "running".
func TestMacClicks0005_Point3_WizardSurfacesLiveAgentReasonAndTableNotRunning(t *testing.T) {
	src := appJS(t)
	// Part (a): Wizard step 4 shows the exact refusing-to-start reason and tells user to pick another name.
	runPage(t, wizardParts(t, src)+pageFuncs(t, src, "addChatNoteText", "pluginConfirmCopy", "isSharedChatGPTCodexOnWindows")+
		jsPart(t, src, "const PLUGIN_PROGRAMS = ", "\nfunction ")+`
let info = { plugin_mutators_enabled: true };
function cursorAppOnlyNotice() { return ""; }
window.A4SXLocalCellStatus = ({ cellName, meshID }) => {
  if (cellName === "twin" && meshID === "msh_2") return { found: true, running: false, state: "stored" };
  return { found: false, running: false, state: "unknown" };
};
`, `
chat.suggested_name = "twin";
answers.AddOpenChat = { status: "approve_in_browser", user_code: "ABCD-EFGH", confirmation_code: "ABCD-EFGH", verify_url: "https://a4sx.example/meshes/claim", expires_in: 600, cell_name: "twin" };
snap = {
  at: "1",
  meshes: { meshes: [{ mesh_id: "msh_1", name: "one" }, { mesh_id: "msh_2", name: "two" }] },
  cells: { cells: [{ name: "twin", mesh_id: "msh_1", instance_id: "ins_1", local: { state: "running" } }] },
};
openAddCellWizard("msh_2", "two"); await settle();
$("#wizard-next").click(); await settle();
$("#wizard-next").click(); await settle();
assert.strictEqual(step(), "Step 3 of 4", document.body.textContent);

// Approval finishes; new cell ins_2 exists in msh_2 with local.start_error from proxy.log.
snap = {
  at: "2",
  meshes: snap.meshes,
  cells: {
    cells: [
      { name: "twin", mesh_id: "msh_1", instance_id: "ins_1", local: { state: "running" } },
      { name: "twin", mesh_id: "msh_2", instance_id: "ins_2", local: { state: "stored", start_error: "refusing to start: a live agent named twin already runs on island default" } },
    ],
  },
};
await runTimers(); await runTimers();
assert.strictEqual(step(), "Step 4 of 4", document.body.textContent);
const text = document.body.textContent;
assert.ok(text.includes("refusing to start: a live agent named twin already runs on island default"), "wizard must surface exact proxy reason: " + text);
assert.ok(/different name|another name/i.test(text), "wizard must tell user to pick another name: " + text);
assert.ok(!text.includes("Still waiting for twin to come online after 60 s"), "wizard must not fall back to generic 60s wait: " + text);
`)

	// Part (b): renderLive must NOT turn mesh B's stopped "twin" row into "running" using mesh A's running proxy.
	runPage(t,
		pageFuncs(t, src, "domEl", "cellsOf", "findByNameCI", "localCellState", "isLocalCellRunning", "cellTrouble",
			"cellStatePill", "cellDisplayStatePill", "stoppedByYou", "cellDotSpec", "cellStateDotEl",
			"pendingDraftsOf", "wakeHeldOf", "cellAttentionPill", "renderLive")+`
page("table#home-table", "div#modal-conversation");
$("#modal-conversation").hidden = true;
function renderCards() {}
function renderAttentionUI() {}
function updateDataInfo() {}
function computeAttention() { return { stoppedCells: [], waitingCells: [], items: [] }; }
let selectedItem = null;
let snap = {
  cells: {
    cells: [
      { name: "twin", mesh_id: "msh_1", instance_id: "ins_1", local: { state: "running" } },
      { name: "twin", mesh_id: "msh_2", instance_id: "ins_2", local: { state: "stored" } },
    ],
  },
  flows: { twin: { state: "running" } },
  proxies: { twin: { cell: "twin", mesh_id: "msh_1", instance_id: "ins_1", reachable: true, mesh: "up" } },
};
let live = {
  proxies: { twin: { cell: "twin", mesh_id: "msh_1", instance_id: "ins_1", reachable: true, mesh: "up" } },
  per_cell: {},
};
`, `
const tbody = domEl("tbody", null,
  domEl("tr", { dataset: { cell: "twin", meshId: "msh_1", instanceId: "ins_1" } },
    domEl("td", { class: "col-name" }, domEl("span", { class: "cell-name-wrap" })),
    domEl("td", { class: "act" }),
    domEl("td", { class: "col-state" }, domEl("span", { class: "pill pill-ok", text: "running" }))
  ),
  domEl("tr", { class: "dim", dataset: { cell: "twin", meshId: "msh_2", instanceId: "ins_2" } },
    domEl("td", { class: "col-name" }, domEl("span", { class: "cell-name-wrap" })),
    domEl("td", { class: "act" }),
    domEl("td", { class: "col-state" }, domEl("span", { class: "pill pill-dim", text: "stopped" }))
  )
);
$("#home-table").replaceChildren(tbody);
renderLive();
const rows = [...$$("#home-table tr[data-cell]")];
assert.strictEqual(rows[0].children[2].textContent, "running", "mesh A twin should stay running");
assert.notStrictEqual(rows[1].children[2].textContent, "running", "mesh B non-running twin must NOT show running in table");
assert.strictEqual(rows[1].children[2].textContent, "stopped", "mesh B non-running twin should stay stopped");
assert.ok(rows[1].classList.contains("dim"), "mesh B non-running twin row should stay dim");
`)
}

// Point 4: When "Make this session a cell" (enterAttachApproveMode) refuses an untrusted approval URL,
// it must withdraw/cancel the pending request via CancelAddChat just like Cancel does.
func TestMacClicks0005_Point4_EnterAttachApproveModeRefusesAndCancels(t *testing.T) {
	src := appJS(t)
	runPage(t,
		pageFuncs(t, src, "stopAttachApprovalPoll", "configuredApproveOrigin", "isTrustedApproveURL", "enterAttachApproveMode")+`
page("div#attach-modal-err");
const PINNED_APPROVE_ORIGIN = "https://session-exchange.com";
let attachApproveState = null, attachModalSeq = 0, attachModalCtx = { session: { session_id: "s-bad-url", harness: "claude-code", pid: 99 } };
function webBaseURL() { return "https://session-exchange.com"; }
function renderInlineErrorBox(el, msg) { el.textContent = msg; el.hidden = false; }
answers.CancelAddChat = { ok: true, status: "ok", summary: "Stopped." };
`, `
const ok = enterAttachApproveMode({
  status: "approve_in_browser",
  data: { verification_url: "http://evil.example/meshes/claim#clm_99", user_code: "ABCD-EFGH" },
}, { session: attachModalCtx.session });
await settle();
assert.strictEqual(ok, false);
assert.ok($("#attach-modal-err").textContent.includes("Nothing was attached."), $("#attach-modal-err").textContent);
assert.deepStrictEqual(
  called("CancelAddChat"),
  [["CancelAddChat", "claude-code", "s-bad-url", "http://evil.example/meshes/claim#clm_99"]],
  "refusing an untrusted approval URL must withdraw the pending claim via CancelAddChat"
);
`)
}

// Small #1: After deleting the last unattached chat when 0 chats exist (including after a stopped cell was forgotten),
// the sidebar must NOT display "All your chats are already in a mesh."
func TestMacClicks0005_Small1_NoWrongAllInMeshAfterDeletingLastUnattachedChat(t *testing.T) {
	// (a) Go backend: forgotten cell's stale dead binding in snap.Sessions must not linger as a mesh cell
	// when snap.Cells is cleanly empty, so after deleting the last unattached chat, tree has 0 items.
	tmp := t.TempDir()
	ui := &UI{
		prefsDir: tmp,
		snap: &status.Snapshot{
			At:     1000,
			Host:   "mac-mini",
			Cells:  map[string]any{"cells": []any{}},
			Errors: map[string]string{},
			Sessions: []status.Session{
				{SessionID: "sid-forgotten", Live: false, Cell: "oldcell", Mesh: "demo", Harness: "claude-code"},
				{SessionID: "sid-only-chat", PID: 55, Live: true, Name: "Loose chat", Harness: "claude-code"},
			},
		},
	}
	origScan := sidebarScanLocalChatsFn
	origOpen := discoverOpenChatsFn
	defer func() {
		sidebarScanLocalChatsFn = origScan
		discoverOpenChatsFn = origOpen
	}()
	sidebarScanLocalChatsFn = func(sessionbackup.ScanLocalChatsOptions) ([]sessionbackup.SidebarChat, error) { return nil, nil }
	discoverOpenChatsFn = func() status.OpenChatsView { return status.OpenChatsView{} }

	before := ui.GetSidebarTree()
	if before.TotalChats != 1 {
		t.Fatalf("before delete: TotalChats = %d (programs=%+v), want 1 (forgotten dead cell must not linger)", before.TotalChats, before.Programs)
	}
	delRes := ui.SidebarChatDelete("chat:claude:sid-only-chat", true, "")
	if !delRes.OK {
		t.Fatalf("SidebarChatDelete failed: %+v", delRes)
	}
	after := ui.GetSidebarTree()
	if after.TotalChats != 0 || len(after.Programs) != 0 {
		t.Fatalf("after deleting last unattached chat: TotalChats=%d programs=%d, want 0/0", after.TotalChats, len(after.Programs))
	}

	// (b) JS sidebar.js: "All your chats are already in a mesh." must only show when at least one chat is actually in a mesh.
	sbRaw, err := os.ReadFile(filepath.Join("assets", "sidebar.js"))
	if err != nil {
		t.Fatal(err)
	}
	sb := string(sbRaw)
	runPage(t, `
page("div#chat-sidebar-tree", "span#cs-chats-total", "button#sidebar-tab-chats");
const state = { tree: null, filter: "", chatScope: "unattached", showArchive: false, chatsCollapsed: false, activeChatId: "" };
function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "text") n.textContent = v;
      else if (k === "class") n.className = v;
      else if (v != null) n.setAttribute(k, String(v));
    }
  }
  for (const c of kids) {
    if (c != null) n.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
  }
  return n;
}
function ensureTreeOpenState() { return { programs: {}, folders: {}, older: {}, auto: {} }; }
function buildProgramNode(prog) {
  let count = 0;
  for (const f of prog.folders || []) count += (f.items || []).filter((it) => matchesScope(it)).length;
  count += (prog.no_folder || []).filter((it) => matchesScope(it)).length;
  return count > 0 ? { node: el("div"), count } : null;
}
function buildSection(sec) {
  const items = (sec.items || []).filter((it) => matchesScope(it));
  return items.length > 0 ? el("div") : null;
}
function renderKeyline() {}
function findChatInTree() { return null; }
function renderChatDetail() {}
`+jsPart(t, sb, "  function matchesScope(", "\n  function selectChat(")+
		jsPart(t, sb, "  function isChatsTabActive()", "\n  async function refreshSidebar()"), `
// 1. Standalone cell (is_cell: true, mesh_id: "") with 0 unattached chats -> must NOT claim "already in a mesh".
state.tree = {
  programs: [{ key: "claude", name: "Claude Code", folders: [], no_folder: [{ id: "cell:/lone", title: "lone", is_cell: true, mesh_id: "" }] }],
  pinned: [], folders: [], no_folder: [], archived: [],
};
renderSidebarTree();
assert.ok(!$("#chat-sidebar-tree").textContent.includes("All your chats are already in a mesh"), "standalone/non-mesh item must not trigger all-in-mesh copy: " + $("#chat-sidebar-tree").textContent);

// 2. Empty tree (0 chats left after deleting last unattached chat) -> must NOT claim "already in a mesh".
state.tree = { programs: [], pinned: [], folders: [], no_folder: [], archived: [] };
renderSidebarTree();
assert.ok(!$("#chat-sidebar-tree").textContent.includes("All your chats are already in a mesh"), "empty tree must not trigger all-in-mesh copy");

// 3. Real mesh cell (is_cell: true, mesh_id: "msh_1") with 0 unattached chats -> MUST show the all-in-mesh copy.
state.tree = {
  programs: [{ key: "claude", name: "Claude Code", folders: [], no_folder: [{ id: "cell:msh_1/work", title: "work", is_cell: true, mesh_id: "msh_1" }] }],
  pinned: [], folders: [], no_folder: [], archived: [],
};
renderSidebarTree();
assert.ok($("#chat-sidebar-tree").textContent.includes("All your chats are already in a mesh. You'll find them under Cells."), "real mesh cell should show all-in-mesh copy");
`)
}

// Small #2: JS checklist must NOT mark "Add 2 chats & send first hello" as Done when no message was sent.
func TestMacClicks0005_Small2_ChecklistJSTwoCellsNoHelloNotDone(t *testing.T) {
	src := appJS(t)
	runPage(t,
		pageFuncs(t, src, "cellsOf", "meCells", "meshesOf", "isSignedIn", "computeFirstRunChecklist"), `
const snap = {
  me: { signed_in: true },
  meshes: { meshes: [{ id: "m1", name: "Home" }] },
  cells: { cells: [{ name: "alpha", mesh_id: "m1" }, { name: "beta", mesh_id: "m1" }] },
};
const noMsg = computeFirstRunChecklist(snap, null, false);
assert.strictEqual(noMsg.steps[2].id, "two_cells_connected");
assert.strictEqual(noMsg.steps[2].done, false, "Add 2 chats & send first hello must NOT be Done when no message was sent");
assert.strictEqual(noMsg.done_count, 2);
assert.strictEqual(noMsg.next_step, "two_cells_connected");

const afterSent = computeFirstRunChecklist(snap, { hour: { sent: 1 } }, false);
assert.strictEqual(afterSent.steps[2].done, true, "step 3 should be Done once a message has been sent");
assert.strictEqual(afterSent.done_count, 3);
assert.strictEqual(afterSent.next_step, "first_reply_received");
`)
}

// Small #4: (a) Pair window title must show cell names + disambiguating context instead of raw ins_... <-> ins_...
// (b) Stop cell confirmation questions must include the mesh name.
func TestMacClicks0005_Small4_PairWindowTitleUsesNamesAndStopQuestionNamesMesh(t *testing.T) {
	src := appJS(t)
	// Part (a): Traffic pair popover title when two cells share the same name.
	runPage(t,
		pageFuncs(t, src, "domEl", "cellsOf", "meshesOf", "meshDisplayName", "meshNameById", "quoteOf", "ownerDisplayOf")+
			jsPart(t, src, "// traffic pairs: begin", "\n// traffic table: end")+
			"\n"+pageFuncs(t, src, "openMatrixPopover")+`
page("table#traffic-matrix", "div#matrix-partial", "div#matrix-local", "div#matrix-popover",
  "div#mpop-title", "div#mpop-current", "div#mpop-explain", "button#mpop-close");
$("#matrix-popover").hidden = true;
let meshSel = "msh_demo", matrixFilter = "", matrixPopoverCtx = null, matrixPopoverTrigger = null;
const cellIndex = new Map([["twin", { running: true }]]);
let snap = {
  meshes: { meshes: [{ mesh_id: "msh_demo", name: "demo" }] },
  cells: { cells: [{ name: "twin", mesh_id: "msh_demo", instance_id: "ins_9c76aaaa" }] },
};
function allMeshCells() {
  return [
    { name: "twin", mesh_id: "msh_demo", instance_id: "ins_9c76aaaa", own: true, presence: "online" },
    { name: "twin", mesh_id: "msh_demo", instance_id: "ins_794cbbbb", own: false, owner: "Alice", presence: "online" },
  ];
}
function closeCtxMenu() {}
function closeAccountPopover() {}
`, `
const matrix = {
  cells: [
    { instance_id: "ins_9c76aaaa", name: "twin", own: true },
    { instance_id: "ins_794cbbbb", name: "twin", own: false },
  ],
  rows: [
    { src: "ins_9c76aaaa", out: [{ dst: "ins_794cbbbb", caps: ["message", "reply"], both: true }] },
    { src: "ins_794cbbbb", out: [{ dst: "ins_9c76aaaa", caps: ["message", "reply"], both: true }] },
  ],
};
renderTrafficMatrix("msh_demo", { matrix });
const pill = $("#traffic-matrix button.matrix-pill");
assert.ok(pill, "expected a matrix pair pill");
openMatrixPopover(pill);
const title = $("#mpop-title").textContent;
assert.ok(!title.includes("ins_9c76") && !title.includes("ins_794c"), "pair window title must NOT show raw instance IDs: " + title);
assert.ok(title.includes("twin") && title.includes("↔"), "pair window title must show cell names with ↔: " + title);
assert.ok(title.includes("This computer") && title.includes("Alice"), "pair window title must disambiguate both twins: " + title);
// Underlying RPC refs must still use the exact instance IDs so rules target the right pair.
assert.strictEqual(matrixPopoverCtx.from, "ins_9c76aaaa");
assert.strictEqual(matrixPopoverCtx.to, "ins_794cbbbb");
`)

	// Part (b): Stop cell confirmation modal in app.js includes the mesh name.
	runPage(t,
		pageFuncs(t, src, "meshesOf", "meshDisplayName", "meshNameById", "confirmStopCellAction")+`
let snap = { meshes: { meshes: [{ mesh_id: "msh_demo", name: "demo" }] }, cells: { cells: [{ name: "twin", mesh_id: "msh_demo", instance_id: "ins_1" }] } };
const cellIndex = new Map([["twin", { name: "twin", mesh_id: "msh_demo", mesh_name: "demo" }]]);
function localCellAt(name, meshID) { return { name, mesh_id: meshID || "msh_demo", mesh_name: "demo" }; }
let asked = null;
function openConfirmModal(q) { asked = q; }
function runCellAction() {}
`, `
confirmStopCellAction("twin", { meshID: "msh_demo", instanceID: "ins_1" });
assert.ok(asked, "confirm modal should open");
assert.ok(asked.title.includes("demo"), "stop cell confirmation title must name the mesh: " + asked.title);
`)

	// Part (c): Stop cell confirmation dialog in sidebar.js includes the mesh name.
	sbRaw, err := os.ReadFile(filepath.Join("assets", "sidebar.js"))
	if err != nil {
		t.Fatal(err)
	}
	sb := string(sbRaw)
	runPage(t, `
let asked = null;
function el(tag, attrs) { return { tag, text: attrs && attrs.text || "" }; }
function openDialog(d) { asked = d; }
function callUI() {}
function showToast() {}
function refreshSidebar() {}
const state = { activeChatId: "", detailNotice: "" };
window.A4SXMeshNameById = (id) => (id === "msh_demo" ? "demo" : id);
`+jsPart(t, sb, "  function confirmStopCell(", "\n  function confirmStopAndRelaunch("), `
confirmStopCell({ id: "cell:msh_demo/twin", cell_name: "twin", mesh_id: "msh_demo", instance_id: "ins_1" });
assert.ok(asked, "sidebar stop dialog should open");
assert.ok(asked.title.includes("demo"), "sidebar stop confirmation title must name the mesh: " + asked.title);
`)
}

// Small #5: Right after a mesh is created, the sidebar must show its real name immediately instead of raw msh_...
func TestMacClicks0005_Small5_CreatedMeshShowsRealNameImmediatelyInSidebar(t *testing.T) {
	// (a) Go UI.CreateMesh updates cached snapshot immediately before async refresh finishes.
	blockRefresh := make(chan struct{})
	defer close(blockRefresh)
	ui := &UI{
		snap: &status.Snapshot{
			Meshes: map[string]any{"meshes": []any{}},
		},
		takeFn: func(status.Amdx) status.Snapshot {
			<-blockRefresh
			return status.Snapshot{}
		},
		actions: &status.ActionRunner{
			CLI: status.Amdx{Bin: "fake"},
			RunCmd: func(_ context.Context, args []string) (status.CommandOutput, error) {
				return status.CommandOutput{Stdout: []byte(`{"mesh_id":"msh_new99","name":"demo"}`)}, nil
			},
		},
	}
	res := ui.CreateMesh("demo", "", "")
	if !res.OK {
		t.Fatalf("CreateMesh failed: %+v", res)
	}
	gotSnap := ui.Snapshot()
	mMap, _ := gotSnap.Meshes.(map[string]any)
	list, _ := mMap["meshes"].([]any)
	found := false
	for _, it := range list {
		if m, ok := it.(map[string]any); ok && m["mesh_id"] == "msh_new99" && m["name"] == "demo" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected Snapshot().Meshes to immediately include created mesh 'demo' (msh_new99), got %+v", gotSnap.Meshes)
	}

	// (b) JS sidebar immediately renders "demo" instead of raw "msh_new99" right after create succeeds (before loadSnap resolves).
	src := appJS(t)
	submitSlice := jsPart(t, src, `$("#cmesh-submit").onclick = async () => {`, "\n// 2) Create Cell Modal")
	if !strings.Contains(submitSlice, "CreateMeshWithOptions") {
		t.Fatalf("could not slice #cmesh-submit handler")
	}
	runPage(t,
		pageFuncs(t, src, "domEl", "cellsOf", "meshesOf", "rememberCreatedMesh", "meshDisplayName", "meshNameById", "isMeshPeersDeferred",
			"isPresenceUnavailable", "presenceSnapshot", "meshCellKey", "localCellState", "findByNameCI",
			"sameLocalCell", "renderSidebarScopes")+`
const createdMeshNames = new Map();
page("div#sidebar-scopes", "input#cmesh-name", "input#cmesh-desc", "select#cmesh-visibility",
  "input#cmesh-protocol", "input#cmesh-protocol-ver", "input#cmesh-manifest-digest", "input#cmesh-manifest-ref",
  "div#cmesh-err", "button#cmesh-submit", "details#cmesh-advanced");
$("#cmesh-name").value = "demo";
$("#cmesh-visibility").value = "private";
let createMeshBusy = false, createMeshPolicy = "grants", createMeshJoinPolicy = "approval";
let pendingCreatedMeshID = "", pendingCreatedMeshUntil = 0;
let meshSel = null, currentView = "home", trafficScopeMesh = null, trafficScopeCell = null;
let liveFetchFailed = false, live = { source: "v1/status", proxies: {} };
let snap = { host: "mac", errors: {}, meshes: { meshes: [] }, cells: { cells: [] }, proxies: {} };
const peerLiveCache = new Map();
function validateCreateMeshManifest() { return null; }
function clearModalError() {}
function closeCreateMeshModal() {}
function showToast() {}
function selectEntity() {}
function switchView(v) { currentView = v; renderSidebarScopes(); }
function loadSnap() {} // intentionally does NOT resolve yet — simulates the several-second delay
function allMeshCells() { return []; }
answers.CreateMeshWithOptions = { ok: true, status: "ok", summary: "Created mesh demo", data: { mesh_id: "msh_new99", name: "demo" } };
`+submitSlice, `
await $("#cmesh-submit").onclick();
await settle();
const sidebarText = $("#sidebar-scopes").textContent;
assert.ok(sidebarText.includes("demo"), "sidebar must immediately show the new mesh's real name 'demo', got: " + sidebarText);
assert.ok(!sidebarText.includes("msh_new99"), "sidebar must NOT show raw mesh ID 'msh_new99', got: " + sidebarText);
assert.strictEqual(meshNameById("msh_new99"), "demo", "meshNameById must immediately resolve 'demo'");
`)
}
