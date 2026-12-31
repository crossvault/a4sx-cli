package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// pageFuncs takes whole top-level functions out of app.js.
func pageFuncs(t *testing.T, src string, names ...string) string {
	t.Helper()
	var b strings.Builder
	for _, n := range names {
		start := "\nfunction " + n + "("
		if !strings.Contains(src, start) {
			start = "\nasync function " + n + "("
		}
		b.WriteString(jsPart(t, src, start, "\n}\n") + "\n}\n")
	}
	return b.String()
}

// runPage runs parts of the page in Node with testdata/page_dom.js in place of the browser.
func runPage(t *testing.T, parts, test string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("A4SX_TESTS_NEED_NODE") != "" {
			t.Fatal(err)
		}
		t.Skip("no Node.js to run parts of the page")
	}
	dom, err := os.ReadFile(filepath.Join("testdata", "page_dom.js"))
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "page.cjs")
	js := string(dom) + parts + "\n(async () => {\n" + test + "\n})().catch((e) => { console.error(e); process.exit(1); });\n"
	if err := os.WriteFile(file, []byte(js), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(node, file).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// wizardParts is the whole "Add a cell" window with what it needs from the page around it.
func wizardParts(t *testing.T, src string) string {
	return pageFuncs(t, src, "domEl", "cellsOf", "meshesOf") +
		jsPart(t, src, "function normalizeWizardMeshName(", "\nfunction openAddCellWizard(") +
		pageFuncs(t, src, "openAddCellWizard", "addChatNormName", "addChatSessionMatches", "detectAddChatApprovalDone") + `
let snap = { at: "1", cells: [], meshes: { meshes: [{ mesh_id: "msh_1", name: "team" }] } };
const toasts = [];
function allMeshCells(mid, s) { return cellsOf(s).filter((c) => c.mesh_id === mid); }
function meshDisplayName(m) { return m.name || m.mesh_id; }
function rememberModalTrigger() {}
function restoreModalFocus() {}
function stopAddChatApprovalPoll() {}
function clearModalError(el) { el.replaceChildren(); el.hidden = true; }
function renderInlineErrorBox(el, msg) { el.textContent = msg; el.hidden = false; }
function showModalError(el, res, o) { el.textContent = (res && res.summary) || o.fallback; el.hidden = false; }
function showToast(r) { toasts.push(r); }
function mayHaveChanged() { return false; }
function isTrustedApproveURL(u) { return String(u).startsWith("https://a4sx.example/"); }
function copyText() {}
function loadSnap() {}
function wizardIcon() { return null; }
function programTile() { return null; }
const chat = { session_id: "s1", pid: 11, harness: "claude-code", can_attach: true, title: "Work", suggested_name: "work" };
answers.OpenChats = { chats: [chat] };
answers.AddOpenChat = { status: "approve_in_browser", user_code: "ABCD-EFGH", confirmation_code: "ABCD-EFGH", verify_url: "https://a4sx.example/meshes/claim", expires_in: 600, cell_name: "work" };
answers.Snapshot = () => snap;
const step = () => $(".wizard-step-tag").textContent;
`
}

// Without a program to start with, the window offers a program that it also lists.
func TestWizardStartsWithAListedProgram(t *testing.T) {
	src := appJS(t)
	runPage(t, wizardParts(t, src), `
openAddCellWizard();
await settle();
assert.ok($(".wizard-row.selected") || $("[aria-checked=true]"), "no program is chosen");
$("#wizard-next").click();
await settle();
assert.strictEqual(step(), "Step 2 of 4", document.body.textContent);
`)
}

// The window has only a sign-in code, never the number of a join request: it asks to withdraw nothing and doesn't say
// that it did.
func TestWizardDoesntClaimToWithdraw(t *testing.T) {
	src := appJS(t)
	runPage(t, wizardParts(t, src), `
for (const button of ["#wizard-back", "#wizard-cancel"]) {
  openAddCellWizard("msh_1", "team");
  await settle();
  $("#wizard-next").click(); await settle();
  $("#wizard-next").click(); await settle();
  assert.strictEqual(step(), "Step 3 of 4", document.body.textContent);
  assert.ok(!document.body.textContent.includes("withdraws"), document.body.textContent);
  assert.ok(document.body.textContent.includes("doesn't withdraw the request"), document.body.textContent);
  $(button).click(); await settle();
  assert.deepStrictEqual(called("WithdrawMeshRequest"), []);
}
`)
	var ui UI
	w := NewAddCellWizard(true)
	_, _ = w.Start()
	_, _ = w.SelectProgramChat("claude-code", WizardChatModeOpen, "cc-1", "Design review")
	_, _ = w.SelectMesh("m1", "Home Studio", false, "design-cc")
	_, _, _ = w.BeginBrowserApproval("ABCD-EFGH", "https://a4sx.example/meshes/claim")
	w.ui = &ui
	if fn, id := w.takePendingWithdrawalLocked(); fn != nil || id != "" {
		t.Errorf("would withdraw %q: that is a sign-in code, not a join request", id)
	}
}

// Cancel and Back work while the app is still asking for the approval: nothing opens, starts or connects afterwards.
func TestWizardCancelWhileBusy(t *testing.T) {
	src := appJS(t)
	runPage(t, wizardParts(t, src), `
const done = { ok: true, status: "ok", summary: "Added", cell_name: "work" };
const approve = answers.AddOpenChat;
const toStep2 = async () => {
  openAddCellWizard("msh_1", "team"); await settle();
  $("#wizard-next").click(); await settle();
  assert.strictEqual(step(), "Step 2 of 4");
};
// Cancel, then the answer comes: no window, no timer, no start; what the app is doing is told to stop.
for (const res of [approve, done]) {
  calls.length = 0;
  answers.AddOpenChat = later();
  await toStep2();
  $("#wizard-next").click(); await settle();
  $("#wizard-cancel").click(); await settle();
  assert.strictEqual(called("CancelPendingAction").length, 1);
  answers.AddOpenChat.give(res); await settle();
  assert.strictEqual($("#modal-add-cell-wizard"), null);
  assert.deepStrictEqual(called("AttachToMesh"), []);
  assert.strictEqual([...timers.values()].filter((t) => !t.once).length, 0, "a poll runs on without a window");
}
// Back, then the answer comes: the window stays on the step the person chose.
calls.length = 0;
answers.AddOpenChat = later();
await toStep2();
$("#wizard-next").click(); await settle();
$("#wizard-back").click(); await settle();
answers.AddOpenChat.give(approve); await settle();
assert.strictEqual(step(), "Step 1 of 4");
$("#wizard-cancel").click();
// Back during "Create a mesh": no cell is added; the mesh that was made is there to choose, not made twice.
calls.length = 0;
snap.meshes.meshes = [];
answers.CreateMesh = later(); answers.AddOpenChat = approve;
openAddCellWizard("", "team"); await settle();
$("#wizard-next").click(); await settle();
$("#wizard-new-mesh-name").value = "team";
$("#wizard-next").click(); await settle();
assert.strictEqual(called("CreateMesh").length, 1, document.body.textContent);
$("#wizard-cancel").click(); await settle();
answers.CreateMesh.give({ ok: true, data: { mesh_id: "msh_9" } }); await settle();
assert.deepStrictEqual(called("AddOpenChat"), []);
// Cancel while a poll is waiting for its answer: the approval that arrives starts nothing, and a second window keeps its own poll.
calls.length = 0;
snap.meshes.meshes = [{ mesh_id: "msh_1", name: "team" }];
answers.AttachToMesh = { ok: true };
await toStep2();
$("#wizard-next").click(); await settle();
assert.strictEqual(step(), "Step 3 of 4");
const answer = later();
answers.Snapshot = () => answer;
await runTimers();
$("#wizard-cancel").click();
answers.Snapshot = () => snap;
await toStep2();
$("#wizard-next").click(); await settle();
assert.strictEqual(step(), "Step 3 of 4");
const polls = [...timers.values()].filter((t) => !t.once).length;
assert.strictEqual(polls, 1);
answer.give({ ...snap, sessions: [{ session_id: "s1", cell: "work" }] }); await settle();
assert.deepStrictEqual(called("AttachToMesh"), []);
assert.strictEqual([...timers.values()].filter((t) => !t.once).length, polls, "the closed window stopped the open window's poll");
`)
}

// After the approval a4sx connects the chat by itself. The window waits for that and starts nothing of its own: an error of
// such a start was shown as "Could not start" for a cell that came online two seconds later.
func TestWizardWaitsForTheCellAfterTheApproval(t *testing.T) {
	src := appJS(t)
	runPage(t, wizardParts(t, src), `
let online = false;
window.A4SXLocalCellStatus = () => ({ found: online, running: online });
answers.AttachToMesh = { ok: false, status: "error", summary: "Couldn't attach to mesh" };
openAddCellWizard("msh_1", "team"); await settle();
$("#wizard-next").click(); await settle();
$("#wizard-next").click(); await settle();
assert.strictEqual(step(), "Step 3 of 4");
snap = { ...snap, at: "2", cells: { cells: [{ name: "work", mesh_id: "msh_1" }] } };
await runTimers();
assert.ok(document.body.textContent.includes("Approved!"), document.body.textContent);
assert.ok(!document.body.textContent.includes("Could not start"), document.body.textContent);
assert.deepStrictEqual(called("AttachToMesh"), []);
online = true;
await runTimers();
assert.strictEqual(step(), "Step 4 of 4");
assert.strictEqual($("#wizard-start-failed-banner"), null, document.body.textContent);
`)
}

// The cell's name belongs to the chat it was made for: another chat gets its own. The mesh chosen beforehand is named.
func TestWizardNameFollowsTheChat(t *testing.T) {
	src := appJS(t)
	runPage(t, wizardParts(t, src), `
snap.meshes.meshes.push({ mesh_id: "msh_2", name: "other" });
answers.OpenChats = { chats: [chat, { ...chat, session_id: "s2", pid: 12, title: "Play", suggested_name: "play" }] };
openAddCellWizard("msh_1"); await settle();
$("#wizard-next").click(); await settle();
assert.strictEqual($("#wizard-cell-name").value, "work");
assert.ok(document.body.textContent.includes('cells in "team"'), document.body.textContent);
$("#wizard-back").click(); await settle();
[...document.querySelectorAll(".wizard-row")].find((r) => r.textContent.includes("Play")).click(); await settle();
$("#wizard-next").click(); await settle();
assert.strictEqual($("#wizard-cell-name").value, "play");
$("#wizard-cell-name").value = "mine"; $("#wizard-cell-name").listeners.input.forEach((f) => f());
$("#wizard-back").click(); await settle();
$("#wizard-next").click(); await settle();
assert.strictEqual($("#wizard-cell-name").value, "mine", "a typed name stays with its chat");
`)
}

// A running cell of the same name in another mesh doesn't make this one count as connected.
func TestNamesakeInAnotherMeshIsNotOnline(t *testing.T) {
	src := appJS(t)
	runPage(t, pageFuncs(t, src, "cellsOf", "findByNameCI", "localCellState")+`
let live = null, snap = null;
`+jsPart(t, src, "window.A4SXLocalCellStatus = ", "\n};\n")+"\n};\n", `
const run = { reachable: true, mesh: "running" };
const other = { name: "work", mesh_id: "msh_2" };
const status = (s, l) => { snap = { ...s, cells: { cells: s.cells } }; live = l || null; return window.A4SXLocalCellStatus({ cellName: "work", meshID: "msh_1" }); };
assert.strictEqual(status({ cells: [other], proxies: { work: run } }).running, false, "its program is the other mesh's");
assert.strictEqual(status({ cells: [other] }, { proxies: { work: run } }).running, false);
assert.strictEqual(status({ cells: [], proxies: { work: { ...run, mesh_id: "msh_2" } } }).running, false);
assert.strictEqual(status({ cells: [other], flows: { work: { state: "live" } } }).running, false);
// this mesh's own one, and one that is only just there and has no mesh yet
assert.strictEqual(status({ cells: [other], proxies: { work: { ...run, mesh_id: "msh_1" } } }).running, true);
assert.strictEqual(status({ cells: [], proxies: { work: run } }).running, true);
assert.strictEqual(status({ cells: [{ name: "work", mesh_id: "msh_1", local: { state: "running" } }] }).running, true);
// both on this computer: the one that is stopped isn't shown as running because of the other's program
const own = { name: "work", mesh_id: "msh_1", local: { state: "stopped" } };
assert.strictEqual(status({ cells: [own, other], proxies: { work: { ...run, mesh_id: "msh_2" } } }).running, false);
assert.strictEqual(status({ cells: [own, other], proxies: { work: { ...run, mesh_id: "msh_1" } } }).running, true);
`)
}

// A chat that was closed while the window waits for the approval wasn't attached, and another cell that turns up in the
// mesh meanwhile isn't the one that was asked for.
func TestClosedChatIsNotAttached(t *testing.T) {
	src := appJS(t)
	runPage(t, pageFuncs(t, src, "cellsOf", "snapshotCellIsRunning", "sessionMatchesTarget", "detectAttachApprovalDone", "pollAttachApproval")+`
page("div#attach-modal-err", "div#attach-approve-hint");
let snap = { at: 1 }, attachModalCtx = null, attachApproveState = null;
const drawer = [];
const isLocalCellRunning = () => false, approveInBrowserWaitingHint = () => "waiting";
const render = () => {}, loadAccounts = () => {}, loadSnap = () => {}, loadLive = () => {}, closeAttachModal = () => {};
const stopAttachApprovalPoll = () => { attachApproveState = null; }, formatAttachSessionResult = (r) => ({ result: r });
const showActionDrawer = (r) => drawer.push(r.summary), makeActionBtn = () => null;
const showModalError = () => {}, renderInlineErrorBox = (el, msg) => { el.textContent = msg; el.hidden = false; };
const state = () => ({ seq: 1, expiresAtMs: Date.now() + 1e6, cellName: "work", meshID: "msh_1", sessionID: "s1", pid: 0, wasUnattached: true, hasBaseline: true, baselineCells: new Set(["old"]), baselineRunning: new Set() });
`, `
const go = async (s) => { attachApproveState = state(); drawer.length = 0; $("#attach-modal-err").textContent = ""; answers.Snapshot = s; await pollAttachApproval(1); await settle(); };
const open = { session_id: "s1", live: true };
await go({ at: 2, cells: { cells: [] }, sessions: [] });
assert.deepStrictEqual(drawer, []);
assert.strictEqual($("#attach-modal-err").textContent, "This chat was closed. Nothing was added.");
assert.strictEqual(attachApproveState, null, "it waits on for a chat that is gone");
await go({ at: 3, cells: { cells: [{ name: "other", mesh_id: "msh_1" }] }, sessions: [open] });
assert.deepStrictEqual(drawer, [], "another cell");
assert.ok(attachApproveState, "it stopped waiting");
await go({ at: 4, cells: { cells: [{ name: "work", mesh_id: "msh_1" }] }, sessions: [open] });
assert.deepStrictEqual(drawer, ["Cell work attached to mesh"]);
await go({ at: 5, cells: { cells: [] }, sessions: [{ ...open, cell: "work" }] });
assert.deepStrictEqual(drawer, ["Cell work attached to mesh"]);
`)
}

// An answer about one invite isn't shown for another one that was pasted meanwhile, and Enter doesn't join by itself.
func TestPreviewOfAnOlderInvite(t *testing.T) {
	src := appJS(t)
	runPage(t, pageFuncs(t, src, "domEl", "quoteOf", "foreignLine", "clearJoinMeshAutoPreview", "syncJoinSubmit")+`
page("input#jmesh-code", "button#jmesh-preview-btn", "button#jmesh-submit", "div#jmesh-err", "div#jmesh-preview-box", "div#modal-join-mesh");
let joinMeshAutoTimer = null, joinMeshBusy = false, joinMeshMode = "invite", joinMeshChecked = "";
const clearModalError = (el) => { el.hidden = true; }, renderInlineErrorBox = () => {}, showInviteModalError = () => {}, formatInviteExpiry = () => "", safeErrorText = String;
`+jsPart(t, src, `$("#jmesh-code").oninput = `, "\n};\n")+"\n};\n"+jsPart(t, src, `$("#jmesh-preview-btn").onclick = `, "\n};\n")+"\n};\n", `
const code = $("#jmesh-code"), join = $("#jmesh-submit"), box = $("#jmesh-preview-box");
const A = "a4sx_minv_AAAAAAAAAAAAAAAAAAAA", B = "a4sx_minv_BBBBBBBBBBBBBBBBBBBB";
const type = (v) => { code.value = v; code.oninput(); };
const answer = {};
answers.PreviewMeshInvite = (t) => (answer[t] = later());
code.focus();
type(A); await runTimers();
type(B); await settle();
answer[A].give({ ok: true, data: { card: { name: "Team A" } } }); await settle();
assert.strictEqual(join.textContent, "Join mesh");
assert.ok(!box.textContent.includes("Team A"), box.textContent);
await runTimers();
answer[B].give({ ok: true, data: { card: { name: "Team B" } } }); await settle();
assert.strictEqual(join.textContent, "Join “Team B”");
assert.ok(box.textContent.includes("Team B") && !box.hidden);
assert.strictEqual(document.activeElement, code, "the next Enter would join");
`)
}

// A repair that worked isn't reported as failed: the switches answer with their new state, not with "ok".
func TestRepairCardSaysWhatHappened(t *testing.T) {
	src := appJS(t)
	runPage(t, `
let snap = {}, installAsked = 0, signIns = 0;
const toasts = [], showToast = (r) => toasts.push([r.ok, r.summary]);
const loadSnap = () => {}, loadRepairCards = () => {}, openInstallA4SXModal = () => { installAsked++; }, beginLogin = async () => { signIns++; };
const appPlatform = "windows", autostartErrorText = (c) => (c === "known" ? "A known reason." : ""), safeErrorText = (s) => String(s || "");
`+pageFuncs(t, src, "runRepairAction")+jsPart(t, src, "// switch answer: begin", "// switch answer: end"), `
const act = async (target, res) => { toasts.length = 0; answers[target] = res; await runRepairAction({ kind: "rpc", target }); return toasts; };
for (const target of ["SetWatchdog", "SetLoginAutostart"]) {
  assert.deepStrictEqual(await act(target, { enabled: true, supported: true }), [[true, ""]]);
  assert.deepStrictEqual(await act(target, { enabled: false, supported: true, error: "known" }), [[false, "A known reason."]]);
  assert.deepStrictEqual(await act(target, { enabled: true, supported: true, error: "odd" }), [[false, "Couldn't change the restart setting. Try again."]]);
  installAsked = 0;
  assert.deepStrictEqual(await act(target, { enabled: false, supported: true, needs_install: true }), []);
  assert.strictEqual(installAsked, 1);
}
assert.deepStrictEqual(await act("DismissRollbackNotice", true), [[true, ""]]);
assert.deepStrictEqual(await act("StartLogin", { in_progress: true, ok: false, status: "waiting" }), []);
assert.strictEqual(signIns, 1);
assert.deepStrictEqual(await act("FixFolderPermissions", { ok: true, summary: "Fixed" }), [[true, "Fixed"]]);
`)
}

// "Refresh peers" keeps its list only until the next look at the mesh.
func TestRefreshedCellsDontStayOld(t *testing.T) {
	src := appJS(t)
	runPage(t, pageFuncs(t, src, "cellsOf", "meCells", "meshesOf", "meshCellKey", "findByNameCI", "localCellState", "sameLocalCell", "allMeshCells")+`
let snap = null, live = null, peerLiveCache = new Map();
`, `
const cell = (name, presence, more) => ({ name, instance_id: "ins_" + name, own: false, presence, ...more });
const show = (at, peers, more) => allMeshCells("msh_1", { at, mesh_peers: peers ? { msh_1: { peers } } : {}, ...more }).map((c) => c.name + " " + c.presence + (c.access ? " " + c.access : ""));
peerLiveCache.set("msh_1", { at: 100, peers: [cell("a", "online", { access: "yes" }), cell("gone", "online")] });
assert.deepStrictEqual(show(90, [cell("a", "offline"), cell("gone", "offline")]), ["a online yes", "gone online"], "the refreshed list is the newer one");
assert.deepStrictEqual(show(130, [cell("a", "offline"), cell("new", "online")]), ["a offline yes", "new online"]);
assert.deepStrictEqual(show(130, null), ["a online yes", "gone online"], "nothing newer about this mesh");
assert.deepStrictEqual(show(130, [cell("a", "offline")], { mesh_peers_incomplete: { msh_1: "Couldn't load" } }), ["a online yes", "gone online"], "the newer look failed and shows an older list");
`)
	if !strings.Contains(src, "peerLiveCache.set(meshID, { at: askedAt,") {
		t.Error("the refreshed list doesn't say how old it is")
	}
}

// The button does what it says, also when a4sx answers "on" together with an error.
func TestRestartSwitchDoesWhatItSays(t *testing.T) {
	src := appJS(t)
	helper := ""
	if strings.Contains(src, "function watchdogIsOn(") {
		helper = pageFuncs(t, src, "watchdogIsOn")
	}
	runPage(t, `
let snap = null, hostSetupState = null, autostartState = null, watchdogBusy = false, autostartBusy = false, againView = null;
const appPlatform = "windows";
Object.defineProperty(El.prototype, "parentElement", { get() { return this.parentNode; } });
page("div#setup-box", "button#setup-watchdog-toggle");
$("#setup-box").appendChild(document.createElement("div")).id = "setup-watchdog-status";
const renderInspector = () => {}, loadAutostart = () => {}, loadSnap = () => {}, showToast = () => {}, openInstallA4SXModal = () => {}, safeErrorText = String;
`+helper+jsPart(t, src, "function renderHostSetup() {", "\n  const autoUnknown")+"\n}\n"+pageFuncs(t, src, "toggleWatchdog"), `
answers.SetWatchdog = (on) => ({ enabled: on, supported: true });
for (const [wd, label] of [[{ enabled: true, supported: true, error: "x" }, "Turn on"], [{ enabled: true, supported: true }, "Turn off"], [{ enabled: false, supported: true }, "Turn on"]]) {
  calls.length = 0;
  hostSetupState = { watchdog: wd };
  renderHostSetup();
  assert.strictEqual($("#setup-watchdog-toggle").textContent, label);
  await toggleWatchdog();
  assert.deepStrictEqual(called("SetWatchdog"), [["SetWatchdog", label === "Turn on"]]);
}
`)
}

// a4sx itself goes on waiting for the approval after Cancel and adds the chat when it comes (internal/attachcmd,
// pollMain). The window says so where the person leaves, also when the request turns up only after Cancel.
func TestWizardSaysAnApprovalStillCounts(t *testing.T) {
	src := appJS(t)
	runPage(t, wizardParts(t, src), `
const honest = "Until it expires it can still be approved, and this chat is then added to the mesh.";
const toStep2 = async () => { openAddCellWizard("msh_1", "team"); await settle(); $("#wizard-next").click(); await settle(); };
await toStep2();
$("#wizard-next").click(); await settle();
assert.ok(document.body.textContent.includes("Back or Cancel doesn't withdraw the request. " + honest), document.body.textContent);
$("#wizard-cancel").click();
assert.deepStrictEqual(toasts, []);
for (const leave of ["#wizard-back", "#wizard-cancel"]) {
  const approve = answers.AddOpenChat;
  toasts.length = 0;
  answers.AddOpenChat = later();
  await toStep2();
  $("#wizard-next").click(); await settle();
  $(leave).click();
  answers.AddOpenChat.give(approve); await settle();
  assert.deepStrictEqual(toasts.map((x) => x.summary), ["The request was already sent. " + honest]);
  answers.AddOpenChat = approve;
}
`)
	html, err := os.ReadFile("add_cell_wizard.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(html), "Back or Cancel doesn't withdraw the request. Until it expires it can still be approved") {
		t.Error("the wizard's own page doesn't say it")
	}
}

// Where a4sx checks before it adds the chat (can_stop), Back and Cancel really stop the request, once, with its own address,
// also when the answer comes only after they were pressed. The window promises only that.
func TestWizardStopsTheRequest(t *testing.T) {
	src := appJS(t)
	runPage(t, pageFuncs(t, src, "stopAddChatRequest")+wizardParts(t, src), `
const stopped = { ok: true, status: "ok", summary: "Stopped. If somebody still approves the request, this chat isn't added." };
answers.CancelAddChat = stopped;
answers.AddOpenChat = { ...answers.AddOpenChat, can_stop: true, verify_url: "https://a4sx.example/meshes/claim#clm_1" };
const toStep2 = async () => { openAddCellWizard("msh_1", "team"); await settle(); $("#wizard-next").click(); await settle(); };
for (const leave of ["#wizard-back", "#wizard-cancel"]) {
  calls.length = 0; toasts.length = 0;
  await toStep2();
  $("#wizard-next").click(); await settle();
  assert.ok(document.body.textContent.includes("Back or Cancel stops the request"), document.body.textContent);
  assert.ok(!document.body.textContent.includes("doesn't withdraw"), document.body.textContent);
  $(leave).click(); await settle();
  assert.deepStrictEqual(called("CancelAddChat"), [["CancelAddChat", "claude-code", "s1", "https://a4sx.example/meshes/claim#clm_1"]]);
  assert.deepStrictEqual(toasts.map((x) => x.summary), [stopped.summary]);
  if ($("#wizard-cancel")) { $("#wizard-cancel").click(); await settle(); }
  assert.strictEqual(called("CancelAddChat").length, 1);

  const approve = answers.AddOpenChat;
  calls.length = 0; toasts.length = 0;
  answers.AddOpenChat = later();
  await toStep2();
  $("#wizard-next").click(); await settle();
  $(leave).click();
  answers.AddOpenChat.give(approve); await settle();
  assert.strictEqual(called("CancelAddChat").length, 1);
  assert.deepStrictEqual(toasts.map((x) => x.summary), [stopped.summary]);
  answers.AddOpenChat = approve;
  if ($("#wizard-cancel")) { $("#wizard-cancel").click(); await settle(); }
}
`)
}

// The server says with a snapshot only how many requests a mesh has, without an id: never a row
// that can't be answered, but the right number, and the list is loaded again when the number says something else.
func TestRequestsAreCountedAsTheServerSaysThem(t *testing.T) {
	src := appJS(t)
	runPage(t, pageFuncs(t, src, "meshesOf", "itemMatchesMesh", "pendingRequestsForMesh", "requestCountForMesh", "requestCountOf")+`
const snap = null, meshRequestsCache = new Map();
`, `
const s = (at, count) => ({ at, meshes: { meshes: [{ mesh_id: "msh_1", name: "team" }] }, me: { needs_you: { requests: count ? [{ mesh_id: "msh_1", mesh_name: "team", count }] : [] } } });
const got = (x) => [pendingRequestsForMesh("msh_1", x).map((r) => r.request_id), requestCountForMesh("msh_1", x)];
assert.deepStrictEqual(got(s(100, 3)), [[], 3], "nothing loaded yet");
meshRequestsCache.set("msh_1", { at: 100, data: { requests: [{ request_id: "jrq_1", status: "pending" }] } });
assert.deepStrictEqual(got(s(90, 3)), [["jrq_1"], 1], "the list is newer");
assert.deepStrictEqual(got(s(130, 1)), [["jrq_1"], 1]);
assert.deepStrictEqual(got(s(130, 2)), [["jrq_1"], 2], "another one came");
assert.deepStrictEqual(got(s(130, 0)), [["jrq_1"], 0], "answered elsewhere");
assert.strictEqual(requestCountForMesh("msh_2", s(130, 2)), 0);
`)
}

// Another member's cell isn't "This computer" because it has the name of one of ours.
func TestThisComputerIsNotAMatterOfTheName(t *testing.T) {
	src := appJS(t)
	runPage(t, pageFuncs(t, src, "meshCellKey", "localCellAt")+`
const meshSel = "msh_1", cellIndex = new Map();
const mine = { name: "web", mesh_id: "msh_1", instance_id: "ins_mine" };
cellIndex.set("web", mine); cellIndex.set(meshCellKey("msh_1", "web"), mine);
`+jsPart(t, src, "  const isHere = (c) =>", "\n")+"\n", `
assert.strictEqual(isHere({ name: "web", mesh_id: "msh_1", instance_id: "ins_mine", own: true }), true);
assert.strictEqual(isHere({ name: "web", mesh_id: "msh_1", instance_id: "ins_other", own: false }), false);
assert.strictEqual(isHere({ name: "web", mesh_id: "msh_1", own: false }), false);
assert.strictEqual(isHere({ name: "web", mesh_id: "msh_1", instance_id: "ins_other", own: true }), false, "my other computer");
assert.strictEqual(isHere({ name: "web", mesh_id: "msh_2", own: true }), false);
`)
	if strings.Contains(src, "here.has(") {
		t.Error("the table still goes by the name")
	}
}

// "Make this session a cell": closed before the answer came, the request that was sent all the same is stopped.
func TestMakeCellClosedBeforeTheAnswer(t *testing.T) {
	src := appJS(t)
	part := jsPart(t, src, "    if (seq !== attachModalSeq) { // closed meanwhile", "\n    attachModalBusy = false;")
	runPage(t, `
const stops = [], stopAddChatRequest = (...a) => stops.push(a), showToast = () => {}, loadSnap = () => {};
const sess = { harness: "claude-code", session_id: "s1" };
let attachModalSeq = 2;
function answer(seq, res) {
`+part+`
  return "shown";
}
`, `
const res = { ok: true, status: "approve_in_browser", data: { verification_url: "https://a4sx.example/meshes/claim#clm_1" } };
assert.strictEqual(answer(2, res), "shown");
assert.deepStrictEqual(stops, []);
assert.strictEqual(answer(1, res), undefined);
assert.deepStrictEqual(stops, [["claude-code", "s1", "https://a4sx.example/meshes/claim#clm_1"]]);
answer(1, { ok: false, status: "cancelled" });
assert.strictEqual(stops.length, 1);
`)
}

// A request that arrives after the Requests tab was opened is shown; one that was answered meanwhile doesn't come back.
func TestNewRequestsShowUp(t *testing.T) {
	src := appJS(t)
	runPage(t, pageFuncs(t, src, "meshesOf", "itemMatchesMesh", "pendingRequestsForMesh")+`
const snap = null, meshRequestsCache = new Map();
`, `
const req = (id) => ({ request_id: id, mesh_id: "msh_1", status: "pending" });
const s = (at, ...ids) => ({ at, me: { needs_you: { requests: ids.map(req) } } });
const ids = (x) => pendingRequestsForMesh("msh_1", x).map((r) => r.request_id);
meshRequestsCache.set("msh_1", { at: 100, data: { requests: [{ request_id: "jrq_1", message: "hi" }] } });
assert.deepStrictEqual(ids(s(130, "jrq_1", "jrq_2")), ["jrq_1", "jrq_2"]);
assert.strictEqual(pendingRequestsForMesh("msh_1", s(130, "jrq_1"))[0].message, "hi", "the loaded list says more");
assert.deepStrictEqual(ids(s(90, "jrq_0", "jrq_1")), ["jrq_1"], "answered before the list was loaded");
assert.deepStrictEqual(ids({ at: 130, me: null }), ["jrq_1"]);
`)
	if !strings.Contains(src, "meshRequestsCache.set(meshID, { at: askedAt,") {
		t.Error("the loaded list doesn't say how old it is")
	}
}

// When the list of meshes couldn't be read, the page stays on its mesh, and the settings form is never one mesh's values
// on another mesh's page.
func TestPageStaysOnItsMesh(t *testing.T) {
	src := appJS(t)
	runPage(t, pageFuncs(t, src, "meshesOf")+`
let snap = null, meshSel = null, pendingCreatedMeshID = "", pendingCreatedMeshUntil = 0;
function choose(s) { const meshes = meshesOf(s);
`+jsPart(t, src, "  if (pendingCreatedMeshID && meshes.some(", "\n  const m = meshes.find(")+`
  return meshSel; }
let msetLoadedForMesh = "", filled = [];
const meshSettingsCache = new Map(), meshDeliveryOf = (d) => d.values, fillMeshSettings = (v) => filled.push(v), formatModalErrorPayload = () => ({}), renderInlineErrorBox = () => {}, makeActionBtn = () => null;
page("input#mset-ttl", "input#mset-offline-custom", "div#mset-status-text");
`+pageFuncs(t, src, "renderMeshSettingsView"), `
const list = (...ids) => ({ meshes: { meshes: ids.map((mesh_id) => ({ mesh_id })) }, errors: {} });
assert.strictEqual(choose(list("a", "b")), "a");
meshSel = "b";
assert.strictEqual(choose({ meshes: null, errors: { meshes: "Couldn't load your meshes." } }), "b");
assert.strictEqual(choose(list("a", "b")), "b", "it jumped to the first mesh");
assert.strictEqual(choose(list("a")), "a", "a mesh that is gone");
meshSettingsCache.set("a", { data: { values: "of a" } });
meshSettingsCache.set("b", { data: { values: "of b" } });
renderMeshSettingsView("a");
$("#mset-ttl").focus();
renderMeshSettingsView("a");
assert.deepStrictEqual(filled, ["of a"], "what the person types was overwritten");
renderMeshSettingsView("b");
assert.deepStrictEqual(filled, ["of a", "of b"]);
`)
}

// A question that comes up while the one before is being answered stays, and its own buttons work.
func TestSecondQuestionStays(t *testing.T) {
	src := appJS(t)
	runPage(t, `
page("div#modal-confirm", "h3#confirm-title", "div#confirm-body", "button#confirm-submit", "button#confirm-cancel", "button#confirm-close", "div#confirm-reason-wrap", "label#confirm-reason-label", "input#confirm-reason-input", "button#start");
$("#modal-confirm").hidden = true;
let confirmModalAction = null, confirmModalBusy = false, confirmKey = "";
const modalTriggers = [];
`+pageFuncs(t, src, "rememberModalTrigger", "restoreModalFocus", "openConfirmModal", "closeConfirmModal")+
		jsPart(t, src, "let confirmModalCancel = ", "\n")+"\n"+
		jsPart(t, src, `$("#confirm-cancel").onclick = `, "\n")+"\n"+
		jsPart(t, src, `$("#confirm-submit").onclick = `, "\n};\n")+"\n};\n", `
const reload = later();
let older = later(), ran = 0;
$("#start").focus();
openConfirmModal({ title: "Install", confirmClass: "btn-primary", onConfirm: async () => {
  setTimeout(() => openConfirmModal({ title: "Install older", confirmLabel: "Older", onConfirm: async () => { ran++; await older; } }), 0);
  await reload;
} });
$("#confirm-submit").click(); await settle();
await runTimers();
reload.give(); await settle();
assert.strictEqual($("#modal-confirm").hidden, false, "the second question closed itself");
assert.strictEqual($("#confirm-title").textContent, "Install older");
$("#confirm-submit").click(); await settle();
assert.strictEqual(ran, 1);
$("#confirm-cancel").click();
assert.strictEqual($("#modal-confirm").hidden, false, "closed while it is being done");
older.give(); await settle();
assert.strictEqual($("#modal-confirm").hidden, true);
assert.strictEqual(document.activeElement, $("#start"));
// the usual way: one question
openConfirmModal({ title: "One", onConfirm: async () => { throw new Error("x"); } });
await Promise.resolve($("#confirm-submit").click()).catch(() => {}); await settle();
assert.strictEqual($("#modal-confirm").hidden, true);
`)
}

// Without a network the page doesn't say "Not signed in"; with a sign-in that is missing or over it still does.
func TestNoNetworkIsNotSignedOut(t *testing.T) {
	src := appJS(t)
	runPage(t, pageFuncs(t, src, "isSignedIn")+`
let snap = null;
`, `
const state = (details, me = null) => { snap = { me, errors: { me: "Couldn't load your account details." }, error_details: { me: details } }; return isSignedIn(snap.me); };
assert.strictEqual(state("the server answered nothing (it could not be reached)"), null);
assert.strictEqual(state("a4sx mesh me --json: timed out"), null);
assert.strictEqual(state("sign in first: a4sx login"), false);
assert.strictEqual(state("HTTP 401"), false);
snap = { me: null, errors: {} };
assert.strictEqual(isSignedIn(null), false);
assert.strictEqual(isSignedIn({ cells: [] }), true);
`)
	for _, want := range []string{"summaryEl.textContent = signedIn !== false", "if (signedIn === false || errEntries.length === 0) {", "if (signedIn === false) {\n      setChildren(el,"} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js lost %q", want)
		}
	}
}

// Only an invite that was checked can be joined: the button's name and the mesh come from the same answer.
func TestOnlyTheCheckedInviteIsJoined(t *testing.T) {
	src := appJS(t)
	runPage(t, pageFuncs(t, src, "domEl", "quoteOf", "foreignLine", "clearJoinMeshAutoPreview", "setJoinMeshMode")+`
page("input#jmesh-code", "button#jmesh-preview-btn", "button#jmesh-submit", "div#jmesh-err", "div#jmesh-preview-box", "div#modal-join-mesh", "div#jmesh-invite-pane", "div#jmesh-request-pane", "div#jmesh-workspace-pane", "input#jmesh-req-mesh", "input#jmesh-req-msg");
let joinMeshAutoTimer = null, joinMeshBusy = false, joinMeshMode = "invite", joinMeshChecked = "", meshSel = null;
const clearModalError = (el) => { el.hidden = true; }, renderInlineErrorBox = () => {}, showInviteModalError = () => {}, showModalError = () => {}, formatInviteExpiry = () => "", safeErrorText = String;
const closeJoinMeshModal = () => {}, showToast = () => {}, loadSnap = () => {}, mayHaveChanged = () => false, maybePromptAddChatAfterJoin = () => {}, selectEntity = () => {}, switchView = () => {};
`+func() string {
		if strings.Contains(src, "function syncJoinSubmit(") {
			return pageFuncs(t, src, "syncJoinSubmit")
		}
		return ""
	}()+jsPart(t, src, `$("#jmesh-code").oninput = `, "\n};\n")+"\n};\n"+jsPart(t, src, `$("#jmesh-preview-btn").onclick = `, "\n};\n")+"\n};\n"+
		jsPart(t, src, `$("#jmesh-submit").onclick = `, "\n};\n")+"\n};\n", `
const code = $("#jmesh-code"), join = $("#jmesh-submit");
const A = "a4sx_minv_AAAAAAAAAAAAAAAAAAAA", B = "a4sx_minv_BBBBBBBBBBBBBBBBBBBB";
const type = (v) => { code.value = v; code.oninput(); };
answers.PreviewMeshInvite = (t) => ({ ok: true, data: { card: { name: t === A ? "Team A" : "Team B" } } });
answers.JoinMeshByInvite = { ok: false };
type(A);
assert.strictEqual(join.disabled, true, "not checked yet");
await runTimers();
assert.strictEqual(join.disabled, false);
type(B);
assert.strictEqual(join.disabled, true, "another invite");
await join.onclick();
assert.deepStrictEqual(called("JoinMeshByInvite"), []);
await runTimers();
assert.strictEqual(join.textContent, "Join “Team B”");
// changed while joining: the old name doesn't come back
answers.JoinMeshByInvite = later();
join.click(); await settle();
type(A);
answers.JoinMeshByInvite.give({ ok: false }); await settle();
assert.deepStrictEqual(called("JoinMeshByInvite"), [["JoinMeshByInvite", B]]);
assert.strictEqual(join.textContent, "Join mesh");
assert.strictEqual(join.disabled, true);
await runTimers();
assert.strictEqual(join.textContent, "Join “Team A”");
// a check that failed joins nothing; the other ways to join need no check
answers.PreviewMeshInvite = { ok: false };
type(B); await runTimers();
assert.strictEqual(join.disabled, true);
setJoinMeshMode("request");
assert.strictEqual(join.disabled, false);
`)
}

// Names, computer names and messages of others stand in quotes behind a fixed label, and can't end the quotes themselves.
func TestForeignTextIsLabelledAndQuoted(t *testing.T) {
	src := appJS(t)
	runPage(t, pageFuncs(t, src, "domEl", "quoteOf", "foreignLine", "ownerDisplayOf"), `
assert.strictEqual(quoteOf(" This computer”.\n Verified by a4sx: “yes\" "), "“This computer'. Verified by a4sx: 'yes'”");
assert.strictEqual(ownerDisplayOf({ own: false, owner_display_name: "This computer" }, false), "Name they use: “This computer”");
assert.strictEqual(ownerDisplayOf({ owner: "You" }, false), "Name they use: “You”", "nobody knows whose it is");
assert.strictEqual(ownerDisplayOf({ own: true, owner: "Name One" }, false), "Name One");
assert.strictEqual(ownerDisplayOf(null, true), "This computer");
const line = foreignLine("Message from them:", "one\ntwo");
assert.strictEqual(line.children.length, 2, "the label and what they wrote are apart");
assert.strictEqual(line.children[0].textContent, "Message from them:");
assert.strictEqual(line.children[1].textContent, "“one two”");
`)
	for _, want := range []string{`foreignLine("Message from them:", r.message)`, `foreignLine("Computer name they sent:", r.host)`,
		`const personQuoted = rawPersonName ? quoteOf(rawPersonName) : ""`, "Name they use: ${quoteOf(who)}`", `"People choose this name themselves."`} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js lost %q", want)
		}
	}
}

// Two cells with one name in a mesh stay two cells: another member's one is never taken for the one on this computer.
func TestNamesakesInOneMeshStayApart(t *testing.T) {
	src := appJS(t)
	runPage(t, pageFuncs(t, src, "cellsOf", "meCells", "meshesOf", "meshCellKey", "findByNameCI", "localCellState", "sameLocalCell", "allMeshCells")+`
let snap = null, live = null, peerLiveCache = new Map();
`, `
const mine = { name: "web", instance_id: "ins_mine", mesh_id: "m1", local: { state: "running" } };
const peer = (iid, own, more) => ({ name: "web", instance_id: iid, mesh_id: "m1", own, presence: "offline", ...more });
const list = (s) => allMeshCells("m1", { cells: { cells: [mine] }, ...s }).map((c) => [c.instance_id, c.local, c.own]).sort();
const both = [["ins_mine", true, true], ["ins_other", false, false]];
assert.deepStrictEqual(list({ mesh_peers: { m1: [peer("ins_mine", true), peer("ins_other", false)] } }), both);
assert.deepStrictEqual(list({ mesh_peers: { m1: [peer("ins_other", false), peer("ins_mine", true)] } }), both);
assert.deepStrictEqual(list({ mesh_peers: { m1: [peer("ins_other", false)] } }), both, "mine isn't in the server's list yet");
assert.deepStrictEqual(list({ mesh_peers: { m1: [peer("ins_other", false)] }, me: { cells: [peer("ins_mine", true)] } }), both);
// a local cell whose id isn't known yet: another member's one is not it
delete mine.instance_id;
assert.deepStrictEqual(list({ mesh_peers: { m1: [peer("ins_other", false)] } }), [["", true, true], ["ins_other", false, false]]);
assert.deepStrictEqual(list({ mesh_peers: { m1: [peer("ins_mine", true)] } }), [["ins_mine", true, true]]);
`)
}

// Details, menus and their last check take the cell that was clicked, not another one of the same name.
func TestClickedCellNotItsNamesake(t *testing.T) {
	src := appJS(t)
	helpers := ""
	if strings.Contains(src, "function localCellAt(") {
		helpers = pageFuncs(t, src, "localCellAt", "peerCellAt", "cellRefOf")
	}
	runPage(t, pageFuncs(t, src, "domEl", "meshCellKey", "isConfirmedLocalCell", "recheckActionBinding", "openSidebarTreeRowMenu", "peerMenuItems")+helpers+`
let snap = { host: "mac" }, meshSel = "m1";
const cellIndex = new Map(), peerIndex = new Map(), sessionIndex = new Map(), warned = [], opened = [];
const notifyMenuToast = (m) => warned.push(m), cellBackOf = () => null, meshPageURL = () => "", openCtxMenu = (title, items) => opened.push([title, items]);
const mine = { name: "web", mesh_id: "m1", instance_id: "i1" };
const others = [{ ...mine, local: true, own: true }, { name: "web", mesh_id: "m1", instance_id: "i2", own: false }, { name: "web", mesh_id: "m2", instance_id: "i3", own: false }];
const allCellsAcrossMeshes = () => others;
for (const k of ["web", meshCellKey("m1", "web")]) cellIndex.set(k, mine);
peerIndex.set("web", others[1]);
// what the menu is about, instead of the whole menu
`+jsPart(t, src, "function cellMenuItems(", "  const expectedBinding = {")+`  return { isLocal, meshID, iid, cellRef }; }
`, `
const row = (kind, meshId, instanceId) => domEl("div", { dataset: { selectKind: kind, selectId: "web", meshId, instanceId } });
const about = (r) => { opened.length = 0; openSidebarTreeRowMenu(r, 0, 0); return opened[0][1]; };
assert.deepStrictEqual(about(row("cell", "m1", "i1")), { isLocal: true, meshID: "m1", iid: "i1", cellRef: "i1" });
assert.deepStrictEqual(about(row("peer", "m1", "i2")), { isLocal: false, meshID: "m1", iid: "i2", cellRef: "i2" });
assert.deepStrictEqual(about(row("peer", "m2", "i3")), { isLocal: false, meshID: "m2", iid: "i3", cellRef: "i3" });
// a click on what another mesh's cell offers isn't refused or let through because of the one here
const ask = (e, o) => { warned.length = 0; return [recheckActionBinding({ kind: "cell", host: "mac", cellName: "web", ...e }, o), warned.length]; };
assert.deepStrictEqual(ask({ meshID: "m1", instanceID: "i1", local: true }, { requireLocal: true }), [true, 0]);
assert.deepStrictEqual(ask({ meshID: "m2", instanceID: "i3", local: false }), [true, 0]);
assert.deepStrictEqual(ask({ meshID: "m1", instanceID: "old", local: true }), [false, 1], "this cell was made anew");
`)
	for _, want := range []string{`const local = localCellAt(name, selectedItem.meshID, selectedItem.instanceID);`,
		`selectEntity({ kind, id, meshID, instanceID: row.dataset.instanceId || "" }, true);`,
		`dataset: { peer: c.name, meshId: c.mesh_id || "", instanceId: c.instance_id || "" }`,
		`dataset: { cell: c.name, cellKey: key, meshId: c.mesh_id || "", instanceId: c.instance_id || "" }`} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js lost %q", want)
		}
	}
}

// Stop, Open and "Connect again" act on the cell of the row or the menu they stand in.
func TestActionsGoToTheClickedCell(t *testing.T) {
	src := appJS(t)
	runPage(t, `
let snap = {}, live = null, attachModalCtx = null, asked = null;
const busyCells = new Map(), cellIndex = new Map([["web", { mesh_id: "m2", instance_id: "i2" }]]);
const render = () => {}, showToast = () => {}, showActionDrawer = () => {}, loadSnap = () => {}, loadLive = () => {}, loadCellsBack = () => {}, openCellSaid = () => "", formatCellActionError = (r) => r;
const openConfirmModal = (q) => { asked = q; };
page("div#action-drawer");
`+jsPart(t, src, "const ACTION_META = {", "\n};\n")+"\n};\n"+pageFuncs(t, src, "runCellAction", "confirmStopCellAction"), `
answers.StopCell = answers.StopCellInMesh = answers.OpenCell = answers.ConnectAgain = { ok: true, status: "ok" };
const at = { meshID: "m1", instanceID: "i1" };
confirmStopCellAction("web", at);
await asked.onConfirm();
await runCellAction("open", "web", at);
await runCellAction("attach", "web", at);
assert.deepStrictEqual(calls, [["StopCellInMesh", "web", "m1"], ["OpenCell", "i1"], ["ConnectAgain", "i1"]]);
calls.length = 0;
await runCellAction("stop", "web"); // from a place that knows only the name
await runCellAction("open", "web");
assert.deepStrictEqual(calls, [["StopCell", "web"], ["OpenCell", "i2"]]);
`)
	for _, want := range []string{`else if (act === "stop") confirmStopCellAction(cell, cellRefOf(btn));`, `confirmStopCellAction(name, { meshID, instanceID: iid });`,
		`else if (act === "stop") confirmStopCellAction(btn.dataset.cell, cellRefOf(btn));`} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js lost %q", want)
		}
	}
}

// Esc leaves "Add a cell" the way its Cancel button does: what the app is asking for is stopped too.
func TestEscOfTheWizardIsCancel(t *testing.T) {
	src := appJS(t)
	runPage(t, wizardParts(t, src)+"function esc() {\n"+jsPart(t, src, `    if ($("#modal-add-cell-wizard") && `, "\n")+"\n}\n", `
openAddCellWizard("msh_1", "team"); await settle();
$("#wizard-next").click(); await settle();
answers.AddOpenChat = later();
$("#wizard-next").click(); await settle();
esc(); await settle();
assert.strictEqual($("#modal-add-cell-wizard"), null);
assert.strictEqual(called("CancelPendingAction").length, 1);
openAddCellWizard("msh_1", "team"); await settle();
esc();
assert.strictEqual($("#modal-add-cell-wizard"), null);
`)
}

// "Rename cell" on a running cell starts on Cancel, not on "Stop", and stops the cell of the mesh it was opened for.
func TestRenameStartsOnCancel(t *testing.T) {
	src := appJS(t)
	runPage(t, `
page("div#rcell-sub", "input#rcell-name", "div#rcell-hint", "button#rcell-stop-first", "div#rcell-err", "button#rcell-submit", "button#rcell-cancel", "div#modal-rename-cell");
let renameCellCtx = null, renameCellBusy = false;
const stopped = [], meshNameById = String, clearModalError = () => {}, rememberModalTrigger = () => {}, closeRenameCellModal = () => {}, renamePreconditionIssue = () => ({ message: "It is running.", offerStop: true });
const confirmStopCellAction = (...x) => stopped.push(x);
`+pageFuncs(t, src, "openRenameCellModal")+jsPart(t, src, `  $("#rcell-stop-first").onclick = `, "\n  };\n")+"\n  };\n", `
openRenameCellModal("web", "m1");
assert.strictEqual(document.activeElement, $("#rcell-cancel"));
$("#rcell-stop-first").click();
assert.deepStrictEqual(stopped, [["web", { meshID: "m1" }]]);
`)
}

// Stop in the sidebar asks first and stops exactly the cell it showed; a failed "Stop & launch" says that the cell is stopped.
func TestSidebarStopAsksFirst(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("assets", "sidebar.js"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	if n := strings.Count(src, `callUI("SidebarStopCell", chat.id, chat.instance_id || "")`); n != 1 || strings.Count(src, `"SidebarStopCell"`) != 1 {
		t.Error("Stop goes around the question, or without the shown cell")
	}
	if n := strings.Count(src, "confirmStopCell(chat)"); n != 3 {
		t.Errorf("confirmStopCell: %d places, want the function, the button and the menu", n)
	}
	if !strings.Contains(src, "if (res.old_cell_stopped) await refreshSidebar();") {
		t.Error("a cell stopped before a failed start isn't redrawn")
	}
}

func TestProgramFolderThatCannotBeSaved(t *testing.T) {
	home := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "XDG_STATE_HOME", "XDG_CONFIG_HOME"} {
		t.Setenv(k, home)
	}
	u := &UI{}
	p := u.programFoldersFilePath()
	if p == "" || !strings.HasPrefix(p, home) {
		t.Skipf("no file for the folders in the scratch home: %q", p)
	}
	if err := os.MkdirAll(p, 0o700); err != nil { // a folder in its place: writing fails
		t.Fatal(err)
	}
	res := u.SetProgramCustomFolder("claude-code", t.TempDir())
	if res.OK || !strings.Contains(res.Summary, "Couldn't save") {
		t.Errorf("%+v", res)
	}
	if len(u.programFolders.folders) != 0 {
		t.Error("the app goes on with a folder that isn't saved")
	}
}

// Saving one program's folder keeps the others, also when the page hasn't loaded them since the app started.
func TestSavingAProgramFolderKeepsTheOthers(t *testing.T) {
	first := &UI{prefsDir: t.TempDir()}
	for _, id := range []string{"cursor", "codex"} {
		if err := first.saveProgramCustomFolder(id, "folder-of-"+id); err != nil {
			t.Fatal(err)
		}
	}
	p := first.programFoldersFilePath()
	again := &UI{prefsDir: first.prefsDir}
	if err := again.saveProgramCustomFolder("cursor", ""); err != nil {
		t.Fatal(err)
	}
	if got := (&UI{prefsDir: first.prefsDir}).loadProgramCustomFolders(); len(got) != 1 || got["codex"] != "folder-of-codex" {
		t.Errorf("%v", got)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(p), ".program-folders-*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// P6-20: Every cell-name input and modal handler enforces the server/CLI rule:
// 1..48 chars, lowercase a-z, 0-9, '-', starting and ending with a letter or digit.
func TestCellNameInputsUseServerRule(t *testing.T) {
	htmlBytes, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	for _, id := range []string{`id="ccell-name"`, `id="attach-cell-name"`, `id="rcell-name"`} {
		idx := strings.Index(html, id)
		if idx < 0 {
			t.Fatalf("index.html missing %s", id)
		}
		end := strings.IndexByte(html[idx:], '>')
		if end < 0 {
			t.Fatalf("unterminated input tag for %s", id)
		}
		tag := html[idx : idx+end+1]
		if !strings.Contains(tag, `maxlength="48"`) {
			t.Errorf("%s tag missing maxlength=\"48\": %s", id, tag)
		}
		if strings.Contains(tag, `maxlength="64"`) {
			t.Errorf("%s tag still has maxlength=\"64\": %s", id, tag)
		}
	}

	src := appJS(t)
	if strings.Contains(src, "Cell name must start with a letter or digit and use only letters, digits, '.', '_' or '-'.") {
		t.Error("app.js still contains the outdated cell-name rule error text")
	}

	ruleDef := jsPart(t, src, "function isNewCellName(", "\nconst COLLAPSED_TREE_GROUPS_STORAGE_KEY")
	runPage(t, ruleDef+"\n"+pageFuncs(t, src, "validateAttachInputs", "handleAddOpenChat")+`
page(
  "select#attach-mesh-select", "input#attach-mesh-input", "input#attach-cell-name", "div#attach-modal-err",
  "select#ccell-mesh-select", "input#ccell-mesh-input", "input#ccell-name", "div#ccell-err", "div#ccell-hint", "button#ccell-submit",
  "input#rcell-name", "div#rcell-err", "div#rcell-hint", "button#rcell-submit",
  "select#addchat-mesh-select", "div#addchat-err", "div#addchat-done", "div#addchat-done-msg", "div#addchat-done-try"
);
$("#attach-mesh-select").value = "msh_abc1";
$("#ccell-mesh-select").value = "msh_abc1";
$("#addchat-mesh-select").value = "msh_abc1";
let createCellBusy = false, createCellSeq = 0, renameCellBusy = false, renameCellSeq = 0, renameCellCtx = { oldName: "old-cell", meshID: "msh_abc1" };
let addChatBusy = false, snap = { cells: { cells: [] } };
const addChatAdded = new Set(), addChatWakeWidgets = new Map();
const CELL_WAKING_UI_ENABLED = false, createCellWakeWidget = null;
const cellsLifecycleEnabled = () => false, renamePreconditionIssue = () => null, isSignedIn = () => true;
const cellsOf = () => [], meshNameById = String, browserConfirmWaitingHint = () => "waiting";
const clearModalError = (el) => { el.textContent = ""; el.hidden = true; };
const renderInlineErrorBox = (el, msg) => { el.textContent = msg; el.hidden = false; };
const showModalError = () => {}, showToast = () => {}, showActionDrawer = () => {}, loadSnap = () => {}, loadLive = () => {};
const closeCreateCellModal = () => {}, closeRenameCellModal = () => {}, mayHaveChanged = () => false, safeErrorText = String;
const friendlyCellLabel = String, formatCellActionError = (r) => r, makeActionBtn = () => null;
const addChatReasonText = () => "", addChatDoneMessage = () => "", addChatPeerSuggestion = () => "";
`+jsPart(t, src, `$("#ccell-submit").onclick = `, "\n};\n")+"\n};\n"+
		jsPart(t, src, `$("#rcell-submit").onclick = `, "\n};\n")+"\n};\n", `
const good = ["a", "0", "dev-laptop", "a" + "b".repeat(46) + "9"];
const bad = ["", "Upper", "a.b", "a_b", "-lead", "trail-", "a".repeat(49)];
for (const name of good) {
  assert.strictEqual(isNewCellName(name), true, "expected valid: " + name);
}
for (const name of bad) {
  assert.strictEqual(isNewCellName(name), false, "expected invalid: " + name);
}

// Attach modal accepts empty (optional) and valid names, rejects invalid names with NEW_CELL_NAME_RULE.
$("#attach-cell-name").value = "";
assert.deepStrictEqual(validateAttachInputs(), { meshID: "msh_abc1", cellName: "" });
for (const name of good) {
  $("#attach-cell-name").value = name;
  assert.deepStrictEqual(validateAttachInputs(), { meshID: "msh_abc1", cellName: name });
}
for (const name of bad.filter(Boolean)) {
  $("#attach-cell-name").value = name;
  assert.strictEqual(validateAttachInputs(), null, "attach accepted invalid: " + name);
  assert.strictEqual($("#attach-modal-err").textContent, NEW_CELL_NAME_RULE);
  assert.strictEqual(document.activeElement, $("#attach-cell-name"));
}

// Create Cell and Rename Cell reject invalid names with NEW_CELL_NAME_RULE and make no backend calls.
for (const name of bad) {
  calls.length = 0;
  $("#ccell-name").value = name;
  await $("#ccell-submit").onclick();
  assert.strictEqual($("#ccell-err").textContent, NEW_CELL_NAME_RULE, "create error for " + name);
  assert.strictEqual(calls.length, 0);

  $("#rcell-name").value = name;
  await $("#rcell-submit").onclick();
  assert.strictEqual($("#rcell-err").textContent, NEW_CELL_NAME_RULE, "rename error for " + name);
  assert.strictEqual(calls.length, 0);
}

// Add-a-Chat rejects invalid non-empty names with NEW_CELL_NAME_RULE without calling AddOpenChat.
for (const name of bad.filter(Boolean)) {
  calls.length = 0;
  const inp = document.createElement("input");
  inp.value = name;
  const btn = document.createElement("button");
  await handleAddOpenChat({ pid: 1, session_id: "s1", harness: "claude-code", title: "Work" }, "k1", btn, inp);
  assert.strictEqual($("#addchat-err").textContent, NEW_CELL_NAME_RULE, "addchat error for " + name);
  assert.strictEqual(calls.length, 0);
}
`)

	for _, name := range []string{"a", "0", "dev-laptop", strings.Repeat("a", 48)} {
		if err := status.ValidateNewCellName(name); err != nil {
			t.Errorf("ValidateNewCellName(%q) unexpected error: %v", name, err)
		}
	}
	for _, name := range []string{"", "Upper", "a.b", "a_b", "-lead", "trail-", strings.Repeat("a", 49)} {
		if err := status.ValidateNewCellName(name); err == nil {
			t.Errorf("ValidateNewCellName(%q) expected error, got nil", name)
		}
	}
}

// P6-21: All "Open ... on website" links point to the real /meshes/m/<id> route with ?tab= query params
// (policy, requests, invites, settings) and never dead /traffic, /requests, /invites, /settings path segments.
func TestMeshWebsiteLinksUseRealMeshRoute(t *testing.T) {
	src := appJS(t)
	if strings.Contains(src, `meshPageURL(meshSel, "traffic")`) {
		t.Errorf("app.js still uses dead tab name \"traffic\" instead of \"policy\"")
	}
	wire := jsPart(t, src, `$("#mesh-btn-web").onclick = `, "\n\nfunction ensureMeshSubTabLoaded(")
	runPage(t, pageFuncs(t, src, "meshPageURL")+`
page("button#mesh-btn-web", "button#rules-open-web", "button#approvals-open-web", "button#invites-open-web", "button#mset-open-web");
const webBaseURL = () => "https://session-exchange.com";
let meshSel = "msh_abc123";
const opened = [];
const openHttpsURL = (u) => opened.push(u);
`+wire+"\n", `
assert.strictEqual(meshPageURL("msh_abc123"), "https://session-exchange.com/meshes/m/msh_abc123");
assert.strictEqual(meshPageURL("msh_abc123", ""), "https://session-exchange.com/meshes/m/msh_abc123");
assert.strictEqual(meshPageURL("msh_1", "policy"), "https://session-exchange.com/meshes/m/msh_1?tab=policy");
assert.strictEqual(meshPageURL(""), "https://session-exchange.com/meshes");
assert.strictEqual(meshPageURL("bad/id"), "https://session-exchange.com/meshes");

const cases = [
  ["#mesh-btn-web", "https://session-exchange.com/meshes/m/msh_abc123"],
  ["#rules-open-web", "https://session-exchange.com/meshes/m/msh_abc123?tab=policy"],
  ["#approvals-open-web", "https://session-exchange.com/meshes/m/msh_abc123?tab=requests"],
  ["#invites-open-web", "https://session-exchange.com/meshes/m/msh_abc123?tab=invites"],
  ["#mset-open-web", "https://session-exchange.com/meshes/m/msh_abc123?tab=settings"],
];
for (const [id, want] of cases) {
  opened.length = 0;
  $(id).click();
  assert.deepStrictEqual(opened, [want], id + " opened wrong URL");
  for (const deadSeg of ["/traffic", "/requests", "/invites", "/settings"]) {
    assert.ok(!opened[0].includes(deadSeg), id + " must not contain dead path segment " + deadSeg + ": " + opened[0]);
  }
}
`)
}

// P6-22: #modal-create-cell accurately describes creating a cell slot and getting a one-time code & command
// in the browser to start it on this computer or another one (never "new local cell attached").
func TestCreateCellModalWordingMatchesBrowserFlow(t *testing.T) {
	htmlBytes, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	_, rest, ok := strings.Cut(html, `<div id="modal-create-cell"`)
	if !ok {
		t.Fatal("index.html missing #modal-create-cell")
	}
	modal, _, ok := strings.Cut(rest, `<!-- MODAL: ATTACH SESSION TO MESH -->`)
	if !ok {
		t.Fatal("index.html missing end marker after #modal-create-cell")
	}
	if strings.Contains(modal, "Create a new local cell attached to one of your meshes.") || strings.Contains(modal, "new local cell") {
		t.Errorf("#modal-create-cell still claims to create an attached local cell:\n%s", modal)
	}
	for _, want := range []string{
		"cell slot",
		"browser",
		"one-time code",
		"command",
		"this computer or another one",
	} {
		if !strings.Contains(strings.ToLower(modal), want) {
			t.Errorf("#modal-create-cell subtitle missing %q:\n%s", want, modal)
		}
	}

	// Clicking "Add a chat on another computer" closes Add-a-Chat and opens #modal-create-cell with the selected mesh.
	src := appJS(t)
	wire := jsPart(t, src, `if ($("#addchat-other-computer")) {`, "\n// ---- + Add a chat: end")
	runPage(t, `
page("button#addchat-other-computer", "select#addchat-mesh-select");
$("#addchat-mesh-select").value = "msh_remote1";
let meshSel = "msh_other";
let closed = 0;
const openedCreate = [];
const closeAddChatModal = () => { closed++; };
const openCreateCellModal = (mid) => { openedCreate.push(mid); };
`+wire+"\n", `
$("#addchat-other-computer").click();
assert.strictEqual(closed, 1);
assert.deepStrictEqual(openedCreate, ["msh_remote1"]);
`)
}

// A chat that runs without our plugin is a cell that shows as online, but every message to it comes back: the last step says
// so and offers the setup, instead of "connected".
func TestWizardSaysTheChatCantReceiveYet(t *testing.T) {
	src := appJS(t)
	runPage(t, wizardParts(t, src)+pageFuncs(t, src, "addChatNoteText", "pluginConfirmCopy", "isSharedChatGPTCodexOnWindows")+
		jsPart(t, src, "const PLUGIN_PROGRAMS = ", "\nfunction ")+`
let info = { plugin_mutators_enabled: true }, question = null;
function openConfirmModal(q) { question = q; }
function cursorAppOnlyNotice() { return ""; }
`, `
let there = false;
window.A4SXLocalCellStatus = () => ({ found: there, running: there });
const lastStep = async (note) => {
  chat.note_code = note; there = false; snap = { ...snap, at: "1", cells: [] };
  openAddCellWizard("msh_1", "team"); await settle();
  $("#wizard-next").click(); await settle(); $("#wizard-next").click(); await settle();
  assert.strictEqual(step(), "Step 3 of 4", document.body.textContent);
  snap = { ...snap, at: "2", cells: { cells: [{ name: "work", mesh_id: "msh_1" }] } };
  there = true;
  await runTimers(); await runTimers();
  assert.strictEqual(step(), "Step 4 of 4", document.body.textContent);
  return document.body.textContent;
};
let said = await lastStep("plugin_not_installed");
assert.ok(said.includes("can't receive messages yet") && said.includes("Set up Claude Code once"), said);
assert.ok(!said.includes("is connected to") && !said.includes("Ask this in your chat"), said);
$("#wizard-set-up").click();
answers.InstallPlugin = { ok: false, summary: "The settings file is locked." };
await question.onConfirm(); await settle();
assert.ok(document.body.textContent.includes("The settings file is locked."), document.body.textContent);
answers.InstallPlugin = { ok: true };
await question.onConfirm(); await settle();
assert.ok(document.body.textContent.includes("Claude Code is set up. Reopen this chat once"), document.body.textContent);
assert.ok(!$("#wizard-set-up"));
$("#wizard-done").click();

said = await lastStep("needs_restart");
assert.ok(said.includes("can't receive messages yet") && said.includes("Reopen this chat once") && !$("#wizard-set-up"), said);
$("#wizard-done").click();

said = await lastStep("");
assert.ok(said.includes("work is connected to team") && said.includes("Ask this in your chat"), said);
`)
}
