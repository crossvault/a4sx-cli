package main

import "testing"

// The Chat page says of a cell what the list on the left says of it, and names programs the way the rest of the app does.
func TestLayout4ChatPageKnowsRunningCells(t *testing.T) {
	runPage(t, pageFuncs(t, appJS(t), "domEl", "renderLayout4ChatView")+`
const SAVED_BACKUP_UI_ENABLED = false, cellKeyPageStatus = null;
let unavailable = false, selectedItem = null;
const snap = { cells: [{ name: "alice", mesh_id: "msh_1", mesh_name: "trial" }, { name: "alice", mesh_id: "msh_2", mesh_name: "second" }], sessions: [{ harness: "claude-code", title: "loose" }] };
function layout4Enabled() { return true; }
function cellsOf(s) { return s.cells; }
function presenceSnapshot() { return { isCellOnline: (c) => unavailable ? null : c.mesh_id === "msh_1" }; }
function displaySessionTitle(s) { return s.title; }
function kindOf() { return "cc"; }
function harnessLabel(k) { return k === "cc" ? "Claude Code" : "?"; }
document.body.append(domEl("div", { id: "l4-chat-list" }));
const said = () => { renderLayout4ChatView(); return [...$$("#l4-chat-list .fact-text")].map((e) => e.textContent); };
`, `
assert.deepStrictEqual(said(), ["Running cell · trial", "Stopped cell · second", "Claude Code · Not in a mesh"]);
unavailable = true;
assert.deepStrictEqual(said().slice(0, 2), ["Status unavailable · trial", "Status unavailable · second"]);
`)
}

// More > General is the only way to the theme and to "Back to the old view" in the new layout.
func TestLayout4GeneralShowsAppearance(t *testing.T) {
	runPage(t, pageFuncs(t, appJS(t), "domEl", "selectLayout4MoreSettingsTab")+`
let l4MoreSettingsTab = "programs";
function renderLayout4MoreRestartPanel() {}
const content = domEl("div", { id: "settings-content" });
for (const n of ["account", "programs", "host", "appearance", "details"]) content.append(domEl("section", { class: "ssec", dataset: { ssec: n } }));
document.body.append(content);
function selectSettingsSection(n) { for (const s of $$("#settings-content .ssec")) s.classList.toggle("on", s.dataset.ssec === n); }
const shown = (...a) => { selectLayout4MoreSettingsTab(...a); return [...$$("#settings-content .ssec")].filter((s) => s.classList.contains("on")).map((s) => s.dataset.ssec); };
`, `
assert.deepStrictEqual(shown("general"), ["host", "appearance"]);
assert.deepStrictEqual(shown("general", "appearance"), ["host", "appearance"]);
assert.deepStrictEqual(shown("programs"), ["programs"]);
assert.deepStrictEqual(shown("diagnostics"), ["details"]);
`)
}

// "Ask … to say hello to …" names two running cells of one mesh, never a stopped one, a namesake or one of another mesh.
func TestHelloPairCanSayHello(t *testing.T) {
	runPage(t, pageFuncs(t, appJS(t), "helloPair")+`
const snap = {};
function localCellState(c) { return { running: !!c.run }; }
const c = (name, mesh_id, run) => ({ name, mesh_id, run });
`, `
assert.deepStrictEqual(helloPair([c("alice", "m1", true), c("alice", "m2", true), c("bob", "m1", true)]), ["alice", "bob"]);
assert.strictEqual(helloPair([c("alice", "m1", true), c("alice", "m2", true)]), null);
assert.strictEqual(helloPair([c("alice", "m1", true), c("bob", "m1", false)]), null);
assert.strictEqual(helloPair([c("alice", "m1", true), c("bob", "m2", true)]), null);
`)
}

// While an approval waits for the browser, the row says so.
func TestApprovalSaysItWaitsForTheBrowser(t *testing.T) {
	src := appJS(t)
	runPage(t, pageFuncs(t, src, "domEl", "approvingNote", "approveMeshRequestAction")+`
let approvalsBusy = false, approvingRef = "", notes = [];
const peerLiveCache = new Map();
function renderMeshApprovalsView() { const n = approvingNote("jrq_1"); notes.push(n && n.textContent, approvingNote("jrq_2")); }
function showToast() {} function mayHaveChanged() { return false; } function loadMeshRequests() {} function loadSnap() {}
answers.ApproveMeshRequest = { ok: true };
`, `
await approveMeshRequestAction("msh_1", "jrq_1");
assert.deepStrictEqual(notes, ["If your browser asks, approve it there.", null]);
assert.strictEqual(approvingRef, "");
assert.strictEqual(approvingNote(""), null);
`)
}
